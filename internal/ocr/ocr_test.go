package ocr

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"math"
	"regexp"
	"strings"
	"testing"

	"github.com/Refulgo/esign-app/internal/pages"
	"github.com/Refulgo/esign-app/internal/pdfcrypt"
	"github.com/Refulgo/esign-app/internal/pdfread"
	"github.com/Refulgo/esign-app/internal/pdfsig"
	"github.com/Refulgo/esign-app/internal/pdfwrite"
	"github.com/Refulgo/esign-app/internal/testutil"
	"github.com/digitorus/pdf"
)

// scannedPDF has pages drawing only an image, the first rotated by rot and
// inheriting its resources from the page tree, and a last page with text.
func scannedPDF(rot int) []byte { return scannedPDFWith(rot, nil) }

// scannedPDFWith is scannedPDF encrypted with h (unless nil).
func scannedPDFWith(rot int, h *pdfcrypt.Handler) []byte {
	var d pdfwrite.Document
	cat := d.Reserve()
	tree := d.Reserve()
	img := d.Add(pdfwrite.Stream("/Type /XObject /Subtype /Image /Width 1 /Height 1 /BitsPerComponent 8 /ColorSpace /DeviceGray", []byte{0x80}))
	scan := "q 595 0 0 842 0 0 cm /Im0 Do Q"
	c1 := d.Add(pdfwrite.Stream("", []byte(scan)))
	text := "BT /F1 12 Tf 72 700 Td (Typed) Tj ET"
	c3 := d.Add(pdfwrite.Stream("", []byte(text)))
	font := d.Add("<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>")
	p1 := d.Add(fmt.Sprintf("<< /Type /Page /Parent %d 0 R /Rotate %d /Contents %d 0 R >>", tree, rot, c1))
	p2 := d.Add(fmt.Sprintf("<< /Type /Page /Parent %d 0 R /Contents [%d 0 R] /Resources << /XObject << /Im0 %d 0 R >> >> >>", tree, c1, img))
	p3 := d.Add(fmt.Sprintf("<< /Type /Page /Parent %d 0 R /Contents %d 0 R /Resources << /Font << /F1 %d 0 R >> >> >>", tree, c3, font))
	d.Set(tree, fmt.Sprintf("<< /Type /Pages /Kids [%d 0 R %d 0 R %d 0 R] /Count 3 /MediaBox [0 0 595 842] /Resources << /XObject << /Im0 %d 0 R >> >> >>", p1, p2, p3, img))
	d.Set(cat, fmt.Sprintf("<< /Type /Catalog /Pages %d 0 R >>", tree))
	if h != nil {
		b, err := d.Encrypted(cat, " /ID [<01> <01>]", h)
		if err != nil {
			panic(err)
		}
		return b
	}
	return d.Bytes(cat, "")
}

type fake struct{ pages map[int]Page }

func (f fake) Page(page int, dpi float64, langs []string) (Page, error) {
	if p, ok := f.pages[page]; ok {
		return p, nil
	}
	return Page{Box: [4]float64{0, 0, 595, 842}}, nil
}
func (f fake) Close() {}

func withFake(t *testing.T, f fake) {
	old := newRecognizer
	newRecognizer = func([]byte, []string) recognizer { return f }
	t.Cleanup(func() { newRecognizer = old })
}

func TestTextlessPages(t *testing.T) {
	doc := scannedPDF(0)
	rdr, err := pdf.NewReader(bytes.NewReader(doc), int64(len(doc)))
	if err != nil {
		t.Fatal(err)
	}
	if got := TextlessPages(rdr); fmt.Sprint(got) != "[0 1]" {
		t.Errorf("textless %v", got)
	}
	blank := testutil.BlankPDF()
	rdr, _ = pdf.NewReader(bytes.NewReader(blank), int64(len(blank)))
	if got := TextlessPages(rdr); len(got) != 0 {
		t.Errorf("blank textless %v", got)
	}
}

func TestPlace(t *testing.T) {
	box := [4]float64{10, 20, 610, 820} // 600 × 800
	// The displayed page's top-left corner, for each rotation, and where
	// it is in user space.
	for rot, want := range map[int][2]float64{0: {10, 820}, 90: {10, 20}, 180: {610, 20}, 270: {610, 820}} {
		p := place(box, rot, 0, 1, 0.1, 0.1)
		if math.Abs(p.X-want[0]) > 1e-9 || math.Abs(p.Y-want[1]) > 1e-9 {
			t.Errorf("rot %d: (%v, %v), want %v", rot, p.X, p.Y, want)
		}
	}
	// Width runs along the displayed page's width.
	if p := place(box, 90, 0, 0, 0.5, 0.1); p.W != 400 || p.H != 60 || p.Sin != 1 {
		t.Errorf("rot 90 size %+v", p)
	}
}

var tjRe = regexp.MustCompile(`([\d.\-]+) ([\d.\-]+) ([\d.\-]+) ([\d.\-]+) ([\d.\-]+) ([\d.\-]+) Tm <([0-9A-F]+)> Tj`)

func TestRun(t *testing.T) {
	doc := scannedPDF(90)
	words := Page{Box: [4]float64{0, 0, 595, 842}, Rot: 90, Lines: []Line{{Text: "Șase lei", Words: []Word{
		{"Șase", 0.1, 0.8, 0.2, 0.05}, {"lei", 0.35, 0.8, 0.1, 0.05},
	}}}}
	withFake(t, fake{map[int]Page{0: words, 1: {Box: [4]float64{0, 0, 595, 842}, Lines: []Line{{Words: []Word{{"漢字", 0.5, 0.5, 0.1, 0.02}}}}}}})
	var calls int
	tail, n, err := Run(context.Background(), doc, Options{}, func(done, total int) { calls++ })
	if err != nil {
		t.Fatal(err)
	}
	if n != 2 || calls != 2 {
		t.Errorf("%d pages, %d progress calls", n, calls)
	}
	out := append(append([]byte{}, doc...), tail...)
	rdr, err := pdf.NewReader(bytes.NewReader(out), int64(len(out)))
	if err != nil {
		t.Fatal(err)
	}
	pg := pdfsig.Pages(rdr)
	// Page 1's resources were inherited: it has its own now, with the image
	// still there and the font.
	res := pg[0].Key("Resources")
	if res.Key("XObject").Key("Im0").IsNull() || res.Key("Font").Key(fontName).Key("Subtype").Name() != "Type0" {
		t.Fatalf("resources %v", res)
	}
	contents := pg[0].Key("Contents")
	if contents.Len() != 3 || string(contents.Index(0).Data()) != "q\n" {
		t.Fatalf("contents %v", contents)
	}
	ops := string(contents.Index(2).Data())
	if !strings.HasPrefix(ops, "\nQ\nBT 3 Tr") {
		t.Errorf("ops %q", ops)
	}
	// Preview (CoreGraphics) leaves out text in a font with no descent.
	if d := res.Key("Font").Key(fontName).Key("DescendantFonts").Index(0).Key("FontDescriptor").Key("Descent").Float64(); d >= 0 {
		t.Errorf("descent %v", d)
	}
	cmap := string(res.Key("Font").Key(fontName).Key("ToUnicode").Data())
	toUni := map[string]string{}
	for _, m := range regexp.MustCompile(`<([0-9A-F]{4})> <([0-9A-F]+)>`).FindAllStringSubmatch(cmap, -1) {
		toUni[m[1]] = m[2]
	}
	ms := tjRe.FindAllStringSubmatch(ops, -1)
	if len(ms) != 2 {
		t.Fatalf("words %q", ops)
	}
	var text string
	for _, m := range ms {
		for i := 0; i < len(m[7]); i += 4 {
			var r rune
			fmt.Sscanf(toUni[m[7][i:i+4]], "%04X", &r)
			text += string(r)
		}
	}
	if text != "Șase lei" {
		t.Errorf("text %q", text)
	}
	// Rotated a quarter: the text runs up the page, from the displayed
	// position (0.1, 0.8) of an 842 × 595 view (x 119), its baseline the
	// descent (a fifth of the box's 29.75) above the box's bottom, which is
	// towards -x here.
	m := ms[0]
	if m[1] != "0" || m[2] != "1" || m[3] != "-1" || m[4] != "0" {
		t.Errorf("matrix %v", m[1:5])
	}
	if m[5] != "113.05" || m[6] != "84.2" {
		t.Errorf("origin %s %s", m[5], m[6])
	}
	// Page 2 shares its content stream with page 1: it is only wrapped.
	if pg[1].Key("Contents").Len() != 3 {
		t.Errorf("page 2 contents %v", pg[1].Key("Contents"))
	}
	if !pg[2].Key("Resources").Key("Font").Key(fontName).IsNull() {
		t.Error("page with text recognized")
	}
	// The update is the kind page edits classify as content, not damage.
	if _, err := pdf.NewReader(bytes.NewReader(out), int64(len(out))); err != nil {
		t.Fatal(err)
	}
}

// Recognizing a page again adds a layer in a font of another name: the
// earlier layer's text keeps its own font.
func TestRunAgain(t *testing.T) {
	doc := scannedPDF(0)
	words := Page{Box: [4]float64{0, 0, 595, 842}, Lines: []Line{{Text: "lei", Words: []Word{{"lei", 0.1, 0.8, 0.1, 0.05}}}}}
	withFake(t, fake{map[int]Page{0: words}})
	tail, _, err := Run(context.Background(), doc, Options{Pages: []int{0}}, nil)
	if err != nil {
		t.Fatal(err)
	}
	once := append(append([]byte{}, doc...), tail...)
	tail, _, err = Run(context.Background(), once, Options{All: true}, nil)
	if err != nil {
		t.Fatal(err)
	}
	twice := append(append([]byte{}, once...), tail...)
	rdr, err := pdf.NewReader(bytes.NewReader(twice), int64(len(twice)))
	if err != nil {
		t.Fatal(err)
	}
	fonts := pdfsig.Pages(rdr)[0].Key("Resources").Key("Font")
	first, second := fonts.Key(fontName), fonts.Key(fontName+"2")
	if first.IsNull() || second.IsNull() || first.GetPtr() == second.GetPtr() {
		t.Fatalf("fonts %v", fonts)
	}
	contents := pdfsig.Pages(rdr)[0].Key("Contents")
	if last := string(contents.Index(contents.Len() - 1).Data()); !strings.Contains(last, "/"+fontName+"2 ") {
		t.Errorf("second layer %q", last)
	}
}

func TestRunNothing(t *testing.T) {
	withFake(t, fake{})
	if _, _, err := Run(context.Background(), scannedPDF(0), Options{}, nil); !errors.Is(err, ErrNothing) {
		t.Errorf("no words: %v", err)
	}
	if _, _, err := Run(context.Background(), testutil.BlankPDF(), Options{}, nil); !errors.Is(err, ErrNothing) {
		t.Errorf("no textless page: %v", err)
	}
}

func TestRunRefusesSigned(t *testing.T) {
	withFake(t, fake{})
	signed := testutil.NewPKI(t).Sign(t, scannedPDF(0), testutil.SignOptions{})
	if _, _, err := Run(context.Background(), signed, Options{}, nil); !errors.Is(err, pages.ErrSigned) {
		t.Errorf("signed: %v", err)
	}
}

func TestRunCancelled(t *testing.T) {
	withFake(t, fake{})
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, _, err := Run(ctx, scannedPDF(0), Options{}, nil); !errors.Is(err, context.Canceled) {
		t.Errorf("cancelled: %v", err)
	}
}

func TestGlyphlessFont(t *testing.T) {
	f := glyphless
	if len(f)%4 != 0 || checksum(f) != 0xB1B0AFBA {
		t.Errorf("font checksum %#x, length %d", checksum(f), len(f))
	}
	if string(f[12:16]) != "OS/2" {
		t.Error("table directory")
	}
}

func checksum(b []byte) uint32 {
	var sum uint32
	for i := 0; i < len(b); i += 4 {
		var w [4]byte
		copy(w[:], b[i:])
		sum += binary.BigEndian.Uint32(w[:])
	}
	return sum
}

func TestRunEncrypted(t *testing.T) {
	words := Page{Box: [4]float64{0, 0, 595, 842}, Lines: []Line{{Text: "Scanned", Words: []Word{{"Scanned", 0.1, 0.8, 0.2, 0.05}}}}}
	withFake(t, fake{map[int]Page{0: words}})
	h, _ := pdfcrypt.New("user", "owner", pdfcrypt.Perms{Print: pdfcrypt.PrintHigh, Modify: true})
	doc := scannedPDFWith(0, h)
	if _, _, err := Run(context.Background(), doc, Options{Pages: []int{0}}, nil); !errors.Is(err, pages.ErrLocked) {
		t.Fatalf("locked: %v", err)
	}
	pdfread.Keep("ocr-test", bytes.NewReader(doc), int64(len(doc)), "user")
	defer pdfread.Drop("ocr-test")
	tail, n, err := Run(context.Background(), doc, Options{Pages: []int{0}}, nil)
	if err != nil || n != 1 {
		t.Fatalf("%d pages, %v", n, err)
	}
	out := append(append([]byte{}, doc...), tail...)
	once := false
	rdr, err := pdf.NewReaderEncrypted(bytes.NewReader(out), int64(len(out)), func() string {
		if once {
			return ""
		}
		once = true
		return "user"
	})
	if err != nil {
		t.Fatal(err)
	}
	// Read through the decryption: a layer written plain would not be.
	c := pdfsig.Pages(rdr)[0].Key("Contents")
	if c.Len() != 3 || !strings.Contains(string(c.Index(2).Data()), "3 Tr") {
		t.Fatalf("contents %v", c)
	}

	// Without the right to change it, refused.
	h2, _ := pdfcrypt.New("", "owner", pdfcrypt.Perms{Assemble: true})
	if _, _, err := Run(context.Background(), scannedPDFWith(0, h2), Options{Pages: []int{0}}, nil); !errors.Is(err, pages.ErrNoModify) {
		t.Fatalf("no modify: %v", err)
	}
}
