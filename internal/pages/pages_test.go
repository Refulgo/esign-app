package pages

import (
	"bytes"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/Refulgo/esign-app/internal/pdfcrypt"
	"github.com/Refulgo/esign-app/internal/pdfread"
	"github.com/Refulgo/esign-app/internal/pdfsig"
	"github.com/Refulgo/esign-app/internal/pdfwrite"
	"github.com/Refulgo/esign-app/internal/testutil"
	"github.com/digitorus/pdf"
)

// jpeg stands for image data the reader cannot decode: it must be copied
// as it is.
var jpeg = []byte("\xff\xd8\xff\xe0 not really a JPEG \x00\x01\x02 endstream? \xff\xd9")

// richPDF has three pages (content "Page N"), an image on page 2, an
// outline entry per page, a link on page 1 to page 3, a text field on page
// 2 and one on page 3, document information, and pages inheriting their
// box and resources from the page tree.
func richPDF() []byte { return richPDFWith(nil) }

// richPDFWith is richPDF encrypted with h (unless nil).
func richPDFWith(h *pdfcrypt.Handler) []byte {
	var d pdfwrite.Document
	cat := d.Reserve()
	tree := d.Reserve()
	font := d.Add("<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>")
	img := d.Add(fmt.Sprintf("<< /Type /XObject /Subtype /Image /Width 1 /Height 1 /BitsPerComponent 8 /ColorSpace /DeviceRGB /Filter /DCTDecode /Length %d >>\nstream\n%s\nendstream", len(jpeg), jpeg))
	var pages []int
	for i := range 3 {
		pages = append(pages, d.Reserve())
		_ = i
	}
	outline := d.Reserve()
	var items []int
	for range 3 {
		items = append(items, d.Reserve())
	}
	f2 := d.Add(fmt.Sprintf("<< /FT /Tx /T (Name) /V (Ada) /Subtype /Widget /Rect [100 100 300 120] /P %d 0 R >>", pages[1]))
	f3 := d.Add(fmt.Sprintf("<< /FT /Tx /T (City) /V (Iasi) /Subtype /Widget /Rect [100 100 300 120] /P %d 0 R >>", pages[2]))
	link := d.Add(fmt.Sprintf("<< /Type /Annot /Subtype /Link /Rect [0 0 50 50] /Dest [%d 0 R /Fit] >>", pages[2]))
	for i, p := range pages {
		content := fmt.Sprintf("BT /F1 18 Tf 72 760 Td (Page %d) Tj ET", i+1)
		res, annots := "", ""
		switch i {
		case 0:
			annots = fmt.Sprintf(" /Annots [%d 0 R]", link)
		case 1:
			content += " q 10 0 0 10 0 0 cm /Im0 Do Q"
			res = fmt.Sprintf(" /Resources << /Font << /F1 %d 0 R >> /XObject << /Im0 %d 0 R >> >>", font, img)
			annots = fmt.Sprintf(" /Annots [%d 0 R]", f2)
		case 2:
			annots = fmt.Sprintf(" /Annots [%d 0 R]", f3)
		}
		c := d.Add(fmt.Sprintf("<< /Length %d >>\nstream\n%s\nendstream", len(content), content))
		d.Set(p, fmt.Sprintf("<< /Type /Page /Parent %d 0 R /Contents %d 0 R%s%s >>", tree, c, res, annots))
	}
	d.Set(tree, fmt.Sprintf("<< /Type /Pages /Kids [%d 0 R %d 0 R %d 0 R] /Count 3 /MediaBox [0 0 595 842] /Rotate 90 /Resources << /Font << /F1 %d 0 R >> >> >>", pages[0], pages[1], pages[2], font))
	for i, it := range items {
		links := ""
		if i > 0 {
			links += fmt.Sprintf(" /Prev %d 0 R", items[i-1])
		}
		if i < 2 {
			links += fmt.Sprintf(" /Next %d 0 R", items[i+1])
		}
		d.Set(it, fmt.Sprintf("<< /Title (Chapter %d) /Parent %d 0 R /Dest [%d 0 R /Fit]%s >>", i+1, outline, pages[i], links))
	}
	d.Set(outline, fmt.Sprintf("<< /Type /Outlines /First %d 0 R /Last %d 0 R /Count 3 >>", items[0], items[2]))
	info := d.Add("<< /Title (Rich) >>")
	d.Set(cat, fmt.Sprintf("<< /Type /Catalog /Pages %d 0 R /Outlines %d 0 R /AcroForm << /Fields [%d 0 R %d 0 R] /DA (/Helv 0 Tf 0 g) >> /PageLabels << /Nums [0 << /S /r >>] >> >>", tree, outline, f2, f3))
	if h != nil {
		b, err := d.Encrypted(cat, fmt.Sprintf(" /Info %d 0 R /ID [<0011> <0011>]", info), h)
		if err != nil {
			panic(err)
		}
		return b
	}
	return d.Bytes(cat, fmt.Sprintf(" /Info %d 0 R", info))
}

func open(t *testing.T, doc []byte) (*pdf.Reader, []pdf.Value) {
	t.Helper()
	rdr, err := pdf.NewReader(bytes.NewReader(doc), int64(len(doc)))
	if err != nil {
		t.Fatal(err)
	}
	return rdr, pdfsig.Pages(rdr)
}

func src(doc []byte) Source { return Source{R: bytes.NewReader(doc), Size: int64(len(doc))} }

// pageText is the text a page shows.
func pageText(t *testing.T, rdr *pdf.Reader, p pdf.Value) string {
	t.Helper()
	var b strings.Builder
	c := p.Key("Contents")
	if c.Kind() == pdf.Array {
		for i := 0; i < c.Len(); i++ {
			b.Write(c.Index(i).Data())
		}
	} else {
		b.Write(c.Data())
	}
	s := b.String()
	i := strings.Index(s, "(")
	j := strings.Index(s, ")")
	if i < 0 || j < i {
		return ""
	}
	return s[i+1 : j]
}

func fieldNames(rdr *pdf.Reader) []string {
	var out []string
	f := rdr.Trailer().Key("Root").Key("AcroForm").Key("Fields")
	for i := 0; i < f.Len(); i++ {
		out = append(out, f.Index(i).Key("T").Text())
	}
	return out
}

func TestOrganize(t *testing.T) {
	doc := richPDF()
	// Page 3, then page 1 turned a quarter, then page 1 again; page 2 left
	// out.
	out, err := Organize([]Source{src(doc)}, []PageRef{{Page: 2}, {Page: 0, Rotate: 90}, {Page: 0}})
	if err != nil {
		t.Fatal(err)
	}
	rdr, pages := open(t, out)
	if len(pages) != 3 {
		t.Fatalf("%d pages", len(pages))
	}
	var texts []string
	for _, p := range pages {
		texts = append(texts, pageText(t, rdr, p))
	}
	if want := []string{"Page 3", "Page 1", "Page 1"}; !slices.Equal(texts, want) {
		t.Errorf("pages %v, want %v", texts, want)
	}
	if r := []int{pdfsig.PageRotate(pages[0]), pdfsig.PageRotate(pages[1]), pdfsig.PageRotate(pages[2])}; !slices.Equal(r, []int{90, 180, 90}) {
		t.Errorf("rotations %v", r)
	}
	if b := pdfsig.PageBox(pages[0]); b != [4]float64{0, 0, 595, 842} {
		t.Errorf("box %v", b)
	}
	if pages[0].Key("Resources").Key("Font").Key("F1").Key("BaseFont").Name() != "Helvetica" {
		t.Error("inherited resources lost")
	}
	// Outline: chapter 2's page is gone, and its bookmark with it.
	if got, want := outlineOf(t, rdr), []string{"Chapter 1 → Page 1", "Chapter 3 → Page 3"}; !slices.Equal(got, want) {
		t.Errorf("bookmarks %v, want %v", got, want)
	}
	// The link on page 1 points at the new page 1 (old page 3).
	if p := pages[1].Key("Annots").Index(0).Key("Dest").Index(0); p.GetPtr() != pages[0].GetPtr() {
		t.Errorf("link goes to %v", p.GetPtr())
	}
	// The duplicate has its own copy of the link.
	if pages[2].Key("Annots").Index(0).GetPtr() == pages[1].Key("Annots").Index(0).GetPtr() {
		t.Error("duplicate shares its annotation")
	}
	// Name was on page 2, left out.
	if f := fieldNames(rdr); !slices.Equal(f, []string{"City"}) {
		t.Errorf("fields %v", f)
	}
	root := rdr.Trailer().Key("Root")
	if !root.Key("PageLabels").IsNull() {
		t.Error("page labels kept for reordered pages")
	}
	if rdr.Trailer().Key("Info").Key("Title").Text() != "Rich" {
		t.Error("document information lost")
	}
}

func TestOrganizeKeepsImageBytes(t *testing.T) {
	out, err := Organize([]Source{src(richPDF())}, []PageRef{{Page: 1}})
	if err != nil {
		t.Fatal(err)
	}
	_, pages := open(t, out)
	img := pages[0].Key("Resources").Key("XObject").Key("Im0")
	data, err := rawData(bytes.NewReader(out), img)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(data, jpeg) {
		t.Errorf("image data %q", data)
	}
	if !bytes.Contains(out, jpeg) {
		t.Error("image not in file")
	}
}

func TestRawData(t *testing.T) {
	doc := testutil.BlankPDF()
	_, pages := open(t, doc)
	data, err := rawData(bytes.NewReader(doc), pages[0].Key("Contents"))
	if err != nil {
		t.Fatal(err)
	}
	if string(data) != "BT /F1 18 Tf 72 760 Td (Refulgo eSign test document) Tj ET" {
		t.Errorf("raw data %q", data)
	}
}

func TestIdentityKeepsLabels(t *testing.T) {
	out, err := Organize([]Source{src(richPDF())}, []PageRef{{Page: 0}, {Page: 1}, {Page: 2}})
	if err != nil {
		t.Fatal(err)
	}
	rdr, _ := open(t, out)
	if rdr.Trailer().Key("Root").Key("PageLabels").IsNull() {
		t.Error("page labels dropped")
	}
	if f := fieldNames(rdr); !slices.Equal(f, []string{"Name", "City"}) {
		t.Errorf("fields %v", f)
	}
}

func TestMerge(t *testing.T) {
	a, b := richPDF(), richPDF()
	out, err := Merge([]Source{src(a), src(testutil.BlankXrefStreamPDF()), src(b)})
	if err != nil {
		t.Fatal(err)
	}
	rdr, pages := open(t, out)
	if len(pages) != 7 {
		t.Fatalf("%d pages", len(pages))
	}
	if got := pageText(t, rdr, pages[3]); got != "Refulgo eSign test document" {
		t.Errorf("page 4 %q", got)
	}
	if f := fieldNames(rdr); !slices.Equal(f, []string{"Name", "City", "Name_2", "City_2"}) {
		t.Errorf("fields %v", f)
	}
	if v := pages[5].Key("Annots").Index(0).Key("V").Text(); v != "Ada" {
		t.Errorf("merged field value %q", v)
	}
	// Unnamed sources: their bookmarks one after the other.
	if got := outlineOf(t, rdr); len(got) != 6 || got[3] != "Chapter 1 → Page 1" {
		t.Errorf("bookmarks %v", got)
	}

	// Named (as the app merges files): each file's under its name.
	out, err = Merge([]Source{{R: bytes.NewReader(a), Size: int64(len(a)), Name: "Contract"}, {R: bytes.NewReader(b), Size: int64(len(b)), Name: "Annex"}})
	if err != nil {
		t.Fatal(err)
	}
	rdr, _ = open(t, out)
	want := []string{
		"Contract → Page 1", "Contract/Chapter 1 → Page 1", "Contract/Chapter 2 → Page 2", "Contract/Chapter 3 → Page 3",
		"Annex → Page 1", "Annex/Chapter 1 → Page 1", "Annex/Chapter 2 → Page 2", "Annex/Chapter 3 → Page 3",
	}
	if got := outlineOf(t, rdr); !slices.Equal(got, want) {
		t.Errorf("bookmarks %v, want %v", got, want)
	}
	if n := rdr.Trailer().Key("Root").Key("Outlines").Key("First").Key("Count").Int64(); n != -3 {
		t.Errorf("file entry count %d, want -3 (closed)", n)
	}
}

// A bookmark to a page left out gives way to its own bookmarks; named
// destinations are resolved.
func TestOutlinePrune(t *testing.T) {
	var d pdfwrite.Document
	cat, tree, p1, p2, root, chap, sec, named := d.Reserve(), d.Reserve(), d.Reserve(), d.Reserve(), d.Reserve(), d.Reserve(), d.Reserve(), d.Reserve()
	for i, p := range []int{p1, p2} {
		content := fmt.Sprintf("BT /F1 18 Tf 72 760 Td (Page %d) Tj ET", i+1)
		c := d.Add(fmt.Sprintf("<< /Length %d >>\nstream\n%s\nendstream", len(content), content))
		d.Set(p, fmt.Sprintf("<< /Type /Page /Parent %d 0 R /MediaBox [0 0 595 842] /Contents %d 0 R >>", tree, c))
	}
	d.Set(tree, fmt.Sprintf("<< /Type /Pages /Kids [%d 0 R %d 0 R] /Count 2 >>", p1, p2))
	d.Set(chap, fmt.Sprintf("<< /Title (Chapter) /Parent %d 0 R /Next %d 0 R /First %d 0 R /Last %d 0 R /Count 1 /A << /S /GoTo /D [%d 0 R /Fit] >> >>", root, named, sec, sec, p1))
	d.Set(sec, fmt.Sprintf("<< /Title (Section) /Parent %d 0 R /Dest [%d 0 R /XYZ 0 800 0] >>", chap, p2))
	d.Set(named, fmt.Sprintf("<< /Title (Named) /Parent %d 0 R /Prev %d 0 R /Dest (end) >>", root, chap))
	d.Set(root, fmt.Sprintf("<< /Type /Outlines /First %d 0 R /Last %d 0 R /Count 2 >>", chap, named))
	dests := d.Add(fmt.Sprintf("<< /Names [(end) [%d 0 R /Fit]] >>", p2))
	d.Set(cat, fmt.Sprintf("<< /Type /Catalog /Pages %d 0 R /Outlines %d 0 R /Names << /Dests %d 0 R >> >>", tree, root, dests))
	doc := d.Bytes(cat, "")

	out, err := Organize([]Source{src(doc)}, []PageRef{{Page: 1}})
	if err != nil {
		t.Fatal(err)
	}
	rdr, _ := open(t, out)
	if got, want := outlineOf(t, rdr), []string{"Section → Page 2", "Named → Page 2"}; !slices.Equal(got, want) {
		t.Errorf("bookmarks %v, want %v", got, want)
	}
	if n := rdr.Trailer().Key("Root").Key("Outlines").Key("Count").Int64(); n != 2 {
		t.Errorf("count %d", n)
	}
}

// outlineOf lists the bookmarks as "Parent/Title → page text".
func outlineOf(t *testing.T, rdr *pdf.Reader) []string {
	t.Helper()
	var out []string
	var walk func(item pdf.Value, prefix string, depth int)
	walk = func(item pdf.Value, prefix string, depth int) {
		for n := 0; item.Kind() == pdf.Dict && n < 100 && depth < 10; n, item = n+1, item.Key("Next") {
			title := prefix + item.Key("Title").Text()
			dest := item.Key("Dest")
			if dest.IsNull() {
				dest = item.Key("A").Key("D")
			}
			out = append(out, title+" → "+pageText(t, rdr, dest.Index(0)))
			walk(item.Key("First"), title+"/", depth+1)
		}
	}
	walk(rdr.Trailer().Key("Root").Key("Outlines").Key("First"), "", 0)
	return out
}

func TestMergeLatestRevision(t *testing.T) {
	// A document with a later revision: only the latest is copied.
	doc := testutil.EditPageContent(t, testutil.BlankPDF())
	out, err := Merge([]Source{src(doc), src(doc)})
	if err != nil {
		t.Fatal(err)
	}
	rdr, pages := open(t, out)
	if len(pages) != 2 {
		t.Fatalf("%d pages", len(pages))
	}
	_, orig := open(t, doc)
	want := pageText(t, nil, orig[0])
	if got := pageText(t, rdr, pages[1]); got != want {
		t.Errorf("page %q, want %q", got, want)
	}
	if bytes.Count(out, []byte("%%EOF")) != 1 {
		t.Error("output has more than one revision")
	}
}

func TestSplit(t *testing.T) {
	parts, err := Split(src(richPDF()), []Range{{1, 2}, {3, 3}})
	if err != nil {
		t.Fatal(err)
	}
	if len(parts) != 2 {
		t.Fatalf("%d parts", len(parts))
	}
	rdr, pages := open(t, parts[1])
	if len(pages) != 1 || pageText(t, rdr, pages[0]) != "Page 3" {
		t.Error("second part is not page 3")
	}
	// The bookmarks, read once, kept per part for its pages.
	if got := outlineOf(t, rdr); !slices.Equal(got, []string{"Chapter 3 → Page 3"}) {
		t.Errorf("second part's bookmarks %v", got)
	}
	if rdr, _ := open(t, parts[0]); len(outlineOf(t, rdr)) != 2 {
		t.Errorf("first part's bookmarks %v", outlineOf(t, rdr))
	}
	if f := fieldNames(rdr); !slices.Equal(f, []string{"City"}) {
		t.Errorf("fields %v", f)
	}
}

func TestRefusesSigned(t *testing.T) {
	pki := testutil.NewPKI(t)
	signed := pki.Sign(t, testutil.BlankPDF(), testutil.SignOptions{})
	if _, err := Organize([]Source{src(signed)}, []PageRef{{Page: 0}}); !errors.Is(err, ErrSigned) {
		t.Errorf("signed: %v", err)
	}
	if _, err := Merge([]Source{src(testutil.BlankPDF()), src(signed)}); !errors.Is(err, ErrSigned) {
		t.Errorf("merge with signed: %v", err)
	}
	// An empty signature field is fine.
	if err := Check(bytes.NewReader(testutil.BlankSigFieldPDF()), int64(len(testutil.BlankSigFieldPDF()))); err != nil {
		t.Errorf("empty field: %v", err)
	}
}

func TestBadPages(t *testing.T) {
	doc := testutil.BlankPDF()
	for _, p := range [][]PageRef{nil, {{Page: 1}}, {{Src: 1}}, {{Rotate: 45}}} {
		if _, err := Organize([]Source{src(doc)}, p); err == nil {
			t.Errorf("%v accepted", p)
		}
	}
}

func TestParseRanges(t *testing.T) {
	got, err := ParseRanges(" 1-3, 5,7- ", 9)
	if err != nil {
		t.Fatal(err)
	}
	if want := []Range{{1, 3}, {5, 5}, {7, 9}}; !slices.Equal(got, want) {
		t.Errorf("%v, want %v", got, want)
	}
	for _, bad := range []string{"", "0", "3-2", "1-10", "a", "2-x"} {
		if _, err := ParseRanges(bad, 9); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
}

// openWith opens an encrypted document with its password.
func openWith(t *testing.T, doc []byte, pw string) (*pdf.Reader, []pdf.Value) {
	t.Helper()
	once := false
	rdr, err := pdf.NewReaderEncrypted(bytes.NewReader(doc), int64(len(doc)), func() string {
		if once {
			return ""
		}
		once = true
		return pw
	})
	if err != nil {
		t.Fatal(err)
	}
	return rdr, pdfsig.Pages(rdr)
}

func TestEncrypted(t *testing.T) {
	h, err := pdfcrypt.New("user", "owner", pdfcrypt.Perms{Print: pdfcrypt.PrintHigh, Assemble: true})
	if err != nil {
		t.Fatal(err)
	}
	doc := richPDFWith(h)
	if _, err := Organize([]Source{src(doc)}, []PageRef{{Page: 0}}); !errors.Is(err, ErrLocked) {
		t.Fatalf("locked: %v", err)
	}
	pdfread.Keep("pages-test", bytes.NewReader(doc), int64(len(doc)), "user")
	defer pdfread.Drop("pages-test")

	// The pages reversed: still encrypted, with the same passwords.
	out, err := Organize([]Source{src(doc)}, []PageRef{{Page: 2}, {Page: 1}, {Page: 0}})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := pdf.NewReader(bytes.NewReader(out), int64(len(out))); err == nil {
		t.Fatal("the result opens without a password")
	}
	rdr, pages := openWith(t, out, "user")
	var got []string
	for _, p := range pages {
		got = append(got, pageText(t, rdr, p))
	}
	if !slices.Equal(got, []string{"Page 3", "Page 2", "Page 1"}) {
		t.Fatalf("pages %q", got)
	}
	// The image's bytes survive the decryption and encryption.
	if data := pages[1].Key("Resources").Key("XObject").Key("Im0"); !bytes.Equal(rawOf(t, rdr, out, data), jpeg) {
		t.Fatal("image bytes changed")
	}
	if title := rdr.Trailer().Key("Info").Key("Title").Text(); title != "Rich" {
		t.Fatalf("title %q", title)
	}
	if c, err := pdfcrypt.Open(rdr, "owner"); err != nil || c.Perms != h.Perms {
		t.Fatalf("protection: %+v %v", c, err)
	}

	// Its pages go only into a document keeping its protection: not after
	// a plain one's, but after its own copy's.
	if _, err := Merge([]Source{src(testutil.BlankPDF()), src(doc)}); !errors.Is(err, ErrProtectedSource) {
		t.Fatalf("merged after a plain document: %v", err)
	}
	if _, err := Merge([]Source{src(doc), src(out)}); err != nil {
		t.Fatalf("merged with its copy: %v", err)
	}

	// Written plain on request, and with new protection.
	plain, err := Assemble([]Source{src(doc)}, []PageRef{{Page: 0}}, Options{Plain: true})
	if err != nil {
		t.Fatal(err)
	}
	if rdr, pages := open(t, plain); rdr.IsEncrypted() || pageText(t, rdr, pages[0]) != "Page 1" {
		t.Fatal("not plain")
	}
	h2, _ := pdfcrypt.New("new", "new owner", pdfcrypt.Perms{})
	again, err := Assemble([]Source{src(plain)}, []PageRef{{Page: 0}}, Options{Protect: h2})
	if err != nil {
		t.Fatal(err)
	}
	if rdr, pages := openWith(t, again, "new"); pageText(t, rdr, pages[0]) != "Page 1" {
		t.Fatal("new protection")
	}
}

func TestEncryptedPermissions(t *testing.T) {
	h, _ := pdfcrypt.New("", "owner", pdfcrypt.Perms{Print: pdfcrypt.PrintHigh})
	doc := richPDFWith(h)
	if _, err := Organize([]Source{src(doc)}, []PageRef{{Page: 0}}); !errors.Is(err, ErrPermissions) {
		t.Fatalf("no permission: %v", err)
	}
	pdfread.Keep("pages-perm", bytes.NewReader(doc), int64(len(doc)), "owner")
	defer pdfread.Drop("pages-perm")
	if _, err := Organize([]Source{src(doc)}, []PageRef{{Page: 0}}); err != nil {
		t.Fatalf("with the permissions password: %v", err)
	}
}

// rawOf reads a stream's stored data from doc, decrypted.
func rawOf(t *testing.T, rdr *pdf.Reader, doc []byte, v pdf.Value) []byte {
	t.Helper()
	data, err := rawData(bytes.NewReader(doc), v)
	if err != nil {
		t.Fatal(err)
	}
	h, err := pdfcrypt.Open(rdr, "user")
	if err != nil {
		t.Fatal(err)
	}
	p := v.GetPtr()
	out, err := h.Decrypt(int(p.GetID()), int(p.GetGen()), data)
	if err != nil {
		t.Fatal(err)
	}
	return out
}
