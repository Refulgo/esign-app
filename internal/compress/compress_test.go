package compress

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"image/jpeg"
	"math/rand/v2"
	"testing"

	"github.com/Refulgo/esign-app/internal/pages"
	"github.com/Refulgo/esign-app/internal/pdfcrypt"
	"github.com/Refulgo/esign-app/internal/pdfread"
	"github.com/Refulgo/esign-app/internal/pdfwrite"
	"github.com/Refulgo/esign-app/internal/testutil"
	"github.com/digitorus/pdf"
)

// photo is w × h RGB pixels of a gradient with noise, as a scan has.
func photo(w, h int) []byte {
	r := rand.New(rand.NewPCG(1, 2))
	px := make([]byte, w*h*3)
	for y := range h {
		for x := range w {
			i := (y*w + x) * 3
			px[i] = byte(x * 255 / w)
			px[i+1] = byte(y * 255 / h)
			px[i+2] = byte(r.IntN(40) + 100)
		}
	}
	return px
}

// imagePDF is an A4 page showing a 2000 × 2000 Flate RGB image, and a
// CMYK one (left alone), encrypted with h when set.
func imagePDF(t *testing.T, h *pdfcrypt.Handler) []byte {
	var d pdfwrite.Document
	cat, pagesN := d.Reserve(), d.Reserve()
	rgb := d.Add(pdfwrite.FlateStream("/Type /XObject /Subtype /Image /Width 2000 /Height 2000 /ColorSpace /DeviceRGB /BitsPerComponent 8", photo(2000, 2000)))
	cmyk := d.Add(pdfwrite.FlateStream("/Type /XObject /Subtype /Image /Width 10 /Height 10 /ColorSpace /DeviceCMYK /BitsPerComponent 8", make([]byte, 400)))
	content := bytes.Repeat([]byte("q 500 0 0 500 50 300 cm /Im1 Do Q q 10 0 0 10 0 0 cm /Im2 Do Q\n"), 20) // uncompressed
	cs := d.Add(pdfwrite.Stream("", content))
	pg := d.Add(fmt.Sprintf("<< /Type /Page /Parent %s /MediaBox [0 0 595 842] /Resources << /XObject << /Im1 %s /Im2 %s >> >> /Contents %s >>", pdfwrite.ObjRef(pagesN), pdfwrite.ObjRef(rgb), pdfwrite.ObjRef(cmyk), pdfwrite.ObjRef(cs)))
	d.Set(pagesN, fmt.Sprintf("<< /Type /Pages /Kids [%s] /Count 1 >>", pdfwrite.ObjRef(pg)))
	d.Set(cat, fmt.Sprintf("<< /Type /Catalog /Pages %s >>", pdfwrite.ObjRef(pagesN)))
	if h == nil {
		return d.Bytes(cat, "")
	}
	doc, err := d.Encrypted(cat, fmt.Sprintf("/ID [<%x> <%x>]", h.ID0(), h.ID0()), h)
	if err != nil {
		t.Fatal(err)
	}
	return doc
}

func images(t *testing.T, doc []byte) (*pdf.Reader, pdf.Value, pdf.Value) {
	t.Helper()
	rdr, err := pdfread.Reader(bytes.NewReader(doc), int64(len(doc)))
	if err != nil {
		t.Fatal(err)
	}
	xs := rdr.Page(1).V.Key("Resources").Key("XObject")
	return rdr, xs.Key("Im1"), xs.Key("Im2")
}

func TestImages(t *testing.T) {
	doc := imagePDF(t, nil)
	var calls, total int
	out, err := Images(context.Background(), pages.Source{R: bytes.NewReader(doc), Size: int64(len(doc))}, "small", func(done, all int) { calls, total = done, all })
	if err != nil {
		t.Fatal(err)
	}
	if len(out) >= len(doc)/2 {
		t.Fatalf("%d bytes from %d", len(out), len(doc))
	}
	if calls != 2 || total != 2 {
		t.Errorf("progress %d of %d", calls, total)
	}
	_, im1, im2 := images(t, out)
	// The page's longer side, 842 pt, at 72 dpi.
	if im1.Key("Filter").Name() != "DCTDecode" || im1.Key("Width").Int64() != 842 || im1.Key("Height").Int64() != 842 || !im1.Key("DecodeParms").IsNull() {
		t.Fatalf("image: %v", im1)
	}
	// The JPEG as stored (the reader does not give DCT data).
	start := bytes.Index(out, []byte("\xff\xd8\xff"))
	if start < 0 {
		t.Fatal("no JPEG data")
	}
	b := out[start : start+int(im1.Key("Length").Int64())]
	if img, err := jpeg.Decode(bytes.NewReader(b)); err != nil || img.Bounds().Dx() != 842 {
		t.Fatalf("JPEG: %v", err)
	}
	if im2.Key("Filter").Name() != "FlateDecode" || im2.Key("Width").Int64() != 10 {
		t.Fatalf("CMYK image changed: %v", im2)
	}
	rdr, _, _ := images(t, out)
	if f := rdr.Page(1).V.Key("Contents").Key("Filter").Name(); f != "FlateDecode" {
		t.Fatalf("content stream filter %q", f)
	}
}

func TestImagesKeepsEncryption(t *testing.T) {
	h, err := pdfcrypt.New("", "owner", pdfcrypt.AllPerms)
	if err != nil {
		t.Fatal(err)
	}
	doc := imagePDF(t, h)
	out, err := Images(context.Background(), pages.Source{R: bytes.NewReader(doc), Size: int64(len(doc))}, "medium", nil)
	if err != nil {
		t.Fatal(err)
	}
	rdr, im1, _ := images(t, out)
	if !rdr.IsEncrypted() || im1.Key("Filter").Name() != "DCTDecode" || im1.Key("Width").Int64() != 1286 {
		t.Fatalf("encrypted %v, image %v", rdr.IsEncrypted(), im1)
	}
}

func TestImagesRefusesSigned(t *testing.T) {
	p := testutil.NewPKI(t)
	doc := p.Sign(t, testutil.BlankPDF(), testutil.SignOptions{})
	var r *pages.Refusal
	if _, err := Images(context.Background(), pages.Source{R: bytes.NewReader(doc), Size: int64(len(doc))}, "high", nil); !errors.As(err, &r) {
		t.Fatalf("signed: %v", err)
	}
}

func TestImagesCancelled(t *testing.T) {
	doc := imagePDF(t, nil)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := Images(ctx, pages.Source{R: bytes.NewReader(doc), Size: int64(len(doc))}, "high", nil); !errors.Is(err, context.Canceled) {
		t.Fatalf("cancelled: %v", err)
	}
}

// Images the pages do not show themselves (here an annotation's
// appearance, with a soft mask) are copied as they are: a mask must not
// become a JPEG.
func TestImagesOutsidePagesKept(t *testing.T) {
	var d pdfwrite.Document
	cat, pagesN := d.Reserve(), d.Reserve()
	mask := d.Add(pdfwrite.FlateStream("/Type /XObject /Subtype /Image /Width 1000 /Height 1000 /ColorSpace /DeviceGray /BitsPerComponent 8", photo(1000, 1000)[:1000*1000]))
	img := d.Add(pdfwrite.FlateStream(fmt.Sprintf("/Type /XObject /Subtype /Image /Width 1000 /Height 1000 /ColorSpace /DeviceRGB /BitsPerComponent 8 /SMask %s", pdfwrite.ObjRef(mask)), photo(1000, 1000)))
	ap := d.Add(pdfwrite.Stream(fmt.Sprintf("/Type /XObject /Subtype /Form /BBox [0 0 100 100] /Resources << /XObject << /I %s >> >>", pdfwrite.ObjRef(img)), []byte("q 100 0 0 100 0 0 cm /I Do Q")))
	annot := d.Add(fmt.Sprintf("<< /Type /Annot /Subtype /Stamp /Rect [0 0 100 100] /AP << /N %s >> >>", pdfwrite.ObjRef(ap)))
	pg := d.Add(fmt.Sprintf("<< /Type /Page /Parent %s /MediaBox [0 0 595 842] /Annots [%s] >>", pdfwrite.ObjRef(pagesN), pdfwrite.ObjRef(annot)))
	d.Set(pagesN, fmt.Sprintf("<< /Type /Pages /Kids [%s] /Count 1 >>", pdfwrite.ObjRef(pg)))
	d.Set(cat, fmt.Sprintf("<< /Type /Catalog /Pages %s >>", pdfwrite.ObjRef(pagesN)))
	doc := d.Bytes(cat, "")

	out, err := Images(context.Background(), pages.Source{R: bytes.NewReader(doc), Size: int64(len(doc))}, "small", nil)
	if err != nil {
		t.Fatal(err)
	}
	rdr, err := pdfread.Reader(bytes.NewReader(out), int64(len(out)))
	if err != nil {
		t.Fatal(err)
	}
	i := rdr.Page(1).V.Key("Annots").Index(0).Key("AP").Key("N").Key("Resources").Key("XObject").Key("I")
	if i.Key("Filter").Name() != "FlateDecode" || i.Key("SMask").Key("Filter").Name() != "FlateDecode" || i.Key("Width").Int64() != 1000 {
		t.Fatalf("image or mask changed: %v %v", i, i.Key("SMask"))
	}
}
