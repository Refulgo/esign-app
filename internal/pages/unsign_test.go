package pages

import (
	"bytes"
	"context"
	"crypto/x509"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Refulgo/esign-app/internal/pdfsig"
	"github.com/Refulgo/esign-app/internal/sign"
	"github.com/Refulgo/esign-app/internal/testutil"
	"github.com/digitorus/pdf"
)

// signedWithInitials is a three-page document (the second page turned)
// with an empty signature field "Approval" on the last page, signed on
// the second page with initials on the others.
func signedWithInitials(t *testing.T) []byte {
	t.Helper()
	p := testutil.NewPKI(t)
	doc := testutil.PagesPDF(true, 0, 90, 0)
	tail, _, err := sign.Sign(context.Background(), bytes.NewReader(doc), int64(len(doc)), sign.Request{
		Identity: sign.Identity{Cert: p.Signer, Chain: []*x509.Certificate{p.Intermediate, p.Root}, Signer: p.SignerKey},
		Page:     2, Rect: [4]float64{72, 500, 292, 560},
		Initials: &sign.Initials{Text: "AB"},
	})
	if err != nil {
		t.Fatal(err)
	}
	return append(bytes.Clone(doc), tail...)
}

func TestUnsign(t *testing.T) {
	doc := signedWithInitials(t)
	before, err := pdfsig.Read(bytes.NewReader(doc), int64(len(doc)))
	if err != nil {
		t.Fatal(err)
	}
	if signed, _ := pdfsig.Summary(before); signed != 1 || before[0].Initials == "" {
		t.Fatalf("fixture: %d signed, initials %q", signed, before[0].Initials)
	}

	out, err := Unsign(src(doc))
	if err != nil {
		t.Fatal(err)
	}
	if dir := os.Getenv("RDSESIGN_UNSIGN_OUT"); dir != "" {
		os.WriteFile(filepath.Join(dir, "signed.pdf"), doc, 0o644)
		os.WriteFile(filepath.Join(dir, "unsigned.pdf"), out, 0o644)
	}
	if n := bytes.Count(out, []byte("%%EOF")); n != 1 {
		t.Fatalf("%d revisions", n)
	}
	rdr, pages := open(t, out)
	fields := pdfsig.ReadWith(rdr, bytes.NewReader(out), int64(len(out)))
	if signed, empty := pdfsig.Summary(fields); signed != 0 || len(empty) != 1 || empty[0].Name != "Approval" {
		t.Fatalf("fields after: %d signed, %+v", signed, empty)
	}
	if err := CheckRewrite(rdr, fields); err != nil {
		t.Fatalf("still refused: %v", err)
	}
	root := rdr.Trailer().Key("Root")
	if !root.Key("Perms").IsNull() || !root.Key("DSS").IsNull() {
		t.Fatal("signature entries kept in the catalog")
	}
	list := root.Key("AcroForm").Key("Fields")
	for i := 0; i < list.Len(); i++ {
		if f := list.Index(i); f.Key(pdfsig.InitialsKey).Text() != "" || f.Key("FT").Name() == "Sig" && f.Key("T").Text() != "Approval" {
			t.Fatalf("field %q kept", f.Key("T").Text())
		}
	}
	// An empty field is left to sign.
	if root.Key("AcroForm").Key("SigFlags").IsNull() {
		t.Fatal("SigFlags dropped with a signature field left")
	}

	// Every page shows what was on it: the signature on the second, the
	// initials on the others, as form XObjects drawn after the content.
	if len(pages) != 3 {
		t.Fatalf("%d pages", len(pages))
	}
	for i, p := range pages {
		annots := p.Key("Annots")
		for j := 0; j < annots.Len(); j++ {
			if a := annots.Index(j); a.Key("Subtype").Name() == "Widget" && a.Key("T").Text() != "Approval" && a.Key("Parent").Key("T").Text() != "Approval" {
				t.Fatalf("page %d: a widget kept", i+1)
			}
		}
		c := p.Key("Contents")
		if c.Kind() != pdf.Array || c.Len() < 3 {
			t.Fatalf("page %d: contents %v", i+1, c)
		}
		first, _ := io.ReadAll(c.Index(0).Reader())
		last, _ := io.ReadAll(c.Index(c.Len() - 1).Reader())
		if strings.TrimSpace(string(first)) != "q" || !strings.HasPrefix(string(last), "Q\n") || !strings.Contains(string(last), "cm /RDSFlat1 Do Q") {
			t.Fatalf("page %d: %q … %q", i+1, first, last)
		}
		x := p.Key("Resources").Key("XObject").Key("RDSFlat1")
		if x.Kind() != pdf.Stream || x.Key("Subtype").Name() != "Form" || x.Key("BBox").Len() != 4 {
			t.Fatalf("page %d: appearance %v", i+1, x)
		}
		if got := pageText(t, rdr, p); got != "Refulgo eSign test document" {
			t.Fatalf("page %d: content lost", i+1)
		}
		if p.Key("Resources").Key("Font").Kind() != pdf.Dict {
			t.Fatalf("page %d: fonts lost", i+1)
		}
	}
}

// A document left without signature fields has no form.
func TestUnsignWholeForm(t *testing.T) {
	p := testutil.NewPKI(t)
	doc := p.Sign(t, testutil.BlankPDF(), testutil.SignOptions{Certify: 2, Invisible: true})
	out, err := Unsign(src(doc))
	if err != nil {
		t.Fatal(err)
	}
	rdr, pages := open(t, out)
	root := rdr.Trailer().Key("Root")
	if !root.Key("AcroForm").IsNull() || !root.Key("Perms").IsNull() {
		t.Fatalf("form %v perms %v", root.Key("AcroForm"), root.Key("Perms"))
	}
	if pages[0].Key("Annots").Len() != 0 {
		t.Fatal("widget kept")
	}
}

// Status layers are copied empty, with their box.
func TestUnsignBlank(t *testing.T) {
	doc := signedWithInitials(t)
	fields, _ := pdfsig.Read(bytes.NewReader(doc), int64(len(doc)))
	f := fields[0]
	opt := Options{Flatten: map[pdf.Ptr]bool{}}
	for _, w := range f.Widgets {
		opt.Flatten[w.GetPtr()] = true
	}
	ap := f.Widget.Key("AP").Key("N")
	opt.Stream = emptyForms(map[pdf.Ptr]bool{ap.GetPtr(): true})
	out, err := Assemble([]Source{src(doc)}, []PageRef{{Page: 1}}, opt)
	if err != nil {
		t.Fatal(err)
	}
	_, pages := open(t, out)
	x := pages[0].Key("Resources").Key("XObject").Key("RDSFlat1")
	data, _ := io.ReadAll(x.Reader())
	if len(bytes.TrimSpace(data)) != 0 || x.Key("BBox").Index(2).Float64() != ap.Key("BBox").Index(2).Float64() {
		t.Fatalf("blank: %q %v", data, x.Key("BBox"))
	}
}

func TestUnsignRefusesUnsigned(t *testing.T) {
	if _, err := Unsign(src(testutil.BlankSigFieldPDF())); !errors.Is(err, ErrNotSigned) {
		t.Fatalf("unsigned: %v", err)
	}
}

func TestFormPlacement(t *testing.T) {
	for _, c := range []struct {
		name          string
		bbox, m, rect []float64
		want          [6]float64
	}{
		{"identity", []float64{0, 0, 100, 50}, nil, []float64{10, 20, 110, 70}, [6]float64{1, 0, 0, 1, 10, 20}},
		{"scaled", []float64{0, 0, 100, 50}, nil, []float64{0, 0, 200, 25}, [6]float64{2, 0, 0, 0.5, 0, 0}},
		{"offset box", []float64{5, 5, 105, 55}, []float64{1, 0, 0, 1, 0, 0}, []float64{20, 10, 0, 60}, [6]float64{0.2, 0, 0, 1, -1, 5}},
		// Turned 90° (a widget on a rotated page): the box becomes 50 × 100.
		{"rotated", []float64{0, 0, 100, 50}, []float64{0, 1, -1, 0, 0, 0}, []float64{0, 0, 50, 100}, [6]float64{1, 0, 0, 1, 50, 0}},
	} {
		got, ok := formPlacement(c.bbox, c.m, c.rect)
		if !ok || got != c.want {
			t.Errorf("%s: %v %v, want %v", c.name, got, ok, c.want)
		}
	}
	if _, ok := formPlacement([]float64{0, 0, 0, 10}, nil, []float64{0, 0, 10, 10}); ok {
		t.Error("empty box placed")
	}
}
