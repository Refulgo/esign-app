package appearance

import (
	"bytes"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Refulgo/esign-app/internal/pdfsig"
	"github.com/Refulgo/esign-app/internal/testutil"
	"github.com/digitorus/pdf"
)

func streamText(t *testing.T, doc []byte, id uint32) string {
	t.Helper()
	rdr, err := pdf.NewReader(bytes.NewReader(doc), int64(len(doc)))
	if err != nil {
		t.Fatal(err)
	}
	v, err := rdr.GetObject(id)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := io.ReadAll(v.Reader())
	return string(b)
}

// patched returns doc followed by its patch, as the viewer sees it.
func patched(t *testing.T, doc []byte, glyphs []Glyph) []byte {
	t.Helper()
	tail, err := Patch(bytes.NewReader(doc), int64(len(doc)), glyphs)
	if err != nil {
		t.Fatal(err)
	}
	return append(bytes.Clone(doc), tail...)
}

// The patch is an incremental update: the original bytes are kept as they
// are, and readers see the new object.
func TestPatchRedefinesObject(t *testing.T) {
	doc := testutil.BlankPDF()
	l := &pdfsig.Layers{N1: pdfsig.Layer{Ptr: pdf.NewPtr(4, 0), BBox: [4]float64{0, 0, 100, 100}}}
	out := patched(t, doc, []Glyph{{Layers: l, Valid: true}})
	if got := streamText(t, out, 4); !strings.Contains(got, "RG") || strings.Contains(got, "Refulgo eSign test document") {
		t.Fatalf("object 4 not replaced: %q", got)
	}
	// Still a readable document.
	if _, err := pdf.NewReader(bytes.NewReader(out), int64(len(out))); err != nil {
		t.Fatal(err)
	}
}

func TestONRCLayers(t *testing.T) {
	doc, err := os.ReadFile(filepath.Join(testutil.RepoRoot(t), "testdata", "corpus", "ONRC.pdf"))
	if err != nil {
		t.Skip("corpus not present")
	}
	fields, err := pdfsig.Read(bytes.NewReader(doc), int64(len(doc)))
	if err != nil {
		t.Fatal(err)
	}
	var glyphs []Glyph
	for _, f := range fields {
		// Signature1 (OpenPDF) uses the layered appearance; field1 (iText) does not.
		if (f.Layers != nil) != (f.Name == "Signature1") {
			t.Errorf("%s: layers %+v", f.Name, f.Layers)
		}
		if f.Layers != nil {
			glyphs = append(glyphs, Glyph{Layers: f.Layers, Valid: true})
		}
	}
	if len(glyphs) == 0 {
		t.FailNow()
	}
	before := streamText(t, doc, glyphs[0].Layers.N1.Ptr.GetID())
	out := patched(t, doc, glyphs)
	after := streamText(t, out, glyphs[0].Layers.N1.Ptr.GetID())
	if after == before || !strings.Contains(after, "0.2 0.75 0.3 RG") {
		t.Fatalf("n1 not replaced:\nbefore %q\nafter %q", before, after)
	}
	n4 := glyphs[0].Layers.N4
	if n4 == nil {
		t.Fatal("ONRC Signature1 has an /n4 layer")
	}
	if text := streamText(t, out, n4.Ptr.GetID()); !strings.Contains(text, "(Signature valid) Tj") {
		t.Fatalf("n4: %q", text)
	}
	// The signatures still cover what they covered: fields are found as before.
	again, err := pdfsig.Read(bytes.NewReader(out), int64(len(out)))
	if err != nil || len(again) != len(fields) {
		t.Fatalf("reread: %v, %d fields", err, len(again))
	}
}
