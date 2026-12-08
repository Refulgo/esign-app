package fonts_test

import (
	"bytes"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Refulgo/esign-app/internal/fonts"
	"github.com/Refulgo/esign-app/internal/pdfwrite"
	"github.com/digitorus/pdf"
)

func arial(t *testing.T) *fonts.Family {
	t.Helper()
	fm := fonts.Lookup("arial")
	if fm == nil {
		t.Skip("Arial is not installed")
	}
	return fm
}

// Installed families are found by name, each style in its own face; a
// family of another weight (Arial Black) is not Arial's bold.
func TestLookup(t *testing.T) {
	fm := arial(t)
	regular, bold, italic := fm.Face(false, false), fm.Face(true, false), fm.Face(false, true)
	if regular == nil || regular.Bold || regular.Italic || regular.PostScriptName != "ArialMT" {
		t.Fatalf("regular %+v", regular)
	}
	if bold == nil || !bold.Bold || bold.PostScriptName != "Arial-BoldMT" {
		t.Errorf("bold %+v", bold)
	}
	if italic == nil || !italic.Italic {
		t.Errorf("italic %+v", italic)
	}
	if fonts.Lookup("No Such Family") != nil {
		t.Error("a family that is not installed")
	}
	// Arial's widths are Helvetica's.
	g, ok := regular.Glyph('W')
	if !ok || regular.Advance(g) < 0.943 || regular.Advance(g) > 0.945 {
		t.Errorf("W: glyph %d, advance %v", g, regular.Advance(g))
	}
	if g, ok := regular.Glyph('ș'); !ok || g == 0 {
		t.Error("no ș")
	}
}

// A subset keeps the glyphs drawn and empties the others; the embedded
// font draws text that can be read back.
func TestEmbed(t *testing.T) {
	face := arial(t).Face(false, false)
	e := fonts.NewEmbedding(face)
	codes := e.Encode("Iași, România")
	if len(codes) != 2*len([]rune("Iași, România")) {
		t.Fatalf("%d bytes of codes", len(codes))
	}
	sub, err := face.Subset([]uint16{36})
	if err != nil {
		t.Fatal(err)
	}
	again, err := fonts.Parse(sub, 0)
	if err != nil {
		t.Fatalf("the subset does not read: %v", err)
	}
	if again.Advance(36) != face.Advance(36) || again.PostScriptName != face.PostScriptName {
		t.Error("the subset's metrics differ")
	}
	if len(sub) > 200_000 {
		t.Errorf("a one-glyph subset of %d bytes", len(sub))
	}

	// A one-page document drawing the text in the embedded font.
	var doc pdfwrite.Document
	add := func(body string) string { return pdfwrite.ObjRef(doc.Add(body)) }
	font, err := e.Write(add)
	if err != nil {
		t.Fatal(err)
	}
	content := add(pdfwrite.Stream("", []byte("BT /E1 12 Tf 72 700 Td "+fonts.Hex(codes)+" Tj ET")))
	pages := doc.Reserve()
	page := add("<< /Type /Page /Parent " + pdfwrite.ObjRef(pages) + " /MediaBox [0 0 595 842] /Contents " + content + " /Resources << /Font << /E1 " + font + " >> >> >>")
	doc.Set(pages, "<< /Type /Pages /Kids ["+page+"] /Count 1 >>")
	out := doc.Bytes(doc.Add("<< /Type /Catalog /Pages "+pdfwrite.ObjRef(pages)+" >>"), "")
	if dir := os.Getenv("FONTS_OUT"); dir != "" {
		os.WriteFile(filepath.Join(dir, "embedded.pdf"), out, 0o600)
	}
	rdr, err := pdf.NewReader(bytes.NewReader(out), int64(len(out)))
	if err != nil {
		t.Fatal(err)
	}
	// (The reader does not decode Identity-H: the codes, and the CMap
	// giving their text.)
	var text strings.Builder
	for _, tx := range rdr.Page(1).Content().Text {
		text.WriteString(tx.S)
	}
	if text.String() != string(codes) {
		t.Errorf("codes %q, want %q", text.String(), codes)
	}
	f := rdr.Page(1).Resources().Key("Font").Key("E1")
	if f.Key("Subtype").Name() != "Type0" || f.Key("DescendantFonts").Index(0).Key("FontDescriptor").Key("FontFile2").Kind() != pdf.Stream {
		t.Fatal("no embedded font")
	}
	cmap, _ := io.ReadAll(f.Key("ToUnicode").Reader())
	if g, _ := face.Glyph('ș'); !strings.Contains(string(cmap), fmt.Sprintf("<%04X> <0219>", g)) {
		t.Errorf("ToUnicode:\n%s", cmap)
	}
}
