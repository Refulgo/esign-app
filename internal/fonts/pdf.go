package fonts

import (
	"bytes"
	"crypto/sha256"
	"fmt"
	"maps"
	"math"
	"slices"
	"strings"
	"unicode/utf16"

	"github.com/Refulgo/esign-app/internal/pdfwrite"
)

// Embedding collects the glyphs a document draws in a face, then embeds
// them: a subset of the font as a Type0 font, Identity-H encoded (each
// glyph a two-byte code, its glyph number), with /ToUnicode so the text
// can be copied.
type Embedding struct {
	face *Face
	used map[uint16]rune // glyph → the character it was drawn for
}

// NewEmbedding starts an embedding of face f.
func NewEmbedding(f *Face) *Embedding { return &Embedding{face: f, used: map[uint16]rune{}} }

// Encode returns the codes drawing s, recording its glyphs.
func (e *Embedding) Encode(s string) []byte {
	out := make([]byte, 0, 2*len(s))
	for _, r := range s {
		g := e.face.GlyphOrBase(r)
		if _, ok := e.used[g]; !ok && g != 0 {
			e.used[g] = r
		}
		out = append(out, byte(g>>8), byte(g))
	}
	return out
}

// Hex is a byte string as a PDF hex string.
func Hex(b []byte) string { return fmt.Sprintf("<%X>", b) }

// Write adds the font's objects (add adds an object body and returns a
// reference to it) and returns the reference of the font dictionary.
func (e *Embedding) Write(add func(body string) string) (string, error) {
	f := e.face
	glyphs := slices.Sorted(maps.Keys(e.used))
	sub, err := f.Subset(glyphs)
	if err != nil {
		return "", err
	}
	base := subsetTag(f.PostScriptName, glyphs) + "+" + psName(f.PostScriptName)
	flags := 32 // nonsymbolic
	if f.Italic || f.ItalicAngle != 0 {
		flags |= 64
	}
	file := add(pdfwrite.FlateStream(fmt.Sprintf("/Length1 %d", len(sub)), sub))
	desc := add(fmt.Sprintf("<< /Type /FontDescriptor /FontName /%s /Flags %d /FontBBox [%s] /ItalicAngle %s /Ascent %s /Descent %s /CapHeight %s /StemV 80 /FontFile2 %s >>",
		base, flags, pdfwrite.Nums(f.BBox[:]), num(f.ItalicAngle), num(f.Ascent), num(f.Descent), num(f.CapHeight), file))
	var w strings.Builder
	w.WriteString("[")
	for _, g := range glyphs {
		fmt.Fprintf(&w, " %d [%s]", g, num(math.Round(f.Advance(g)*1000)))
	}
	w.WriteString(" ]")
	cid := add(fmt.Sprintf("<< /Type /Font /Subtype /CIDFontType2 /BaseFont /%s /CIDSystemInfo << /Registry (Adobe) /Ordering (Identity) /Supplement 0 >> /FontDescriptor %s /DW %s /W %s /CIDToGIDMap /Identity >>",
		base, desc, num(math.Round(f.Advance(0)*1000)), w.String()))
	toUni := add(pdfwrite.FlateStream("", ToUnicode(e.used)))
	return add(fmt.Sprintf("<< /Type /Font /Subtype /Type0 /BaseFont /%s /Encoding /Identity-H /DescendantFonts [%s] /ToUnicode %s >>", base, cid, toUni)), nil
}

// subsetTag is the six capital letters a subset's name starts with,
// from its glyphs.
func subsetTag(name string, glyphs []uint16) string {
	h := sha256.New()
	h.Write([]byte(name))
	for _, g := range glyphs {
		h.Write([]byte{byte(g >> 8), byte(g)})
	}
	sum := h.Sum(nil)
	tag := make([]byte, 6)
	for i := range tag {
		tag[i] = 'A' + sum[i]%26
	}
	return string(tag)
}

// psName keeps the characters a PDF name may hold unescaped.
func psName(s string) string {
	var b strings.Builder
	for _, r := range s {
		if r > 32 && r < 127 && !strings.ContainsRune("()<>[]{}/%#", r) {
			b.WriteRune(r)
		}
	}
	if b.Len() == 0 {
		return "Font"
	}
	return b.String()
}

func num(v float64) string { return pdfwrite.Nums([]float64{v}) }

// ToUnicode is the CMap giving the text of each two-byte code.
func ToUnicode(used map[uint16]rune) []byte {
	var b bytes.Buffer
	b.WriteString("/CIDInit /ProcSet findresource begin\n12 dict begin\nbegincmap\n" +
		"/CIDSystemInfo << /Registry (Adobe) /Ordering (UCS) /Supplement 0 >> def\n" +
		"/CMapName /Adobe-Identity-UCS def\n/CMapType 2 def\n" +
		"1 begincodespacerange\n<0000> <FFFF>\nendcodespacerange\n")
	glyphs := slices.Sorted(maps.Keys(used))
	for start := 0; start < len(glyphs); start += 100 {
		end := min(start+100, len(glyphs))
		fmt.Fprintf(&b, "%d beginbfchar\n", end-start)
		for _, g := range glyphs[start:end] {
			var dst strings.Builder
			for _, u := range utf16.Encode([]rune{used[g]}) {
				fmt.Fprintf(&dst, "%04X", u)
			}
			fmt.Fprintf(&b, "<%04X> <%s>\n", g, dst.String())
		}
		b.WriteString("endbfchar\n")
	}
	b.WriteString("endcmap\nCMapName currentdict /CMap defineresource pop\nend\nend\n")
	return b.Bytes()
}
