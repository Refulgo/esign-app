package ocr

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/Refulgo/esign-app/internal/fonts"
	"github.com/Refulgo/esign-app/internal/pdfsig"
	"github.com/Refulgo/esign-app/internal/pdfwrite"
	"github.com/digitorus/pdf"
)

// layer writes recognized words as invisible text (rendering mode 3) in a
// glyphless Type0 font: every character is a blank glyph half an em wide,
// stretched (Tz) to the word's box, and /ToUnicode gives its text, so
// search, selection and copying find what the scan shows, in any script.
type layer struct {
	cids  map[rune]int
	runes []rune // by CID - 1
	font  pdf.Ptr
	name  string // the font's resource name on the pages
}

// fontName is the font's resource name on pages that have none of that
// name yet (fontNameFor).
const fontName = "OCRText"

// fontNameFor is a font resource name none of pages uses: a page
// recognized again keeps the earlier layer's font for its text.
func fontNameFor(pages []pdf.Value) string {
	used := map[string]bool{}
	for _, p := range pages {
		res, _ := pdfsig.Inherited(p, "Resources")
		for _, k := range res.Key("Font").Keys() {
			used[k] = true
		}
	}
	name := fontName
	for n := 2; used[name]; n++ {
		name = fontName + strconv.Itoa(n)
	}
	return name
}

// charWidth is a glyph's advance, in thousandths of an em; ascent and
// descent bound the glyphs above and below the baseline. A descent of 0
// makes CoreGraphics (Preview) reject the font's metrics and leave the
// text out of the page's text.
const (
	charWidth = 500
	ascent    = 800
	descent   = -200
)

func newLayer(name string) *layer { return &layer{cids: map[rune]int{}, name: name} }

// cid is r's character code, allocated on first use.
func (l *layer) cid(r rune) int {
	if c, ok := l.cids[r]; ok {
		return c
	}
	l.runes = append(l.runes, r)
	l.cids[r] = len(l.runes)
	return len(l.runes)
}

// placed is a word's box in user space: its baseline origin X, Y, its
// direction (Cos, Sin) and its size along and across it.
type placed struct {
	X, Y, Cos, Sin, W, H float64
}

// place maps a box normalized to the page as displayed (rotated by rot,
// clockwise) back to the page's user space, where box is its crop box.
func place(box [4]float64, rot int, x, y, w, h float64) placed {
	bw, bh := box[2]-box[0], box[3]-box[1]
	dw, dh := bw, bh
	if rot == 90 || rot == 270 {
		dw, dh = bh, bw
	}
	dx, dy := x*dw, y*dh
	p := placed{W: w * dw, H: h * dh}
	switch rot {
	case 90:
		p.X, p.Y, p.Cos, p.Sin = bw-dy, dx, 0, 1
	case 180:
		p.X, p.Y, p.Cos, p.Sin = bw-dx, bh-dy, -1, 0
	case 270:
		p.X, p.Y, p.Cos, p.Sin = dy, bh-dx, 0, -1
	default:
		p.X, p.Y, p.Cos, p.Sin = dx, dy, 1, 0
	}
	p.X += box[0]
	p.Y += box[1]
	return p
}

// content is the text-showing operators for page's words; nil when it has
// none.
func (l *layer) content(page Page) []byte {
	var b bytes.Buffer
	for _, line := range page.Lines {
		// One baseline and size for the whole line: readers (PDFKit) start
		// a new line where the baseline moves, and Vision's word boxes
		// differ by a little.
		bottom, top := 1.0, 0.0
		for _, w := range line.Words {
			if w.W > 0 && w.H > 0 {
				bottom, top = min(bottom, w.Y), max(top, w.Y+w.H)
			}
		}
		if top <= bottom {
			continue
		}
		for i, w := range line.Words {
			n := utf8.RuneCountInString(w.Text)
			if n == 0 || w.W <= 0 || w.H <= 0 {
				continue
			}
			p := place(page.Box, page.Rot, w.X, bottom, w.W, top-bottom)
			if p.H < 1 || p.W < 0.5 {
				continue
			}
			var codes strings.Builder
			for _, r := range w.Text {
				fmt.Fprintf(&codes, "%04X", l.cid(r))
			}
			if i < len(line.Words)-1 {
				// Words are separated, for search and copying.
				fmt.Fprintf(&codes, "%04X", l.cid(' '))
			}
			// The font spans the descent below the baseline to the ascent
			// above it: the box holds both.
			size := p.H / (ascent - descent) * 1000
			// The baseline is above the box's bottom by the descent, "up"
			// being (-sin, cos) in user space.
			d := -descent / 1000.0 * size
			x, y := p.X-p.Sin*d, p.Y+p.Cos*d
			natural := float64(n) * charWidth / 1000 * size
			fmt.Fprintf(&b, "/%s %s Tf %s Tz %s %s %s %s %s %s Tm <%s> Tj\n", l.name, num(size), num(100*p.W/natural),
				num(p.Cos), num(p.Sin), num(-p.Sin), num(p.Cos), num(x), num(y), codes.String())
		}
	}
	if b.Len() == 0 {
		return nil
	}
	return append([]byte("BT 3 Tr\n"), append(b.Bytes(), "ET\n"...)...)
}

func num(f float64) string {
	s := strconv.FormatFloat(f, 'f', 2, 64)
	s = strings.TrimRight(strings.TrimRight(s, "0"), ".")
	if s == "-0" || s == "" {
		return "0"
	}
	return s
}

// addTo adds ops to page, after its content (kept within q … Q so its
// graphics state does not reach the text), and the font to its resources.
func (l *layer) addTo(u *pdfwrite.Update, page pdf.Value, ops []byte) error {
	if l.font.GetID() == 0 {
		l.font = u.Add("null") // written by writeFont
	}
	contents := page.Key("Contents")
	var refs []string
	if contents.Kind() == pdf.Array {
		for i := 0; i < contents.Len(); i++ {
			if c := contents.Index(i); c.Kind() == pdf.Stream {
				refs = append(refs, pdfwrite.Ref(c.GetPtr()))
			}
		}
	} else if contents.Kind() == pdf.Stream {
		refs = append(refs, pdfwrite.Ref(contents.GetPtr()))
	}
	if len(refs) > 0 {
		refs = append([]string{pdfwrite.Ref(u.Add(pdfwrite.Stream("", []byte("q\n"))))}, refs...)
		ops = append([]byte("\nQ\n"), ops...)
	}
	refs = append(refs, pdfwrite.Ref(u.Add(pdfwrite.FlateStream("", ops))))
	repl := map[string]string{"Contents": "[" + strings.Join(refs, " ") + "]"}

	res, holder := pdfsig.Inherited(page, "Resources")
	fontRef := pdfwrite.Ref(l.font)
	switch {
	case res.Kind() != pdf.Dict:
		repl["Resources"] = "<< /Font << /" + l.name + " " + fontRef + " >> >>"
	case holder.GetPtr() == page.GetPtr() || pdfwrite.Indirect(res, holder):
		// The page's own resources, or a shared resources object: add the
		// font where it is (it is harmless on pages that share it).
		font, err := u.DictWith(res, "Font", map[string]string{l.name: fontRef})
		if err != nil {
			return err
		}
		if font != "" {
			if pdfwrite.Indirect(res, page) {
				if err := u.SetWith(res, map[string]string{"Font": font}); err != nil {
					return err
				}
			} else {
				s, err := pdfwrite.SerializeWith(res, map[string]string{"Font": font})
				if err != nil {
					return err
				}
				repl["Resources"] = s
			}
		}
	default:
		// Inherited, written inside a page tree node: the page gets its own
		// copy, with the font.
		font, err := u.DictWith(res, "Font", map[string]string{l.name: fontRef})
		if err != nil {
			return err
		}
		extra := map[string]string{}
		if font != "" {
			extra["Font"] = font
		}
		s, err := pdfwrite.SerializeWith(res, extra)
		if err != nil {
			return err
		}
		repl["Resources"] = s
	}
	return u.SetWith(page, repl)
}

// writeFont writes the font, now that every character is known.
func (l *layer) writeFont(u *pdfwrite.Update) {
	file := u.Add(pdfwrite.FlateStream(fmt.Sprintf("/Length1 %d", len(glyphless)), glyphless))
	desc := u.Add(fmt.Sprintf("<< /Type /FontDescriptor /FontName /GlyphLessFont /Flags 5 /FontBBox [0 %d %d %d] /ItalicAngle 0 /Ascent %d /Descent %d /CapHeight %d /StemV 80 /FontFile2 %s >>", descent, charWidth, ascent, ascent, descent, ascent, pdfwrite.Ref(file)))
	// Every character but 0 is glyph 1, the blank one.
	gids := make([]byte, 2*(len(l.runes)+1))
	for i := 1; i <= len(l.runes); i++ {
		gids[2*i+1] = 1
	}
	gidMap := u.Add(pdfwrite.FlateStream("", gids))
	cid := u.Add(fmt.Sprintf("<< /Type /Font /Subtype /CIDFontType2 /BaseFont /GlyphLessFont /CIDSystemInfo << /Registry (Adobe) /Ordering (Identity) /Supplement 0 >> /FontDescriptor %s /DW %d /CIDToGIDMap %s >>", pdfwrite.Ref(desc), charWidth, pdfwrite.Ref(gidMap)))
	toUni := u.Add(pdfwrite.FlateStream("", l.toUnicode()))
	u.Set(l.font, fmt.Sprintf("<< /Type /Font /Subtype /Type0 /BaseFont /GlyphLessFont /Encoding /Identity-H /DescendantFonts [%s] /ToUnicode %s >>", pdfwrite.Ref(cid), pdfwrite.Ref(toUni)))
}

// toUnicode is the CMap giving each character's text.
func (l *layer) toUnicode() []byte {
	used := make(map[uint16]rune, len(l.runes))
	for i, r := range l.runes {
		used[uint16(i+1)] = r
	}
	return fonts.ToUnicode(used)
}

// glyphless is a TrueType font with two blank glyphs (.notdef and one
// for every character), half an em wide.
var glyphless = buildGlyphless()

func buildGlyphless() []byte {
	be := binary.BigEndian
	u16 := func(b *bytes.Buffer, v ...uint16) {
		for _, x := range v {
			binary.Write(b, be, x)
		}
	}
	u32 := func(b *bytes.Buffer, v ...uint32) {
		for _, x := range v {
			binary.Write(b, be, x)
		}
	}
	tables := map[string][]byte{}

	var head bytes.Buffer
	u32(&head, 0x00010000, 0x00010000, 0, 0x5F0F3CF5) // version, revision, checkSumAdjustment, magic
	u16(&head, 0x000B, 1000)                          // flags, unitsPerEm
	u32(&head, 0, 0, 0, 0)                            // created, modified
	neg := func(v int) uint16 { return uint16(int16(v)) }
	u16(&head, 0, neg(descent), charWidth, ascent) // xMin, yMin, xMax, yMax
	u16(&head, 0, 3, 2, 0, 0)                      // macStyle, lowestRecPPEM, fontDirectionHint, indexToLocFormat (short), glyphDataFormat
	tables["head"] = head.Bytes()

	var hhea bytes.Buffer
	u32(&hhea, 0x00010000)
	u16(&hhea, ascent, neg(descent), 0, charWidth, 0, 0, charWidth, 1, 0, 0, 0, 0, 0, 0, 0, 2)
	tables["hhea"] = hhea.Bytes()

	var maxp bytes.Buffer
	u32(&maxp, 0x00010000)
	u16(&maxp, 2, 0, 0, 0, 0, 2, 0, 0, 0, 0, 0, 0, 0, 0)
	tables["maxp"] = maxp.Bytes()

	var hmtx bytes.Buffer
	u16(&hmtx, charWidth, 0, charWidth, 0)
	tables["hmtx"] = hmtx.Bytes()

	var loca bytes.Buffer
	u16(&loca, 0, 0, 0) // both glyphs empty
	tables["loca"] = loca.Bytes()
	tables["glyf"] = []byte{0, 0, 0, 0} // empty glyphs; a table of length 0 reads as missing

	var cmap bytes.Buffer
	u16(&cmap, 0, 1, 3, 1)
	u32(&cmap, 12)
	u16(&cmap, 4, 24, 0, 2, 2, 0, 0, 0xFFFF, 0, 0xFFFF, 1, 0) // format 4, one segment
	tables["cmap"] = cmap.Bytes()

	// Names (family, style, full and PostScript name), in UTF-16BE for
	// Windows: CoreGraphics does not load a font without them.
	var name bytes.Buffer
	names := []struct {
		id    uint16
		value string
	}{{1, "GlyphLessFont"}, {2, "Regular"}, {4, "GlyphLessFont"}, {6, "GlyphLessFont"}}
	u16(&name, 0, uint16(len(names)), uint16(6+12*len(names)))
	var strs bytes.Buffer
	for _, n := range names {
		at := strs.Len()
		for _, r := range n.value {
			u16(&strs, uint16(r))
		}
		u16(&name, 3, 1, 0x409, n.id, uint16(strs.Len()-at), uint16(at))
	}
	name.Write(strs.Bytes())
	tables["name"] = name.Bytes()

	// OS/2 (version 4): the metrics CoreGraphics reads the ascent and
	// descent from; without it the text is left out of the page's text.
	var os2 bytes.Buffer
	u16(&os2, 4, charWidth, 400, 5, 0)                    // version, xAvgCharWidth, weight, width, fsType
	u16(&os2, 650, 600, 0, 75, 650, 600, 0, 350, 50, 300) // sub/superscript, strikeout
	u16(&os2, 0)                                          // sFamilyClass
	os2.Write(make([]byte, 10))                           // panose
	u32(&os2, 0, 0, 0, 0)                                 // unicode ranges
	os2.WriteString("NONE")                               // vendor
	u16(&os2, 0x40, 0, 0xFFFF)                            // fsSelection (regular), first and last char
	u16(&os2, ascent, neg(descent), 0, ascent, -descent)  // typo ascender, descender, line gap; win ascent, descent
	u32(&os2, 1, 0)                                       // code page ranges
	u16(&os2, 500, ascent, 0, 32, 1)                      // x height, cap height, default char, break char, max context
	tables["OS/2"] = os2.Bytes()

	var post bytes.Buffer
	u32(&post, 0x00030000, 0)
	u16(&post, 0, 0)
	u32(&post, 0, 0, 0, 0, 0)
	tables["post"] = post.Bytes()

	font, err := fonts.WriteSfnt(tables)
	if err != nil {
		panic(err) // the tables are built above
	}
	return font
}
