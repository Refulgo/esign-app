package pdfwrite

import (
	"fmt"
	"strings"

	"golang.org/x/text/encoding/charmap"
	"golang.org/x/text/unicode/norm"
)

// Text for appearance streams drawn with the standard Helvetica font (no
// font embedded). Helvetica as viewers provide it (Acrobat, Preview, PDF.js)
// also has the Latin Extended-A letters (Romanian ă, ș, ț, Polish ł, Czech
// ř, …), which WinAnsiEncoding lacks: an Encoder reaches them through a
// /Differences encoding. Other characters are drawn as their base letter.

// Encoder encodes the text of one appearance for Helvetica, assigning
// codes to the extra letters it meets; Resources then names the font with
// that encoding.
type Encoder struct {
	codes  map[rune]byte
	names  []string // glyph names of codes firstCode, firstCode+1, …
	widths map[byte]int
}

// Extra letters take codes 1–31, which WinAnsi leaves undefined and text
// never uses.
const firstCode, lastCode = 1, 31

func NewEncoder() *Encoder {
	return &Encoder{codes: map[rune]byte{}, widths: map[byte]int{}}
}

// Encode encodes s, one byte per character.
func (e *Encoder) Encode(s string) []byte {
	var out []byte
	for _, r := range s {
		if b, ok := charmap.Windows1252.EncodeRune(r); ok && b >= 32 {
			out = append(out, b)
		} else if c, ok := e.extra(r); ok {
			out = append(out, c)
		} else {
			out = append(out, baseLetter(r))
		}
	}
	return out
}

func (e *Encoder) extra(r rune) (byte, bool) {
	if c, ok := e.codes[r]; ok {
		return c, true
	}
	g, ok := latinExtended[r]
	if !ok || len(e.names) > lastCode-firstCode {
		return 0, false
	}
	c := byte(firstCode + len(e.names))
	e.codes[r], e.widths[c] = c, g.width
	e.names = append(e.names, g.name)
	return c, true
}

// baseLetter is the WinAnsi base letter of a decomposed character (ș is s +
// comma below), or "?".
func baseLetter(r rune) byte {
	if b, ok := undecomposed[r]; ok {
		return b
	}
	if d := []rune(norm.NFD.String(string(r))); len(d) > 1 {
		if b, ok := charmap.Windows1252.EncodeRune(d[0]); ok && b >= 32 {
			return b
		}
	}
	return '?'
}

// Width is the advance width of encoded text b in Helvetica, in text space
// units at size 1 (thousandths of the font size).
func (e *Encoder) Width(b []byte) float64 {
	var w float64
	for _, c := range b {
		if x, ok := e.widths[c]; ok {
			w += float64(x)
		} else {
			w += float64(helveticaWidth(c))
		}
	}
	return w / 1000
}

// Resources is a /Resources dictionary naming Helvetica as /F1, encoded as
// the text encoded so far needs.
func (e *Encoder) Resources() string {
	return "<< /Font << /F1 " + e.Font("Helvetica") + " >> >>"
}

// Font is a font dictionary for the standard font base (Helvetica or one
// of its styles, such as Helvetica-Bold), encoded as the text encoded so
// far needs.
func (e *Encoder) Font(base string) string {
	enc := "/WinAnsiEncoding"
	if len(e.names) > 0 {
		enc = fmt.Sprintf("<< /Type /Encoding /BaseEncoding /WinAnsiEncoding /Differences [%d /%s] >>", firstCode, strings.Join(e.names, " /"))
	}
	return "<< /Type /Font /Subtype /Type1 /BaseFont /" + base + " /Encoding " + enc + " >>"
}

// Literal writes encoded bytes as a PDF literal string, escaping the
// delimiters and writing control codes in octal.
func Literal(b []byte) string {
	var s strings.Builder
	s.WriteByte('(')
	for _, c := range b {
		switch c {
		case '(', ')', '\\':
			s.WriteByte('\\')
			s.WriteByte(c)
		default:
			if c < 32 {
				fmt.Fprintf(&s, "\\%03o", c)
			} else {
				s.WriteByte(c)
			}
		}
	}
	s.WriteByte(')')
	return s.String()
}

func helveticaWidth(c byte) int {
	if c >= 32 && c <= 126 {
		return helveticaASCII[c-32]
	}
	// Accented letters are as wide as their base letter.
	r := charmap.Windows1252.DecodeByte(c)
	if d := []rune(norm.NFD.String(string(r))); len(d) > 1 && d[0] >= 32 && d[0] <= 126 {
		return helveticaASCII[d[0]-32]
	}
	return 556
}

// helveticaASCII holds the Helvetica advance widths (AFM, per 1000 em) of
// the characters 32–126.
var helveticaASCII = [95]int{
	278, 278, 355, 556, 556, 889, 667, 191, 333, 333, 389, 584, 278, 333, 278, 278, // space – /
	556, 556, 556, 556, 556, 556, 556, 556, 556, 556, // 0–9
	278, 278, 584, 584, 584, 556, 1015, // : – @
	667, 667, 722, 722, 667, 611, 778, 722, 278, 500, 667, 556, 833, // A – M
	722, 778, 667, 778, 722, 667, 611, 722, 667, 944, 667, 667, 611, // N – Z
	278, 278, 278, 469, 556, 333, // [ – `
	556, 556, 500, 556, 556, 278, 556, 556, 222, 222, 500, 222, 833, // a – m
	556, 556, 556, 556, 333, 500, 278, 556, 500, 722, 500, 500, 500, // n – z
	334, 260, 334, 584, // { – ~
}

// undecomposed are letters with a stroke, which Unicode does not decompose.
var undecomposed = map[rune]byte{'Đ': 'D', 'đ': 'd', 'Ł': 'L', 'ł': 'l', 'ı': 'i', 'Ħ': 'H', 'ħ': 'h', 'Ŧ': 'T', 'ŧ': 't'}

// latinExtended maps the Latin Extended-A letters the standard Helvetica
// has to their glyph names and AFM widths. ț and ţ share tcommaaccent, as
// the standard fonts have no separate t with comma below.
var latinExtended = map[rune]struct {
	name  string
	width int
}{
	'Ā': {"Amacron", 667}, 'ā': {"amacron", 556}, 'Ă': {"Abreve", 667}, 'ă': {"abreve", 556},
	'Ą': {"Aogonek", 667}, 'ą': {"aogonek", 556}, 'Ć': {"Cacute", 722}, 'ć': {"cacute", 500},
	'Č': {"Ccaron", 722}, 'č': {"ccaron", 500}, 'Ď': {"Dcaron", 722}, 'ď': {"dcaron", 643},
	'Đ': {"Dcroat", 722}, 'đ': {"dcroat", 556}, 'Ē': {"Emacron", 667}, 'ē': {"emacron", 556},
	'Ė': {"Edotaccent", 667}, 'ė': {"edotaccent", 556}, 'Ę': {"Eogonek", 667}, 'ę': {"eogonek", 556},
	'Ě': {"Ecaron", 667}, 'ě': {"ecaron", 556}, 'Ğ': {"Gbreve", 778}, 'ğ': {"gbreve", 556},
	'Ģ': {"Gcommaaccent", 778}, 'ģ': {"gcommaaccent", 556}, 'Ī': {"Imacron", 278}, 'ī': {"imacron", 278},
	'Į': {"Iogonek", 278}, 'į': {"iogonek", 222}, 'İ': {"Idotaccent", 278}, 'ı': {"dotlessi", 278},
	'Ķ': {"Kcommaaccent", 667}, 'ķ': {"kcommaaccent", 500}, 'Ĺ': {"Lacute", 556}, 'ĺ': {"lacute", 222},
	'Ļ': {"Lcommaaccent", 556}, 'ļ': {"lcommaaccent", 222}, 'Ľ': {"Lcaron", 556}, 'ľ': {"lcaron", 299},
	'Ł': {"Lslash", 556}, 'ł': {"lslash", 222}, 'Ń': {"Nacute", 722}, 'ń': {"nacute", 556},
	'Ņ': {"Ncommaaccent", 722}, 'ņ': {"ncommaaccent", 556}, 'Ň': {"Ncaron", 722}, 'ň': {"ncaron", 556},
	'Ō': {"Omacron", 778}, 'ō': {"omacron", 556}, 'Ő': {"Ohungarumlaut", 778}, 'ő': {"ohungarumlaut", 556},
	'Ŕ': {"Racute", 722}, 'ŕ': {"racute", 333}, 'Ŗ': {"Rcommaaccent", 722}, 'ŗ': {"rcommaaccent", 333},
	'Ř': {"Rcaron", 722}, 'ř': {"rcaron", 333}, 'Ś': {"Sacute", 667}, 'ś': {"sacute", 500},
	'Ş': {"Scedilla", 667}, 'ş': {"scedilla", 500}, 'Ș': {"Scommaaccent", 667}, 'ș': {"scommaaccent", 500},
	'Ţ': {"Tcommaaccent", 611}, 'ţ': {"tcommaaccent", 278}, 'Ț': {"Tcommaaccent", 611}, 'ț': {"tcommaaccent", 278},
	'Ť': {"Tcaron", 611}, 'ť': {"tcaron", 317}, 'Ū': {"Umacron", 722}, 'ū': {"umacron", 556},
	'Ů': {"Uring", 722}, 'ů': {"uring", 556}, 'Ű': {"Uhungarumlaut", 722}, 'ű': {"uhungarumlaut", 556},
	'Ų': {"Uogonek", 722}, 'ų': {"uogonek", 556}, 'Ź': {"Zacute", 611}, 'ź': {"zacute", 500},
	'Ż': {"Zdotaccent", 611}, 'ż': {"zdotaccent", 500},
}
