package xfa

import (
	"strings"
	"unicode/utf8"

	"github.com/Refulgo/esign-app/internal/fonts"
	"github.com/Refulgo/esign-app/internal/pdfwrite"
	"golang.org/x/text/unicode/norm"
)

// Text is drawn in the typeface's installed family, else in Helvetica (the
// standard font viewers provide): its widths decide wrapping and alignment.

// lineHeight is the distance between baselines.
func lineHeight(size float64) float64 { return 1.2 * size }

// helveticaBold are Helvetica-Bold's widths (AFM) of the printable ASCII
// characters, from space.
var helveticaBold = [95]int{
	278, 333, 474, 556, 556, 889, 722, 238, 333, 333, 389, 584, 278, 333, 278, 278, // space – /
	556, 556, 556, 556, 556, 556, 556, 556, 556, 556, 333, 333, 584, 584, 584, 611, // 0 – ?
	975, 722, 722, 722, 722, 667, 611, 778, 722, 278, 556, 722, 611, 833, 722, 778, // @ – O
	667, 778, 722, 667, 611, 722, 667, 944, 667, 667, 611, 333, 278, 333, 584, 556, // P – _
	333, 556, 611, 556, 611, 556, 333, 611, 611, 278, 278, 556, 278, 889, 611, 611, // ` – o
	611, 611, 389, 556, 333, 611, 556, 778, 556, 556, 500, 389, 280, 389, 584, // p – ~
}

// helvetica are Helvetica's widths of the printable ASCII characters, as
// pdfwrite's encoder measures them.
var helvetica = func() (w [95]float64) {
	e := pdfwrite.NewEncoder()
	for c := range w {
		w[c] = e.Width([]byte{byte(32 + c)})
	}
	return w
}()

// glyphWidth is a character's advance at size 1, in f's family in a
// style, else in Helvetica (bold or not).
func glyphWidth(r rune, f fontSpec, bold, italic bool) float64 {
	return helveticaOr(f.face(bold, italic), r, bold)
}

// helveticaOr is r's advance in face, else in Helvetica.
func helveticaOr(face *fonts.Face, r rune, bold bool) float64 {
	if face != nil {
		return face.Advance(face.GlyphOrBase(r))
	}
	if r >= 32 && r < 127 {
		if bold {
			return float64(helveticaBold[r-32]) / 1000
		}
		return helvetica[r-32]
	}
	if bold {
		// An accented letter is as wide as its base letter (ș, ț, ă).
		if d, _ := utf8.DecodeRuneInString(norm.NFD.String(string(r))); d >= 32 && d < 127 {
			return float64(helveticaBold[d-32]) / 1000
		}
	}
	e := pdfwrite.NewEncoder()
	w := e.Width(e.Encode(string(r)))
	if bold {
		w *= 1.06
	}
	return w
}

// textWidth is the advance of s at size 1 (see glyphWidth).
func textWidth(s string, f fontSpec, bold, italic bool) float64 {
	face := f.face(bold, italic) // once, not per character
	w := 0.0
	for _, r := range s {
		w += helveticaOr(face, r, bold)
	}
	return w
}

// paragraphWidth is a paragraph's width on one line.
func paragraphWidth(p paragraph, f fontSpec) float64 {
	w := 0.0
	for _, r := range p {
		w += textWidth(r.text, f, r.bold || f.bold, r.italic || f.italic)
	}
	return w * f.size * f.scale
}

// token is a word or a space of a paragraph, in its run's style.
type token struct {
	text         string
	bold, italic bool
	space        bool
	w            float64 // at the font's size
}

// wrap breaks a paragraph into lines at most width wide (one line when
// width is 0 or less), breaking at spaces; a word wider than a line has a
// line of its own.
func wrap(p paragraph, f fontSpec, width float64) [][]token {
	var toks []token
	for _, r := range p {
		bold := r.bold || f.bold
		italic := r.italic || f.italic
		var cur strings.Builder
		flush := func() {
			if cur.Len() > 0 {
				s := cur.String()
				toks = append(toks, token{text: s, bold: bold, italic: italic, w: textWidth(s, f, bold, italic) * f.size * f.scale})
				cur.Reset()
			}
		}
		for _, c := range r.text {
			if c == ' ' {
				flush()
				toks = append(toks, token{text: " ", bold: bold, italic: italic, space: true, w: glyphWidth(' ', f, bold, italic) * f.size * f.scale})
				continue
			}
			cur.WriteRune(c)
		}
		flush()
	}
	if width <= 0 {
		return [][]token{toks}
	}
	var lines [][]token
	var line []token
	lw := 0.0
	for _, t := range toks {
		if len(line) > 0 && !t.space && lw+t.w > width+0.01 && trimmedWidth(line) > 0 {
			lines = append(lines, trimRight(line))
			line, lw = nil, 0
		}
		if len(line) == 0 && t.space && len(lines) > 0 {
			continue // a wrapped line starts at its word
		}
		line = append(line, t)
		lw += t.w
	}
	return append(lines, trimRight(line))
}

func trimRight(line []token) []token {
	for len(line) > 0 && line[len(line)-1].space {
		line = line[:len(line)-1]
	}
	return line
}

func trimmedWidth(line []token) float64 {
	w := 0.0
	for _, t := range trimRight(line) {
		w += t.w
	}
	return w
}
