package forms

import (
	"fmt"
	"math"
	"strconv"
	"strings"
	"unicode"

	"github.com/Refulgo/esign-app/internal/pdfwrite"
	"github.com/digitorus/pdf"
)

// Appearances are drawn with the standard Helvetica (pdfwrite.Encoder),
// whatever font the form names: no font is embedded, and every viewer has
// Helvetica. Check marks and radio dots use ZapfDingbats, as Acrobat's do.

// da is a parsed default appearance string (/DA).
type da struct {
	size  float64 // 0: automatic
	color string  // the colour operator, as written ("0 g", "1 0 0 rg")
}

// parseDA reads the font size and fill colour of a /DA string.
func parseDA(s string) da {
	d := da{color: "0 g"}
	toks := strings.Fields(s)
	for i, t := range toks {
		switch t {
		case "Tf":
			if i >= 1 {
				if f, err := strconv.ParseFloat(toks[i-1], 64); err == nil && f >= 0 && f < 1000 {
					d.size = f
				}
			}
		case "g", "rg", "k":
			n := map[string]int{"g": 1, "rg": 3, "k": 4}[t]
			if i >= n && numbers(toks[i-n:i]) {
				d.color = strings.Join(toks[i-n:i+1], " ")
			}
		}
	}
	return d
}

func numbers(toks []string) bool {
	for _, t := range toks {
		if f, err := strconv.ParseFloat(t, 64); err != nil || f < 0 || f > 1 {
			return false
		}
	}
	return true
}

// look is how a widget is drawn: its box (as the reader sees it, rotated
// by /MK /R), background, border and text style.
type look struct {
	w, h    float64
	rotate  int
	bg, bc  string // fill and stroke colour operators; "" for none
	bw      float64
	bstyle  string // /BS /S: S solid, D dashed, B beveled, I inset, U underline
	da      da
	caption string // /MK /CA: a check box's or radio button's symbol
}

func lookOf(widget pdf.Value, daStr string) look {
	r := readRect(widget.Key("Rect"))
	mk := widget.Key("MK")
	l := look{w: r[2] - r[0], h: r[3] - r[1], da: parseDA(daStr), bstyle: "S", bw: 1}
	if rot := mk.Key("R").Int64(); rot%90 == 0 {
		l.rotate = int((rot%360 + 360) % 360)
	}
	if l.rotate == 90 || l.rotate == 270 {
		l.w, l.h = l.h, l.w
	}
	l.bg = colorOps(mk.Key("BG"), false)
	l.bc = colorOps(mk.Key("BC"), true)
	if bs := widget.Key("BS"); bs.Kind() == pdf.Dict {
		if w := bs.Key("W"); !w.IsNull() {
			l.bw = w.Float64()
		}
		if s := bs.Key("S").Name(); s != "" {
			l.bstyle = s
		}
	} else if b := widget.Key("Border"); b.Len() >= 3 {
		l.bw = b.Index(2).Float64()
	}
	if l.bc == "" || l.bw < 0 || l.bw > min(l.w, l.h)/2 {
		l.bw = 0
	}
	l.caption = mk.Key("CA").Text()
	return l
}

// colorOps writes an /MK colour array (gray, RGB or CMYK) as a fill or
// stroke colour operator; "" for none (an empty array is transparent).
func colorOps(c pdf.Value, stroke bool) string {
	ops := map[int]string{1: "g", 3: "rg", 4: "k"}
	op, ok := ops[c.Len()]
	if !ok {
		return ""
	}
	v := make([]float64, c.Len())
	for i := range v {
		v[i] = min(max(c.Index(i).Float64(), 0), 1)
	}
	if stroke {
		op = strings.ToUpper(op)
	}
	return pdfwrite.Nums(v) + " " + op
}

// rotation turns an appearance counter-clockwise by the widget's /MK /R.
var rotation = map[int]string{90: "0 1 -1 0 0 0", 180: "-1 0 0 -1 0 0", 270: "0 -1 1 0 0 0"}

// stream is a form XObject drawing ops in the widget's box.
func (l look) stream(ops, resources string) string {
	dict := fmt.Sprintf("/Type /XObject /Subtype /Form /BBox [0 0 %s] /Resources %s", pdfwrite.Nums([]float64{round(l.w), round(l.h)}), resources)
	if m, ok := rotation[l.rotate]; ok {
		// Turned back, then moved into the widget's rectangle: the viewer
		// maps the transformed box onto /Rect.
		dict += " /Matrix [" + m + "]"
	}
	return pdfwrite.FlateStream(dict, []byte(ops))
}

// frame draws the background and border.
func (l look) frame(b *strings.Builder) {
	if l.bg != "" {
		fmt.Fprintf(b, "%s 0 0 %s re f\n", l.bg, nums(l.w, l.h))
	}
	if l.bw <= 0 {
		return
	}
	hw := l.bw / 2
	switch l.bstyle {
	case "U":
		fmt.Fprintf(b, "%s %s w 0 %s m %s l S\n", l.bc, nums(l.bw), nums(hw), nums(l.w, hw))
		return
	case "D":
		fmt.Fprintf(b, "[%s] 0 d\n", nums(3*l.bw))
	}
	fmt.Fprintf(b, "%s %s w %s %s re S\n", l.bc, nums(l.bw), nums(hw, hw), nums(l.w-l.bw, l.h-l.bw))
	if l.bstyle == "D" {
		b.WriteString("[] 0 d\n")
	}
}

// inset is the space kept between the box and its text.
func (l look) inset() float64 {
	if l.bstyle == "B" || l.bstyle == "I" {
		return 2*l.bw + 1
	}
	return l.bw + 1
}

// Helvetica's ascent and descent, per unit of font size.
const ascent, descent = 0.718, 0.207

const (
	minSize   = 4.0
	autoMax   = 12.0 // automatic size of multiline text
	leading   = 1.15
	listColor = "0.6 0.75 0.86 rg" // a list box's selected option, as Acrobat draws it
)

// textAppearance draws a text field's (or combo box's) value.
func textAppearance(l look, text string, align int, multiline bool, comb int) string {
	e := pdfwrite.NewEncoder()
	var b strings.Builder
	b.WriteString("q\n")
	l.frame(&b)
	pad := l.inset()
	innerW, innerH := l.w-2*pad, l.h-2*pad
	b.WriteString("/Tx BMC\nq\n")
	fmt.Fprintf(&b, "%s %s re W n\n", nums(pad, pad), nums(max(innerW, 0), max(innerH, 0)))
	size := l.da.size
	switch {
	case comb > 0 && text != "":
		cell := l.w / float64(comb)
		if size == 0 {
			size = max(min(innerH/leading, cell*1.2), minSize)
		}
		fmt.Fprintf(&b, "BT /F1 %s Tf %s\n", nums(size), l.da.color)
		y := (l.h-(ascent+descent)*size)/2 + descent*size
		for i, r := range []rune(text) {
			if i >= comb {
				break
			}
			c := e.Encode(string(r))
			x := float64(i)*cell + (cell-e.Width(c)*size)/2
			fmt.Fprintf(&b, "1 0 0 1 %s Tm %s Tj\n", nums(x, y), pdfwrite.Literal(c))
		}
		b.WriteString("ET\n")
	case multiline && text != "":
		if size == 0 {
			size = autoMax
			for size > minSize && float64(len(wrap(e, text, innerW-2, size)))*size*leading > innerH {
				size -= 0.5
			}
		}
		lines := wrap(e, text, innerW-2, size)
		fmt.Fprintf(&b, "BT /F1 %s Tf %s\n", nums(size), l.da.color)
		y := l.h - pad - ascent*size - 1
		for _, line := range lines {
			fmt.Fprintf(&b, "1 0 0 1 %s Tm %s Tj\n", nums(alignX(align, e.Width(line)*size, pad, l.w), y), pdfwrite.Literal(line))
			y -= size * leading
		}
		b.WriteString("ET\n")
	case text != "":
		line := e.Encode(firstLine(text))
		if size == 0 {
			size = max(innerH/leading, minSize)
			if w := e.Width(line); w > 0 {
				size = max(min(size, (innerW-2)/w), minSize)
			}
		}
		y := (l.h-(ascent+descent)*size)/2 + descent*size
		x := alignX(align, e.Width(line)*size, pad, l.w)
		fmt.Fprintf(&b, "BT /F1 %s Tf %s 1 0 0 1 %s Tm %s Tj ET\n", nums(size), l.da.color, nums(x, y), pdfwrite.Literal(line))
	}
	b.WriteString("Q\nEMC\nQ")
	return l.stream(b.String(), e.Resources())
}

// listAppearance draws a list box's options, the chosen one highlighted.
func listAppearance(l look, opts []Option, chosen int) string {
	e := pdfwrite.NewEncoder()
	var b strings.Builder
	b.WriteString("q\n")
	l.frame(&b)
	pad := l.inset()
	size := l.da.size
	if size == 0 {
		size = autoMax
	}
	row := size * leading
	visible := max(int((l.h-2*pad)/row), 1)
	top := 0
	if chosen >= visible {
		top = chosen - visible + 1
	}
	b.WriteString("/Tx BMC\nq\n")
	fmt.Fprintf(&b, "%s %s re W n\n", nums(pad, pad), nums(max(l.w-2*pad, 0), max(l.h-2*pad, 0)))
	for i := top; i < len(opts) && i < top+visible+1; i++ {
		y := l.h - pad - float64(i-top+1)*row
		if i == chosen {
			fmt.Fprintf(&b, "%s %s %s re f\n", listColor, nums(pad, y), nums(l.w-2*pad, row))
		}
		line := e.Encode(opts[i].Label)
		fmt.Fprintf(&b, "BT /F1 %s Tf %s 1 0 0 1 %s Tm %s Tj ET\n", nums(size), l.da.color, nums(pad+1, y+descent*size+(row-size)/2), pdfwrite.Literal(line))
	}
	b.WriteString("Q\nEMC\nQ")
	return l.stream(b.String(), e.Resources())
}

// Symbols of check boxes and radio buttons, in ZapfDingbats, and their
// widths (per unit of font size).
var symbols = map[string]float64{"4": 0.846, "l": 0.791, "8": 0.788, "u": 0.759, "n": 0.762, "H": 0.816}

// buttonAppearance draws a check box or radio button widget, chosen (on)
// or not.
func buttonAppearance(l look, kind string, on bool) string {
	var b strings.Builder
	b.WriteString("q\n")
	l.frame(&b)
	res := "<< >>"
	if on {
		sym := "4" // check mark
		if kind == KindRadio {
			sym = "l" // dot
		}
		if _, ok := symbols[l.caption]; ok {
			sym = l.caption
		}
		inner := min(l.w, l.h) - 2*l.inset()
		size := l.da.size
		if size == 0 {
			size = inner * 0.8
			if sym == "l" {
				size = inner * 0.6
			}
		}
		size = max(size, 1)
		w := symbols[sym] * size
		fmt.Fprintf(&b, "BT /ZaDb %s Tf %s 1 0 0 1 %s Tm (%s) Tj ET\n", nums(size), l.da.color, nums((l.w-w)/2, (l.h-0.7*size)/2), sym)
		res = "<< /Font << /ZaDb << /Type /Font /Subtype /Type1 /BaseFont /ZapfDingbats >> >> >>"
	}
	b.WriteString("Q")
	return l.stream(b.String(), res)
}

// alignX is where a line of width w starts in a box of width boxW.
func alignX(align int, w, pad, boxW float64) float64 {
	switch align {
	case 1:
		return (boxW - w) / 2
	case 2:
		return boxW - pad - 1 - w
	}
	return pad + 1
}

// firstLine is a single-line field's text: line breaks become spaces.
func firstLine(s string) string {
	return strings.NewReplacer("\r\n", " ", "\r", " ", "\n", " ").Replace(s)
}

// wrap breaks text into encoded lines no wider than width at size: at its
// line breaks, between words, and inside words longer than a line.
func wrap(e *pdfwrite.Encoder, text string, width, size float64) [][]byte {
	var out [][]byte
	text = strings.NewReplacer("\r\n", "\n", "\r", "\n").Replace(text)
	fits := func(b []byte) bool { return e.Width(b)*size <= width }
	for _, para := range strings.Split(text, "\n") {
		var line []byte
		for _, word := range strings.FieldsFunc(para, unicode.IsSpace) {
			w := e.Encode(word)
			switch {
			case len(line) == 0 && fits(w):
				line = w
			case len(line) > 0 && fits(append(append(append([]byte{}, line...), ' '), w...)):
				line = append(append(line, ' '), w...)
			default:
				if len(line) > 0 {
					out = append(out, line)
					line = nil
				}
				// A word wider than the line is broken where it must be.
				for len(w) > 0 && !fits(w) {
					n := 1
					for n < len(w) && fits(w[:n+1]) {
						n++
					}
					out = append(out, w[:n])
					w = w[n:]
				}
				line = w
			}
		}
		out = append(out, line)
	}
	return out
}

func round(f float64) float64 { return math.Round(f*1000) / 1000 }

func nums(v ...float64) string {
	for i := range v {
		v[i] = round(v[i])
	}
	return pdfwrite.Nums(v)
}
