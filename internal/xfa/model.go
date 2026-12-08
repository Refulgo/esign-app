package xfa

import (
	"strconv"
	"strings"

	"github.com/Refulgo/esign-app/internal/fonts"
	"github.com/beevik/etree"
)

// The template's properties this package reads: measurements, fonts,
// paragraphs, margins, borders, captions and values.

// measure converts an XFA measurement ("117.475mm", "0.25in", "12pt") to
// points; a bare number is in inches, the XFA default unit.
func measure(s string) (float64, bool) {
	s = strings.TrimSpace(s)
	if s == "" {
		return 0, false
	}
	unit, scale := "", 72.0
	for _, u := range []struct {
		suffix string
		scale  float64
	}{{"mm", 72 / 25.4}, {"cm", 72 / 2.54}, {"in", 72}, {"pt", 1}, {"mp", 0.001}} {
		if strings.HasSuffix(s, u.suffix) {
			unit, scale = u.suffix, u.scale
			break
		}
	}
	v, err := strconv.ParseFloat(strings.TrimSpace(strings.TrimSuffix(s, unit)), 64)
	if err != nil {
		return 0, false
	}
	return v * scale, true
}

// attrPt is an element's measurement attribute in points, or def.
func attrPt(el *etree.Element, key string, def float64) float64 {
	if el == nil {
		return def
	}
	if v, ok := measure(el.SelectAttrValue(key, "")); ok {
		return v
	}
	return def
}

func attr(el *etree.Element, key, def string) string {
	if el == nil {
		return def
	}
	return el.SelectAttrValue(key, def)
}

// child is el's first child element named tag, or nil.
func child(el *etree.Element, tag string) *etree.Element {
	if el == nil {
		return nil
	}
	for _, c := range el.ChildElements() {
		if c.Tag == tag {
			return c
		}
	}
	return nil
}

func children(el *etree.Element, tag string) []*etree.Element {
	var out []*etree.Element
	if el == nil {
		return nil
	}
	for _, c := range el.ChildElements() {
		if c.Tag == tag {
			out = append(out, c)
		}
	}
	return out
}

type rgb [3]float64

var black = rgb{0, 0, 0}

// color reads a <color value="r,g,b"> child of el, or def.
func color(el *etree.Element, def rgb) rgb {
	c := child(el, "color")
	if c == nil {
		return def
	}
	parts := strings.Split(c.SelectAttrValue("value", ""), ",")
	if len(parts) != 3 {
		return def
	}
	var out rgb
	for i, p := range parts {
		n, err := strconv.Atoi(strings.TrimSpace(p))
		if err != nil {
			return def
		}
		out[i] = float64(min(max(n, 0), 255)) / 255
	}
	return out
}

// insets is a <margin>: space inside an element's edges.
type insets struct{ top, right, bottom, left float64 }

func marginOf(el *etree.Element) insets {
	m := child(el, "margin")
	return insets{attrPt(m, "topInset", 0), attrPt(m, "rightInset", 0), attrPt(m, "bottomInset", 0), attrPt(m, "leftInset", 0)}
}

// fontSpec is how text is drawn: in the typeface's installed family,
// embedded, else in Helvetica (narrowed to the typeface's width).
type fontSpec struct {
	size         float64
	bold, italic bool
	color        rgb
	family       *fonts.Family // nil: Helvetica
	// scale narrows Helvetica to the width of the typeface it stands for,
	// so text takes the room the form gave it (Myriad Pro is narrower).
	scale float64
}

// face is the font text in the given style is drawn in, nil for
// Helvetica.
func (f fontSpec) face(bold, italic bool) *fonts.Face {
	if f.family == nil {
		return nil
	}
	return f.family.Face(bold, italic)
}

// familyOf is the installed family a typeface is drawn in: nil for
// Helvetica (a standard font every viewer has), for Myriad Pro (Adobe's
// font, never used: Helvetica narrowed stands for it) and for families
// not installed, not TrueType or not allowed to be embedded.
func familyOf(typeface string) *fonts.Family {
	t := strings.ToLower(strings.TrimSpace(typeface))
	if t == "" || strings.Contains(t, "myriad") || strings.HasPrefix(t, "helvetica") {
		return nil
	}
	return fonts.Lookup(t)
}

var defaultFont = fontSpec{size: 10, color: black, scale: 1}

// typefaceScale is how wide a typeface's text runs compared with
// Helvetica's (averaged over Romanian and English text).
func typefaceScale(typeface string) float64 {
	t := strings.ToLower(typeface)
	switch {
	case strings.Contains(t, "narrow"), strings.Contains(t, "condensed"):
		return 0.82
	case strings.Contains(t, "myriad"):
		return 0.89
	case strings.Contains(t, "times"), strings.Contains(t, "minion"), strings.Contains(t, "garamond"):
		return 0.86
	}
	return 1
}

// fontOf reads el's <font>, starting from def for what it leaves out.
func fontOf(el *etree.Element, def fontSpec) fontSpec {
	f := child(el, "font")
	if f == nil {
		return def
	}
	out := def
	if tf := f.SelectAttrValue("typeface", ""); tf != "" {
		out.family, out.scale = familyOf(tf), 1
		if out.family == nil {
			out.scale = typefaceScale(tf)
		}
	}
	out.size = attrPt(f, "size", def.size)
	if out.size <= 0 || out.size > 400 {
		out.size = def.size
	}
	switch f.SelectAttrValue("weight", "") {
	case "bold":
		out.bold = true
	case "normal":
		out.bold = false
	}
	switch f.SelectAttrValue("posture", "") {
	case "italic":
		out.italic = true
	case "normal":
		out.italic = false
	}
	if fill := child(f, "fill"); fill != nil {
		out.color = color(fill, def.color)
	}
	return out
}

// paraSpec is a <para>: alignment and margins of text.
type paraSpec struct {
	hAlign, vAlign          string
	marginLeft, marginRight float64
	spaceAbove, spaceBelow  float64
}

var defaultPara = paraSpec{hAlign: "left", vAlign: "top"}

func paraOf(el *etree.Element, def paraSpec) paraSpec {
	p := child(el, "para")
	if p == nil {
		return def
	}
	return paraSpec{
		hAlign:      attr(p, "hAlign", def.hAlign),
		vAlign:      attr(p, "vAlign", def.vAlign),
		marginLeft:  attrPt(p, "marginLeft", def.marginLeft),
		marginRight: attrPt(p, "marginRight", def.marginRight),
		spaceAbove:  attrPt(p, "spaceAbove", def.spaceAbove),
		spaceBelow:  attrPt(p, "spaceBelow", def.spaceBelow),
	}
}

// edge is one side of a border.
type edge struct {
	visible   bool
	thickness float64
	color     rgb
}

// borderSpec is a <border>: its four edges (top, right, bottom, left) and
// fill.
type borderSpec struct {
	edges [4]edge
	fill  *rgb
}

// borderOf reads el's <border>; nil when it has none or hides it.
func borderOf(el *etree.Element) *borderSpec { return parseBorder(child(el, "border")) }

// parseBorder reads a <border> (or a <rectangle>, written alike); nil for
// none or a hidden one. One without <edge> has one default edge (solid,
// 0.5pt) on every side; fewer than four edges repeat the last.
func parseBorder(b *etree.Element) *borderSpec {
	if b == nil || hiddenPresence(b) {
		return nil
	}
	es := children(b, "edge")
	parse := func(e *etree.Element) edge {
		if e == nil {
			return edge{visible: true, thickness: 0.5, color: black}
		}
		return edge{
			visible:   !hiddenPresence(e) && e.SelectAttrValue("presence", "visible") != "invisible",
			thickness: attrPt(e, "thickness", 0.5),
			color:     color(e, black),
		}
	}
	var out borderSpec
	last := parse(nil)
	for i := range 4 {
		if i < len(es) {
			last = parse(es[i])
		}
		out.edges[i] = last
	}
	if f := child(b, "fill"); f != nil && !hiddenPresence(f) {
		c := color(f, rgb{1, 1, 1})
		out.fill = &c
	}
	return &out
}

func (b *borderSpec) anyEdge() bool {
	for _, e := range b.edges {
		if e.visible {
			return true
		}
	}
	return false
}

func hiddenPresence(el *etree.Element) bool {
	switch el.SelectAttrValue("presence", "visible") {
	case "hidden", "inactive", "invisible":
		return true
	}
	return false
}

// run is text in one style; a paragraph is a line of runs, wrapped when
// drawn.
type run struct {
	text   string
	bold   bool
	italic bool
	keep   bool // written as a spacerun: whitespace that is content
}

type paragraph []run

// valueParagraphs reads the text of a <value> (plain or rich text).
func valueParagraphs(v *etree.Element) ([]paragraph, bool) {
	if v == nil {
		return nil, false
	}
	for _, c := range v.ChildElements() {
		switch c.Tag {
		case "exData":
			return richText(c), true
		case "text", "integer", "decimal", "float", "date", "dateTime", "time", "boolean":
			if c.SelectAttrValue("xsi:nil", "") == "true" {
				return nil, true
			}
			return plainText(c.Text()), true
		}
	}
	return nil, false
}

// plainText splits text into paragraphs at line breaks.
func plainText(s string) []paragraph {
	if s == "" {
		return nil
	}
	s = strings.ReplaceAll(strings.ReplaceAll(s, "\r\n", "\n"), "\r", "\n")
	var out []paragraph
	for _, line := range strings.Split(s, "\n") {
		out = append(out, paragraph{{text: cleanText(line)}})
	}
	return out
}

// cleanText replaces control characters (tabs) by spaces.
func cleanText(s string) string {
	return strings.Map(func(r rune) rune {
		if r < 32 || r == 0x7f {
			return ' '
		}
		return r
	}, s)
}

// richText reads an <exData contentType="text/html"> body: each <p> a
// paragraph, bold and italic spans, <br/> as a line break. Whitespace
// collapses as in HTML, except in xfa-spacerun spans.
func richText(ex *etree.Element) []paragraph {
	var out []paragraph
	var cur paragraph
	flush := func() {
		out = append(out, cur)
		cur = nil
	}
	var walk func(el *etree.Element, bold, italic, spacerun bool, depth int)
	walk = func(el *etree.Element, bold, italic, spacerun bool, depth int) {
		if depth > 64 {
			return
		}
		style := strings.ToLower(el.SelectAttrValue("style", ""))
		switch {
		case strings.Contains(style, "font-weight:bold"), strings.Contains(style, "font-weight: bold"), el.Tag == "b", el.Tag == "strong":
			bold = true
		case strings.Contains(style, "font-weight:normal"):
			bold = false
		}
		if strings.Contains(style, "font-style:italic") || el.Tag == "i" || el.Tag == "em" {
			italic = true
		}
		if strings.Contains(style, "xfa-spacerun:yes") {
			spacerun = true
		}
		for _, tok := range el.Child {
			switch t := tok.(type) {
			case *etree.CharData:
				text := cleanText(t.Data)
				if !spacerun {
					text = collapseSpaces(text)
				}
				if text != "" {
					cur = append(cur, run{text: text, bold: bold, italic: italic, keep: spacerun})
				}
			case *etree.Element:
				switch t.Tag {
				case "p", "div":
					if len(cur) > 0 {
						flush()
					}
					walk(t, bold, italic, spacerun, depth+1)
					flush()
				case "br":
					flush()
				default:
					walk(t, bold, italic, spacerun, depth+1)
				}
			}
		}
	}
	walk(ex, false, false, false, 0)
	if len(cur) > 0 {
		flush()
	}
	// HTML drops the whitespace that only formats the source.
	for i, p := range out {
		out[i] = trimParagraph(p)
	}
	return out
}

func collapseSpaces(s string) string {
	var b strings.Builder
	space := false
	for _, r := range s {
		if r == ' ' {
			if !space {
				b.WriteRune(r)
			}
			space = true
			continue
		}
		space = false
		b.WriteRune(r)
	}
	return b.String()
}

// trimParagraph drops a paragraph's leading and trailing whitespace that
// only formats the source (a spacerun's is content).
func trimParagraph(p paragraph) paragraph {
	for len(p) > 0 && !p[0].keep {
		if t := strings.TrimLeft(p[0].text, " "); t != "" {
			p[0].text = t
			break
		}
		p = p[1:]
	}
	for len(p) > 0 && !p[len(p)-1].keep {
		if t := strings.TrimRight(p[len(p)-1].text, " "); t != "" {
			p[len(p)-1].text = t
			break
		}
		p = p[:len(p)-1]
	}
	return p
}

// text is the paragraphs' text, one line each.
func text(ps []paragraph) string {
	lines := make([]string, len(ps))
	for i, p := range ps {
		var b strings.Builder
		for _, r := range p {
			b.WriteString(r.text)
		}
		lines[i] = b.String()
	}
	return strings.Join(lines, "\n")
}

// captionSpec is a field's or draw's <caption>.
type captionSpec struct {
	placement string // left, right, top, bottom, inline
	reserve   float64
	auto      bool // no reserve given: the text's own size
	paras     []paragraph
	font      fontSpec
	para      paraSpec
	margin    insets
}

func captionOf(el *etree.Element, font fontSpec, para paraSpec) *captionSpec {
	c := child(el, "caption")
	if c == nil || hiddenPresence(c) {
		return nil
	}
	paras, _ := valueParagraphs(child(c, "value"))
	if len(paras) == 0 {
		return nil
	}
	reserve, ok := measure(c.SelectAttrValue("reserve", ""))
	return &captionSpec{
		placement: attr(c, "placement", "left"),
		reserve:   reserve,
		auto:      !ok || reserve < 0,
		paras:     paras,
		font:      fontOf(c, font),
		para:      paraOf(c, para),
		margin:    marginOf(c),
	}
}

// uiOf is a field's user interface element (textEdit, checkButton,
// signature…) and its kind; a field without one edits text.
func uiOf(field *etree.Element) (*etree.Element, string) {
	ui := child(field, "ui")
	if ui != nil {
		for _, c := range ui.ChildElements() {
			switch c.Tag {
			case "picture", "extras":
				continue
			}
			return c, c.Tag
		}
	}
	return nil, "textEdit"
}
