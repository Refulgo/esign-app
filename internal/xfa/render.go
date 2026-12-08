package xfa

import (
	"bytes"
	"fmt"
	"maps"
	"slices"
	"strconv"
	"strings"

	"github.com/Refulgo/esign-app/internal/fonts"
	"github.com/Refulgo/esign-app/internal/pdfwrite"
	"github.com/beevik/etree"
)

// Draw draws the form as the document's pages, the way Acrobat writes a
// dynamic form it signs: add adds an object to the update being written
// and returns a reference to it. It returns the entries to set in each
// page's dictionary (its size, content and resources) and in the catalog
// (no /NeedsRendering, so viewers show the pages; optional content for
// what is shown but not printed).
func (f *Form) Draw(add func(body string) string) (pages []map[string]string, catalog map[string]string, err error) {
	l, err := f.layout()
	if err != nil {
		return nil, nil, err
	}
	r := &renderer{l: l, enc: pdfwrite.NewEncoder(), fonts: map[string]string{}, faces: map[*fonts.Face]*embedded{}, add: add, useOC: !f.hasOC}
	// Each page's boxes, its own content (master) under the form's.
	onPage := make([][2][]*box, len(l.pages))
	for _, b := range l.boxes {
		layer := 1
		if b.master {
			layer = 0
		}
		onPage[b.page][layer] = append(onPage[b.page][layer], b)
	}
	contents := make([]string, len(l.pages))
	for i, layers := range onPage {
		r.page = i
		r.ops.Reset()
		for _, b := range slices.Concat(layers[0], layers[1]) {
			r.box(b)
		}
		contents[i] = add(pdfwrite.FlateStream("", r.ops.Bytes()))
	}
	var res strings.Builder
	res.WriteString("<< /ProcSet [/PDF /Text /ImageB /ImageC /ImageI]")
	if len(r.fonts)+len(r.faceOrder) > 0 {
		res.WriteString(" /Font <<")
		for _, name := range slices.Sorted(maps.Keys(r.fonts)) {
			res.WriteString(" /" + name + " " + r.enc.Font(r.fonts[name]))
		}
		for _, e := range r.faceOrder {
			ref, err := e.Write(add)
			if err != nil {
				return nil, nil, err
			}
			res.WriteString(" /" + e.name + " " + ref)
		}
		res.WriteString(" >>")
	}
	if len(r.images) > 0 {
		res.WriteString(" /XObject <<")
		for i, ref := range r.images {
			fmt.Fprintf(&res, " /Im%d %s", i, ref)
		}
		res.WriteString(" >>")
	}
	catalog = map[string]string{"NeedsRendering": "", "StructTreeRoot": "", "MarkInfo": ""}
	if r.ocView != "" || r.ocPrint != "" {
		res.WriteString(" /Properties <<")
		var ocgs, on, off []string
		if r.ocView != "" {
			res.WriteString(" /MC0 " + r.ocView)
			ocgs, on = append(ocgs, r.ocView), append(on, r.ocView)
		}
		if r.ocPrint != "" {
			res.WriteString(" /MC1 " + r.ocPrint)
			ocgs, off = append(ocgs, r.ocPrint), append(off, r.ocPrint)
		}
		res.WriteString(" >>")
		all := strings.Join(ocgs, " ")
		catalog["OCProperties"] = fmt.Sprintf("<< /OCGs [%s] /D << /BaseState /ON /ON [%s] /OFF [%s] /Order [] /RBGroups [] /AS [<< /Event /View /Category [/View] /OCGs [%s] >> << /Event /Print /Category [/Print] /OCGs [%s] >>] >> >>",
			all, strings.Join(on, " "), strings.Join(off, " "), all, all)
	}
	res.WriteString(" >>")
	resources := res.String()
	if len(l.pages) > 1 {
		resources = add(resources) // shared
	}
	for i, pg := range l.pages {
		box := fmt.Sprintf("[0 0 %s %s]", num(pg.w), num(pg.h))
		pages = append(pages, map[string]string{
			"MediaBox": box, "CropBox": box,
			"Contents":  contents[i],
			"Resources": resources,
			// What described the placeholder page.
			"StructParents": "", "Rotate": "", "TrimBox": "", "BleedBox": "", "ArtBox": "", "UserUnit": "",
		})
	}
	return pages, catalog, nil
}

type renderer struct {
	l     *layout
	page  int // the page being drawn
	ops   bytes.Buffer
	enc   *pdfwrite.Encoder
	fonts map[string]string // resource name → base font
	// faces are the installed fonts drawn with, embedded in order.
	faces     map[*fonts.Face]*embedded
	faceOrder []*embedded
	images    []string // image XObjects, /Im0…
	add       func(string) string
	// useOC: shown-only and printed-only content goes in optional content
	// groups (false when the document has some already: they would need
	// merging, and such content is then always drawn).
	useOC           bool
	ocView, ocPrint string // the groups' references, once made
}

func num(v float64) string {
	s := strconv.FormatFloat(v, 'f', 3, 64)
	s = strings.TrimRight(strings.TrimRight(s, "0"), ".")
	if s == "" || s == "-" || s == "-0" {
		return "0"
	}
	return s
}

// pdf converts a box to PDF user space: x, y of its lower-left corner.
func (r *renderer) pdf(b rect) (x, y float64) { return b.x, r.pageH() - b.y - b.h }

// pageH is the height of the page being drawn.
func (r *renderer) pageH() float64 { return r.l.pages[r.page].h }

func (r *renderer) printf(format string, args ...any) { fmt.Fprintf(&r.ops, format, args...) }

// box draws one laid-out element, in its optional content group when it
// is shown or printed only.
func (r *renderer) box(b *box) {
	if b.hidden {
		return
	}
	oc := ""
	if r.useOC {
		switch {
		case b.viewOnly:
			if r.ocView == "" {
				r.ocView = r.add("<< /Type /OCG /Name (ViewOnly Layer) /Usage << /CreatorInfo << /Creator (Refulgo eSign) /Subtype /Artwork >> /Print << /PrintState /OFF >> /View << /ViewState /ON >> >> >>")
			}
			oc = "/MC0"
		case b.printOnly:
			if r.ocPrint == "" {
				r.ocPrint = r.add("<< /Type /OCG /Name (PrintOnly Layer) /Usage << /CreatorInfo << /Creator (Refulgo eSign) /Subtype /Artwork >> /Print << /PrintState /ON >> /View << /ViewState /OFF >> >> >>")
			}
			oc = "/MC1"
		}
	}
	if oc != "" {
		r.printf("/OC %s BDC\n", oc)
	}
	r.printf("q\n")
	switch b.kind {
	case "subform", "area", "exclGroup":
		r.border(b.r, borderOf(b.el))
	case "draw":
		r.draw(b)
	case "field":
		r.field(b)
	}
	r.printf("Q\n")
	if oc != "" {
		r.printf("EMC\n")
	}
}

// border fills and strokes a border around box.
func (r *renderer) border(box rect, bs *borderSpec) {
	if bs == nil {
		return
	}
	x, y := r.pdf(box)
	if bs.fill != nil {
		r.printf("%s %s %s rg %s %s %s %s re f\n", num(bs.fill[0]), num(bs.fill[1]), num(bs.fill[2]), num(x), num(y), num(box.w), num(box.h))
	}
	if !bs.anyEdge() {
		return
	}
	e := bs.edges
	if e[0] == e[1] && e[1] == e[2] && e[2] == e[3] {
		r.stroke(e[0])
		r.printf("%s %s %s %s re S\n", num(x), num(y), num(box.w), num(box.h))
		return
	}
	// Top, right, bottom, left.
	x1, y1 := x+box.w, y+box.h
	lines := [4][4]float64{{x, y1, x1, y1}, {x1, y1, x1, y}, {x1, y, x, y}, {x, y, x, y1}}
	for i, ed := range e {
		if !ed.visible {
			continue
		}
		r.stroke(ed)
		l := lines[i]
		r.printf("%s %s m %s %s l S\n", num(l[0]), num(l[1]), num(l[2]), num(l[3]))
	}
}

func (r *renderer) stroke(e edge) {
	r.printf("%s w %s %s %s RG\n", num(max(e.thickness, 0.1)), num(e.color[0]), num(e.color[1]), num(e.color[2]))
}

// embedded is a face the drawing embeds, and its resource name.
type embedded struct {
	*fonts.Embedding
	name string
}

// embedding is face's embedding in the drawing.
func (r *renderer) embedding(face *fonts.Face) *embedded {
	e := r.faces[face]
	if e == nil {
		e = &embedded{fonts.NewEmbedding(face), "E" + strconv.Itoa(len(r.faceOrder)+1)}
		r.faces[face] = e
		r.faceOrder = append(r.faceOrder, e)
	}
	return e
}

// fontName is the resource naming Helvetica in a style.
func (r *renderer) fontName(bold, italic bool) string {
	name, base := "F1", "Helvetica"
	switch {
	case bold && italic:
		name, base = "F4", "Helvetica-BoldOblique"
	case bold:
		name, base = "F2", "Helvetica-Bold"
	case italic:
		name, base = "F3", "Helvetica-Oblique"
	}
	r.fonts[name] = base
	return name
}

// text draws paragraphs in area as para aligns them, wrapped to its width
// when wrapLines is set.
func (r *renderer) text(area rect, paras []paragraph, f fontSpec, p paraSpec, wrapLines bool) {
	if len(paras) == 0 {
		return
	}
	x0 := area.x + p.marginLeft
	width := area.w - p.marginLeft - p.marginRight
	var lines [][]token
	for _, para := range paras {
		w := 0.0
		if wrapLines {
			w = width
		}
		lines = append(lines, wrap(para, f, w)...)
	}
	n := float64(len(lines))
	lh := lineHeight(f.size)
	var first float64 // the first baseline, from the page top
	switch p.vAlign {
	case "middle":
		first = area.y + area.h/2 + 0.36*f.size - (n-1)*lh/2
	case "bottom":
		first = area.y + area.h - p.spaceBelow - 0.25*f.size - (n-1)*lh
	default:
		first = area.y + p.spaceAbove + 0.75*f.size
	}
	r.printf("BT %s %s %s rg %s Tz\n", num(f.color[0]), num(f.color[1]), num(f.color[2]), num(100*f.scale))
	for i, line := range lines {
		if len(line) == 0 {
			continue
		}
		lw := trimmedWidth(line)
		x := x0
		switch p.hAlign {
		case "center":
			x = x0 + (width-lw)/2
		case "right":
			x = x0 + width - lw
		}
		y := r.pageH() - (first + float64(i)*lh)
		r.printf("1 0 0 1 %s %s Tm\n", num(x), num(y))
		for j := 0; j < len(line); {
			k := j
			var s strings.Builder
			for ; k < len(line) && line[k].bold == line[j].bold && line[k].italic == line[j].italic; k++ {
				s.WriteString(line[k].text)
			}
			if face := f.face(line[j].bold, line[j].italic); face != nil {
				e := r.embedding(face)
				r.printf("/%s %s Tf %s Tj\n", e.name, num(f.size), fonts.Hex(e.Encode(s.String())))
			} else {
				r.printf("/%s %s Tf %s Tj\n", r.fontName(line[j].bold, line[j].italic), num(f.size), pdfwrite.Literal(r.enc.Encode(s.String())))
			}
			j = k
		}
	}
	r.printf("ET\n")
}

// draw draws a <draw>: its border and its text, image or shape.
func (r *renderer) draw(b *box) {
	el := b.el
	r.border(b.r, borderOf(el))
	area := b.r.inset(marginOf(el))
	v := child(el, "value")
	font, para := fontOf(el, defaultFont), paraOf(el, defaultPara)
	if c, capRect, rest := parts(b); c != nil {
		r.text(capRect.inset(c.margin), c.paras, c.font, c.para, true)
		area = rest
	}
	if paras, ok := valueParagraphs(v); ok {
		r.text(area, paras, font, para, true)
		return
	}
	switch {
	case child(v, "image") != nil:
		r.image(area, child(v, "image"))
	case child(v, "line") != nil:
		r.line(area, child(v, "line"))
	case child(v, "rectangle") != nil:
		r.border(area, parseBorder(child(v, "rectangle")))
	}
}

// image draws an embedded image fitted into area, from its top-left
// corner (or stretched, for aspect="none").
func (r *renderer) image(area rect, el *etree.Element) {
	content := strings.TrimSpace(el.Text())
	if content == "" || area.w <= 0 || area.h <= 0 {
		return // linked images (href) are not fetched
	}
	img, err := decodeImage(attr(el, "contentType", ""), content)
	if err != nil {
		return
	}
	w, h := area.w, area.h
	iw, ih := float64(img.w), float64(img.h)
	switch attr(el, "aspect", "fit") {
	case "none":
	case "width":
		h = w * ih / iw
	case "height":
		w = h * iw / ih
	default:
		s := min(area.w/iw, area.h/ih)
		w, h = iw*s, ih*s
	}
	name := fmt.Sprintf("Im%d", len(r.images))
	r.images = append(r.images, r.add(img.body()))
	x, y := area.x, r.pageH()-area.y-h
	r.printf("q %s 0 0 %s %s %s cm /%s Do Q\n", num(w), num(h), num(x), num(y), name)
}

// line draws a <line> across area: from its top-left corner ("\", the
// default) or its bottom-left corner ("/"), level when area is flat.
func (r *renderer) line(area rect, el *etree.Element) {
	ed := edge{visible: true, thickness: 0.5, color: black}
	if e := child(el, "edge"); e != nil {
		if hiddenPresence(e) {
			return
		}
		ed = edge{visible: true, thickness: attrPt(e, "thickness", 0.5), color: color(e, black)}
	}
	x, y := r.pdf(area)
	x1, y1 := x+area.w, y+area.h
	r.stroke(ed)
	switch {
	case area.h < 0.5:
		r.printf("%s %s m %s %s l S\n", num(x), num(y1), num(x1), num(y1))
	case area.w < 0.5:
		r.printf("%s %s m %s %s l S\n", num(x), num(y), num(x), num(y1))
	case attr(el, "slope", "\\") == "/":
		r.printf("%s %s m %s %s l S\n", num(x), num(y), num(x1), num(y1))
	default:
		r.printf("%s %s m %s %s l S\n", num(x), num(y1), num(x1), num(y))
	}
}

// field draws a <field>: its border, caption, and what its user interface
// shows.
func (r *renderer) field(b *box) {
	el := b.el
	r.border(b.r, borderOf(el))
	ui, kind := uiOf(el)
	caption, capRect, uiRect := parts(b)
	if kind == "button" {
		// A button's caption is its face.
		if caption != nil {
			r.text(b.r.inset(marginOf(el)).inset(caption.margin), caption.paras, caption.font, centered(caption.para), true)
		}
		return
	}
	if caption != nil {
		r.text(capRect.inset(caption.margin), caption.paras, caption.font, caption.para, true)
	}
	switch kind {
	case "checkButton":
		r.checkButton(b, ui, uiRect)
		return
	}
	r.border(uiRect, borderOf(ui))
	if kind == "signature" || kind == "imageEdit" || kind == "barcode" {
		return
	}
	multiLine := kind == "textEdit" && attr(ui, "multiLine", "0") == "1"
	r.text(uiRect.inset(marginOf(ui)), b.value, fontOf(el, defaultFont), paraOf(el, defaultPara), multiLine)
}

func centered(p paraSpec) paraSpec {
	p.hAlign, p.vAlign = "center", "middle"
	return p
}

// checkRect is where a check box or radio button is drawn in its area: at
// its start, as the field's paragraph aligns it.
func checkRect(b *box, ui *etree.Element, area rect) rect {
	size := attrPt(ui, "size", 10)
	para := paraOf(b.el, defaultPara)
	x := area.x
	switch para.hAlign {
	case "center":
		x = area.x + (area.w-size)/2
	case "right":
		x = area.x + area.w - size
	}
	y := area.y
	switch para.vAlign {
	case "middle":
		y = area.y + (area.h-size)/2
	case "bottom":
		y = area.y + area.h - size
	}
	return rect{x, y, size, size}
}

// checkButton draws a check box or radio button (see checkRect), checked
// or not.
func (r *renderer) checkButton(b *box, ui *etree.Element, area rect) {
	at := checkRect(b, ui, area)
	size := at.w
	px, py := at.x, r.pageH()-at.y-size
	round := attr(ui, "shape", "square") == "round"
	fill := rgb{1, 1, 1}
	stroke := edge{visible: true, thickness: 0.5, color: black}
	if bs := borderOf(ui); bs != nil {
		if bs.fill != nil {
			fill = *bs.fill
		}
		if !bs.anyEdge() {
			stroke.visible = false
		}
	}
	r.printf("%s %s %s rg\n", num(fill[0]), num(fill[1]), num(fill[2]))
	shape := func(op string) {
		if round {
			r.circle(px+size/2, py+size/2, size/2, op)
		} else {
			r.printf("%s %s %s %s re %s\n", num(px), num(py), num(size), num(size), op)
		}
	}
	shape("f")
	if stroke.visible {
		r.stroke(stroke)
		shape("S")
	}
	if !b.on {
		return
	}
	mark := attr(ui, "mark", "default")
	if mark == "default" {
		mark = "cross"
		if round {
			mark = "circle"
		}
	}
	r.printf("0 g 0 G 1 w\n")
	in := size / 8
	switch mark {
	case "circle":
		r.circle(px+size/2, py+size/2, size/4, "f")
	case "check":
		r.printf("%s %s m %s %s l %s %s l S\n", num(px+in*1.5), num(py+size/2), num(px+size*0.42), num(py+in*1.5), num(px+size-in*1.5), num(py+size-in*1.5))
	case "square", "diamond", "star":
		r.printf("%s %s %s %s re f\n", num(px+size/4), num(py+size/4), num(size/2), num(size/2))
	default: // cross
		r.printf("%s %s m %s %s l S %s %s m %s %s l S\n",
			num(px+in), num(py+size-in), num(px+size-in), num(py+in),
			num(px+size-in), num(py+size-in), num(px+in), num(py+in))
	}
}

// circle paints a circle of radius rad at (cx, cy) with op (f, S).
func (r *renderer) circle(cx, cy, rad float64, op string) {
	k := rad * 0.5523
	r.printf("%s %s m %s %s %s %s %s %s c %s %s %s %s %s %s c %s %s %s %s %s %s c %s %s %s %s %s %s c %s\n",
		num(cx+rad), num(cy),
		num(cx+rad), num(cy+k), num(cx+k), num(cy+rad), num(cx), num(cy+rad),
		num(cx-k), num(cy+rad), num(cx-rad), num(cy+k), num(cx-rad), num(cy),
		num(cx-rad), num(cy-k), num(cx-k), num(cy-rad), num(cx), num(cy-rad),
		num(cx+k), num(cy-rad), num(cx+rad), num(cy-k), num(cx+rad), num(cy),
		op)
}
