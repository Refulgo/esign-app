package xfa

import (
	"fmt"
	"slices"
	"strconv"
	"strings"

	"github.com/beevik/etree"
)

// rect is a box on the page in points, from the page's top-left corner
// (XFA's coordinates; PDF's run from the bottom-left).
type rect struct{ x, y, w, h float64 }

func (r rect) inset(m insets) rect {
	return rect{r.x + m.left, r.y + m.top, max(r.w-m.left-m.right, 0), max(r.h-m.top-m.bottom, 0)}
}

// box is a laid-out template element.
type box struct {
	el   *etree.Element
	kind string // subform, area, exclGroup, field or draw
	r    rect
	page int    // its page, from 0
	som  string // fields: their SOM name (form1[0].body[0].NUME[0])
	// master is set for the content of a page's pageArea (drawn under the
	// form's, on every page using it).
	master bool

	hidden    bool // presence invisible: takes room, not drawn
	viewOnly  bool // relevant="-print": shown, not printed
	printOnly bool // relevant="+print" or "-screen"

	value []paragraph // fields: the value, merged from the data
	on    bool        // check buttons: checked

	// Fields and exclusive groups: where their value lives in the data
	// (nil when it lives nowhere), and the value as the data holds it.
	bind *dataScope // its el, once ensured
	raw  string
}

// layout is the form laid out on its pages.
type layout struct {
	pages []page
	// boxes are in document order: a container before its content (a
	// container split across pages has a box on each), the pages' own
	// content last.
	boxes []*box
}

// page is a page of the laid-out form.
type page struct {
	w, h float64
	area *etree.Element // its pageArea
}

// flags are what a container passes down to its content.
type flags struct {
	hidden, viewOnly, printOnly bool
}

type layouter struct {
	l      *layout
	reason string // the first reason the layout is not supported (it goes on)
	// on are the states of exclusive groups' buttons, from the groups' data.
	on   map[*etree.Element]bool
	pg   *pager
	page int // the page boxes laid out now go on
}

// maxDepth bounds how deep a template's elements may nest: a crafted one
// must not exhaust the stack of the walks that recurse.
const maxDepth = 256

func (lo *layouter) unsupported(format string, args ...any) {
	if lo.reason == "" {
		lo.reason = fmt.Sprintf(format, args...)
	}
}

// naming counts same-named siblings within one SOM scope: unnamed
// containers are transparent and share their parent's.
type naming map[string]int

func (n naming) next(name string) int {
	i := n[name]
	n[name]++
	return i
}

// dataScope is where a container's content finds its data: a data group
// and how many of each name its content took already. A scope found by
// name can be created in its parent when the data lacks it (filling the
// form in).
type dataScope struct {
	el   *etree.Element // nil: no data
	used map[string]int

	parent *dataScope // where el is created; nil when it cannot be
	name   string
	index  int
}

func newScope(el *etree.Element) *dataScope { return &dataScope{el: el, used: map[string]int{}} }

// take finds the next data node named name in the scope.
func (s *dataScope) take(name string) *etree.Element {
	if s == nil || s.el == nil || name == "" {
		return nil
	}
	i := s.used[name]
	s.used[name]++
	return nthChild(s.el, name, i)
}

// child is the scope of the next data group named name in s.
func (s *dataScope) child(name string) *dataScope {
	if s == nil || name == "" {
		return newScope(nil)
	}
	i := s.used[name]
	return &dataScope{el: s.take(name), used: map[string]int{}, parent: s, name: name, index: i}
}

// ensure returns the scope's data group, created (with the groups it is
// in) when the data lacks it; nil when it cannot be.
func (s *dataScope) ensure() *etree.Element {
	if s == nil {
		return nil
	}
	if s.el == nil && s.parent != nil {
		s.el = nthCreated(s.parent.ensure(), s.name, s.index)
	}
	return s.el
}

// nthCreated is el's i-th child named tag, created (with the ones before
// it) when missing; nil when el is.
func nthCreated(el *etree.Element, tag string, i int) *etree.Element {
	if el == nil {
		return nil
	}
	for len(children(el, tag)) <= i {
		el.CreateElement(tag)
	}
	return nthChild(el, tag, i)
}

// nthChild is el's i-th child element (from 0) named tag, or nil.
func nthChild(el *etree.Element, tag string, i int) *etree.Element {
	for _, c := range children(el, tag) {
		if i == 0 {
			return c
		}
		i--
	}
	return nil
}

// clampH applies an element's minH and maxH to a height it needs.
func clampH(el *etree.Element, h float64) float64 {
	h = max(h, attrPt(el, "minH", 0))
	if mh := attrPt(el, "maxH", 0); mh > 0 {
		h = min(h, mh)
	}
	return h
}

func (f *Form) layout() (*layout, error) {
	f.once.Do(func() { f.laidOut, f.problem = f.doLayout() })
	if f.problem != "" {
		return f.laidOut, fmt.Errorf("%w: %s", ErrUnsupported, f.problem)
	}
	return f.laidOut, nil
}

func (f *Form) doLayout() (*layout, string) {
	if f.tooDeep {
		return nil, fmt.Sprintf("elements nested more than %d deep", maxDepth)
	}
	root := child(f.template, "subform")
	if root == nil {
		return nil, "the template has no form"
	}
	lo := &layouter{l: &layout{}, on: map[*etree.Element]bool{}}
	areas := children(child(root, "pageSet"), "pageArea")
	if len(areas) == 0 {
		return nil, "the form has no page"
	}
	lo.pg = &pager{lo: lo, areas: areas, uses: map[*etree.Element]int{}}
	if !lo.pg.newPage(areas[0]) {
		return nil, lo.reason
	}
	name := root.SelectAttrValue("name", "")
	scope := newScope(nil)
	if f.data != nil {
		// The data's root record has the form's name (or is the only one).
		if child(f.data, name) == nil && len(f.data.ChildElements()) == 1 {
			scope = newScope(f.data.ChildElements()[0])
		} else {
			scope = newScope(f.data).child(name)
		}
	}
	som := ""
	if name != "" {
		som = name + "[0]"
	}
	area := lo.pg.area
	b := &box{el: root, kind: "subform", som: som, r: rect{area.x, area.y, attrPt(root, "w", area.w), 0}}
	lo.l.boxes = append(lo.l.boxes, b)
	if splittable(root) {
		lo.flow(root, b, scope, som, naming{}, flags{})
	} else {
		// Positioned: the form is its first page.
		b.r.w, b.r.h = lo.container(root, b.r, scope, som, naming{}, flags{})
		if b.r.h > area.h+1 {
			lo.unsupported("the form runs over more than one page")
		}
	}
	// Each page's own content, under the form's.
	for i, pg := range lo.l.pages {
		lo.page = i
		first := len(lo.l.boxes)
		lo.content(pg.area, 0, 0, pg.w, "position", nil, "", naming{}, flags{})
		for _, b := range lo.l.boxes[first:] {
			b.master = true
		}
	}
	if n := len(lo.l.pages); f.pages > n {
		lo.unsupported("the document has %d placeholder pages for a form of %d", f.pages, n)
	}
	return lo.l, lo.reason
}

// maxPages bounds the pages a form is laid out on.
const maxPages = 500

// pager is where a flowing form goes on: the page, its content area and
// the place in it.
type pager struct {
	lo     *layouter
	areas  []*etree.Element // the pageSet's pageAreas, in order
	uses   map[*etree.Element]int
	cur    *etree.Element // the current page's pageArea
	ca     int            // which of its content areas is in use
	area   rect
	y      float64 // where the next item goes
	placed bool    // the content area holds something
	// open are the flowing containers being laid out, outermost first:
	// their boxes on the current content area.
	open []*box
}

// newPage starts a page on pageArea pa.
func (p *pager) newPage(pa *etree.Element) bool {
	l := p.lo.l
	switch {
	case child(pa, "contentArea") == nil:
		p.lo.unsupported("a page without a content area")
		return false
	case len(l.pages) >= maxPages:
		p.lo.unsupported("more than %d pages", maxPages)
		return false
	}
	w, h := pageSize(child(pa, "medium"))
	l.pages = append(l.pages, page{w, h, pa})
	p.lo.page = len(l.pages) - 1
	p.uses[pa]++
	p.cur = pa
	p.enter(0)
	return true
}

// enter starts the current page's content area i.
func (p *pager) enter(i int) {
	pg := p.lo.l.pages[p.lo.page]
	ca := children(p.cur, "contentArea")[i]
	p.ca = i
	p.area = rect{attrPt(ca, "x", 0), attrPt(ca, "y", 0), attrPt(ca, "w", pg.w), attrPt(ca, "h", pg.h)}
	p.y, p.placed = p.area.y, false
}

// following is the pageArea of the next page: to when set, else the
// current one while it may occur again, else the next one.
func (p *pager) following(to *etree.Element) *etree.Element {
	if to != nil {
		return to
	}
	i := slices.Index(p.areas, p.cur)
	last := i == len(p.areas)-1
	maxN := 1
	if last {
		maxN = -1 // the last one repeats
	}
	maxN = attrInt(child(p.cur, "occur"), "max", maxN)
	if maxN < 0 || p.uses[p.cur] < maxN || last {
		return p.cur
	}
	return p.areas[i+1]
}

// next moves on to the next content area (at boxes index at): the page's
// next one, else (or when page is set) a new page, on pageArea to when
// set. The open containers go on in it.
func (p *pager) next(to *etree.Element, page bool, at int) bool {
	old := p.area
	if !page && to == nil && p.ca+1 < len(children(p.cur, "contentArea")) {
		p.enter(p.ca + 1)
	} else if !p.newPage(p.following(to)) {
		return false
	}
	frags := make([]*box, len(p.open))
	for i, b := range p.open {
		b.r.h = old.y + old.h - b.r.y
		nb := *b
		nb.r = rect{p.area.x + b.r.x - old.x, p.area.y, b.r.w, 0}
		nb.page = p.lo.page
		frags[i], p.open[i] = &nb, &nb
	}
	p.lo.l.boxes = slices.Insert(p.lo.l.boxes, at, frags...)
	return true
}

// breakTo applies a break to a pageArea (to, or the next) or the next
// content area. Nothing placed yet needs no new page: a page breaking to
// another pageArea takes that one instead.
func (p *pager) breakTo(kind string, to *etree.Element) {
	switch {
	case kind == "":
	case p.placed:
		p.next(to, kind == "pageArea", len(p.lo.l.boxes))
	case kind == "pageArea" && p.ca > 0:
		p.next(to, true, len(p.lo.l.boxes))
	case kind == "pageArea" && to != nil && to != p.cur:
		// The page holds only the open containers' (empty) boxes.
		old, off := p.area, p.y-p.area.y
		l := p.lo.l
		l.pages = l.pages[:len(l.pages)-1]
		p.uses[p.cur]--
		if !p.newPage(to) {
			return
		}
		for _, b := range l.boxes {
			if b.page == p.lo.page {
				b.r.x += p.area.x - old.x
				b.r.y += p.area.y - old.y
			}
		}
		p.y += off
	}
}

// breakOf reads a child's break before (or after) it: to a pageArea
// (target, or the next) or to the next content area; "" for none.
func (p *pager) breakOf(el *etree.Element, before bool) (kind string, target *etree.Element) {
	tag, legacy := "breakAfter", "after"
	if before {
		tag, legacy = "breakBefore", "before"
	}
	for _, b := range children(el, tag) {
		if t := attr(b, "targetType", "auto"); t == "pageArea" || t == "contentArea" {
			if t == "contentArea" {
				return t, nil
			}
			return t, p.pageArea(attr(b, "target", ""))
		}
	}
	if b := child(el, "break"); b != nil {
		switch t := attr(b, legacy, "auto"); t {
		case "pageArea", "pageEven", "pageOdd":
			return "pageArea", p.pageArea(attr(b, legacy+"Target", ""))
		case "contentArea":
			return t, nil
		}
	}
	return "", nil
}

// pageArea finds a break's target pageArea, by id (#id) or name.
func (p *pager) pageArea(target string) *etree.Element {
	if target == "" {
		return nil
	}
	id, byID := strings.CutPrefix(strings.TrimSpace(target), "#")
	for _, pa := range p.areas {
		if (byID && pa.SelectAttrValue("id", "") == id) || (!byID && pa.SelectAttrValue("name", "") == id) {
			return pa
		}
	}
	return nil
}

// splittable reports whether a subform in a flow may be split across
// content areas: a top-to-bottom one without a fixed height, not kept
// intact.
func splittable(el *etree.Element) bool {
	return el.Tag == "subform" && attr(el, "layout", "position") == "tb" && el.SelectAttr("h") == nil &&
		attr(child(el, "keep"), "intact", "none") == "none"
}

// flow lays out a subform's content across content areas (b is its box
// where it starts): top to bottom, each child in the content area it fits
// in (or a new one), a child that can split split between its own
// children, breaks taken.
func (lo *layouter) flow(el *etree.Element, b *box, scope *dataScope, som string, names naming, fl flags) {
	p := lo.pg
	m := marginOf(el)
	p.y += m.top
	p.open = append(p.open, b)
	depth := len(p.open) - 1
	lo.flowContent(el, depth, m, scope, som, names, fl)
	p.y += m.bottom
	cur := p.open[depth]
	p.open = p.open[:depth]
	if cur == b {
		if mh := attrPt(el, "minH", 0); p.y-cur.r.y < mh {
			p.y = cur.r.y + mh
		}
	}
	cur.r.h = p.y - cur.r.y
	p.placed = p.placed || cur.r.h > 0
}

// flowContent places a flowing container's children (see flow).
func (lo *layouter) flowContent(el *etree.Element, depth int, m insets, scope *dataScope, som string, names naming, fl flags) {
	p := lo.pg
	for _, c := range contentChildren(el) {
		for range lo.count(c, scope) {
			p.breakTo(p.breakOf(c, true))
			frag := p.open[depth]
			x, w := frag.r.x+m.left, max(frag.r.w-m.left-m.right, 0)
			if splittable(c) {
				lo.item(c, rect{x, p.y, w, 0}, true, true, scope, som, names, fl)
			} else {
				first, y := len(lo.l.boxes), p.y
				_, ih, placed := lo.item(c, rect{x, y, w, 0}, true, false, scope, som, names, fl)
				if placed {
					old := p.area
					if p.placed && y+ih > old.y+old.h+0.5 && p.next(nil, false, first) {
						lo.move(first+len(p.open), p.area.x-old.x, p.y-y)
					}
					p.y += ih
					p.placed = p.placed || ih > 0
				}
			}
			p.breakTo(p.breakOf(c, false))
		}
	}
}

// move shifts the boxes from index first on by dx, dy onto the current
// page.
func (lo *layouter) move(first int, dx, dy float64) {
	for _, b := range lo.l.boxes[first:] {
		b.r.x += dx
		b.r.y += dy
		b.page = lo.page
	}
}

// pageSize reads a <medium>: its stock or short and long edges, turned for
// landscape.
func pageSize(m *etree.Element) (w, h float64) {
	w, h = 612, 792 // US Letter
	switch strings.ToLower(attr(m, "stock", "")) {
	case "a4":
		w, h = 595.276, 841.89
	case "a3":
		w, h = 841.89, 1190.551
	case "a5":
		w, h = 419.528, 595.276
	case "legal":
		w, h = 612, 1008
	}
	w, h = attrPt(m, "short", w), attrPt(m, "long", h)
	if attr(m, "orientation", "portrait") == "landscape" {
		w, h = h, w
	}
	return w, h
}

// container lays out a subform (or area, exclGroup) at r (its height 0
// when unknown) and returns its size.
func (lo *layouter) container(el *etree.Element, r rect, scope *dataScope, som string, names naming, fl flags) (w, h float64) {
	m := marginOf(el)
	w = attrPt(el, "w", r.w)
	inner := rect{r.x + m.left, r.y + m.top, max(w-m.left-m.right, 0), 0}
	cw, ch := lo.content(el, inner.x, inner.y, inner.w, attr(el, "layout", "position"), scope, som, names, fl)
	if _, ok := measure(el.SelectAttrValue("w", "")); !ok {
		w = max(cw+m.left+m.right, attrPt(el, "minW", 0))
	}
	h = attrPt(el, "h", -1)
	if h < 0 {
		h = clampH(el, ch+m.top+m.bottom)
	}
	return w, h
}

// contentChildren are a container's laid-out children; a subformSet's
// content counts as its parent's.
func contentChildren(el *etree.Element) []*etree.Element {
	var out []*etree.Element
	for _, c := range el.ChildElements() {
		switch c.Tag {
		case "subform", "area", "exclGroup", "field", "draw":
			out = append(out, c)
		case "subformSet":
			out = append(out, contentChildren(c)...)
		}
	}
	return out
}

// content lays out el's children from (x, y), in a content region w wide,
// by layout kind; it returns the extent they take.
func (lo *layouter) content(el *etree.Element, x, y, w float64, kind string, scope *dataScope, som string, names naming, fl flags) (cw, ch float64) {
	switch kind {
	case "position", "tb", "lr-tb", "rl-tb":
	default:
		lo.unsupported("“%s” layout", kind)
	}
	cursor := 0.0
	var rowX, rowY, rowH float64 // lr-tb, rl-tb: the row being filled
	for i, c := range contentChildren(el) {
		if hasPageBreak(c, i == 0) {
			lo.unsupported("page breaks inside a positioned subform")
		}
		for range lo.count(c, scope) {
			var at rect
			switch kind {
			case "tb":
				at = rect{x, y + cursor, w, 0}
			case "lr-tb", "rl-tb":
				at = rect{x + rowX, y + rowY, w, 0}
			default:
				at = rect{x + attrPt(c, "x", 0), y + attrPt(c, "y", 0), w, 0}
			}
			first := len(lo.l.boxes)
			iw, ih, placed := lo.item(c, at, kind == "tb", false, scope, som, names, fl)
			if !placed {
				continue
			}
			switch kind {
			case "tb":
				cursor += ih
				cw, ch = max(cw, iw), cursor
				continue
			case "lr-tb", "rl-tb":
				// Left to right (or right to left) in rows, a new row when
				// the child does not fit in this one.
				if rowX > 0 && rowX+iw > w+0.01 {
					rowY, rowX, rowH = rowY+rowH, 0, 0
				}
				nx := x + rowX
				if kind == "rl-tb" {
					nx = x + w - rowX - iw
				}
				lo.move(first, nx-at.x, y+rowY-at.y)
				rowX += iw
				rowH = max(rowH, ih)
				cw, ch = max(cw, rowX), rowY+rowH
				continue
			}
			dx, dy := anchorShift(attr(c, "anchorType", "topLeft"), iw, ih)
			lo.move(first, dx, dy)
			cw = max(cw, at.x+dx+iw-x)
			ch = max(ch, at.y+dy+ih-y)
		}
	}
	return cw, ch
}

// hasPageBreak reports whether a child asks for a new page or content
// area (the first child may ask for the first page).
func hasPageBreak(el *etree.Element, first bool) bool {
	for _, tag := range []string{"breakBefore", "breakAfter"} {
		for _, b := range children(el, tag) {
			if t := attr(b, "targetType", "auto"); t != "auto" && !(first && tag == "breakBefore") {
				return true
			}
		}
	}
	if b := child(el, "break"); b != nil {
		if attr(b, "after", "auto") != "auto" || (!first && attr(b, "before", "auto") != "auto") {
			return true
		}
	}
	return false
}

// anchorShift moves a box w × h placed by its anchor point to its top-left
// corner.
func anchorShift(anchor string, w, h float64) (dx, dy float64) {
	switch {
	case strings.HasSuffix(anchor, "Center"):
		dx = -w / 2
	case strings.HasSuffix(anchor, "Right"):
		dx = -w
	}
	switch {
	case strings.HasPrefix(anchor, "middle"):
		dy = -h / 2
	case strings.HasPrefix(anchor, "bottom"):
		dy = -h
	}
	return dx, dy
}

// relevance reads relevant="-print" (shown, not printed) and "+print" or
// "-screen" (printed only).
func relevance(el *etree.Element, fl flags) flags {
	for _, tok := range strings.Fields(el.SelectAttrValue("relevant", "")) {
		switch tok {
		case "-print":
			fl.viewOnly = true
		case "+print", "-screen":
			fl.printOnly = true
		}
	}
	return fl
}

// item lays out one child (one instance of it) at r; flow is set in a
// top-to-bottom layout (the child fills the width when it gives none),
// split when it flows across content areas (see flow: its height is then
// the flow's). placed is false for children that take no room (hidden).
func (lo *layouter) item(el *etree.Element, r rect, flow, split bool, scope *dataScope, som string, names naming, fl flags) (w, h float64, placed bool) {
	if len(lo.l.boxes) >= maxBoxes {
		lo.unsupported("more than %d elements", maxBoxes)
		return 0, 0, false
	}
	switch el.SelectAttrValue("presence", "visible") {
	case "hidden", "inactive":
		return 0, 0, false
	case "invisible":
		fl.hidden = true
	}
	fl = relevance(el, fl)
	name := el.SelectAttrValue("name", "")
	path := som
	if name != "" {
		path = joinSOM(som, name, names.next(name))
	}
	b := &box{el: el, kind: el.Tag, som: path, page: lo.page, hidden: fl.hidden, viewOnly: fl.viewOnly, printOnly: fl.printOnly}
	switch el.Tag {
	case "subform", "area", "exclGroup":
		if el.Tag == "subform" && (child(el, "bookend") != nil || attr(child(el, "overflow"), "leader", "") != "" || attr(child(el, "overflow"), "trailer", "") != "") {
			lo.unsupported("overflow leaders and trailers")
		}
		inner := scope
		if el.Tag == "exclGroup" {
			inner = nil // its buttons share the group's data
		}
		if el.Tag == "subform" && name != "" {
			switch bindMatch(el) {
			case "none":
			case "dataRef":
				inner = newScope(lo.resolve(scope, el))
			default:
				inner = scope.child(name)
			}
		}
		lo.l.boxes = append(lo.l.boxes, b)
		if el.Tag == "exclGroup" {
			lo.exclGroupValue(b, scope, name)
		}
		cnames := names // an unnamed container is transparent
		if name != "" {
			cnames = naming{}
		}
		if split {
			b.r = rect{r.x, r.y, attrPt(el, "w", r.w), 0}
			lo.flow(el, b, inner, path, cnames, fl)
			return b.r.w, 0, true
		}
		w, h = lo.container(el, r, inner, path, cnames, fl)
		b.r = rect{r.x, r.y, w, h}
		return w, h, true
	case "field", "draw":
		if el.Tag == "field" {
			lo.fieldValue(b, scope, name)
		}
		w, h = naturalSize(b, r.w, flow)
		b.r = rect{r.x, r.y, w, h}
		lo.l.boxes = append(lo.l.boxes, b)
		return w, h, true
	}
	return 0, 0, false
}

func joinSOM(parent, name string, i int) string {
	s := name + "[" + strconv.Itoa(i) + "]"
	if parent == "" {
		return s
	}
	return parent + "." + s
}

func bindMatch(el *etree.Element) string { return attr(child(el, "bind"), "match", "once") }

// maxInstances bounds how many instances of a subform are laid out, and
// maxBoxes how many elements in all (instances nest).
const (
	maxInstances = 10000
	maxBoxes     = 100000
)

// count is how many instances of a child are laid out: a repeatable
// subform's as its data has (at least its minimum, at most its maximum),
// else as its occur says; 1 for other children.
func (lo *layouter) count(el *etree.Element, scope *dataScope) int {
	oc := child(el, "occur")
	if el.Tag != "subform" || oc == nil {
		return 1
	}
	minN := attrInt(oc, "min", 1)
	maxN := attrInt(oc, "max", 1)
	n := attrInt(oc, "initial", minN)
	name := el.SelectAttrValue("name", "")
	if name != "" && scope != nil && scope.el != nil && (maxN > 1 || maxN < 0) && bindMatch(el) == "once" {
		// The data decides how many there are.
		n = max(len(children(scope.el, name))-scope.used[name], minN)
	}
	if maxN >= 0 {
		n = min(n, maxN)
	}
	if n > maxInstances {
		lo.unsupported("more than %d instances of a subform", maxInstances)
		n = maxInstances
	}
	return max(n, 0)
}

func attrInt(el *etree.Element, key string, def int) int {
	if n, err := strconv.Atoi(attr(el, key, "")); err == nil {
		return n
	}
	return def
}

// resolve follows a <bind match="dataRef" ref="$.a.b"> ($ is the scope,
// $record and $data the data's root).
func (lo *layouter) resolve(scope *dataScope, el *etree.Element) *etree.Element {
	ref := attr(child(el, "bind"), "ref", "")
	var cur *etree.Element
	switch {
	case strings.HasPrefix(ref, "$record"), strings.HasPrefix(ref, "$data"):
		cur = rootOf(scope)
		ref = strings.TrimPrefix(strings.TrimPrefix(ref, "$record"), "$data")
	case strings.HasPrefix(ref, "$"):
		if scope != nil {
			cur = scope.el
		}
		ref = strings.TrimPrefix(ref, "$")
	default:
		if scope != nil {
			cur = scope.el
		}
	}
	for _, part := range strings.Split(strings.Trim(ref, "."), ".") {
		if cur == nil || part == "" {
			continue
		}
		name, idx := part, 0
		if i := strings.IndexByte(part, '['); i >= 0 && strings.HasSuffix(part, "]") {
			name = part[:i]
			idx, _ = strconv.Atoi(part[i+1 : len(part)-1])
		}
		cur = nthChild(cur, name, idx)
	}
	return cur
}

func rootOf(scope *dataScope) *etree.Element {
	if scope == nil || scope.el == nil {
		return nil
	}
	el := scope.el
	for p := el.Parent(); p != nil && p.Tag != "data"; p = p.Parent() {
		el = p
	}
	return el
}

// dataNode finds a field's data: by name in the scope, or as its bind
// says. Its binding (a scope whose el is the node) says where it lives,
// also when the data lacks it: nil when the field is bound to nothing, or
// to a node that cannot be made.
func (lo *layouter) dataNode(el *etree.Element, scope *dataScope, name string) (*etree.Element, *dataScope) {
	found := func(n *etree.Element) (*etree.Element, *dataScope) {
		if n == nil {
			return nil, nil
		}
		return n, newScope(n)
	}
	switch bindMatch(el) {
	case "none":
		return nil, nil
	case "dataRef":
		return found(lo.resolve(scope, el))
	case "global":
		root := rootOf(scope)
		if root == nil {
			return nil, nil
		}
		return found(findElement(root, name))
	}
	if scope == nil || name == "" {
		return nil, nil
	}
	bind := scope.child(name)
	return bind.el, bind
}

// exclGroupValue gives each button of an exclusive group (box b) its state
// from the group's data, when there is some.
func (lo *layouter) exclGroupValue(b *box, scope *dataScope, name string) {
	n, bind := lo.dataNode(b.el, scope, name)
	b.bind = bind
	if n == nil {
		return
	}
	v := strings.TrimSpace(n.Text())
	b.raw = v
	for _, f := range children(b.el, "field") {
		lo.on[f] = onValue(f) == v
	}
}

// onValue is a check button's value when checked: the first of its items.
func onValue(field *etree.Element) string {
	if items := child(field, "items"); items != nil {
		for _, c := range items.ChildElements() {
			return strings.TrimSpace(c.Text())
		}
	}
	return "1"
}

// fieldValue merges a field's value: its data, else the template's.
func (lo *layouter) fieldValue(b *box, scope *dataScope, name string) {
	el := b.el
	_, kind := uiOf(el)
	if kind == "checkButton" {
		if on, ok := lo.on[el]; ok {
			b.on = on
			return
		}
		n, bind := lo.dataNode(el, scope, name)
		b.bind = bind
		if n != nil {
			b.raw = strings.TrimSpace(n.Text())
		} else {
			paras, _ := valueParagraphs(child(el, "value"))
			b.raw = text(paras)
		}
		b.on = b.raw == onValue(el)
		return
	}
	var paras []paragraph
	n, bind := lo.dataNode(el, scope, name)
	b.bind = bind
	if n != nil {
		if ex := child(n, "body"); ex != nil && len(n.ChildElements()) == 1 {
			paras = richText(n) // rich text data (an XHTML body)
		} else {
			paras = plainText(n.Text())
		}
	} else {
		paras, _ = valueParagraphs(child(el, "value"))
	}
	b.raw = text(paras)
	switch kind {
	case "signature", "button", "imageEdit", "barcode":
		return
	case "passwordEdit":
		for i, p := range paras {
			paras[i] = paragraph{{text: strings.Repeat("*", len([]rune(text([]paragraph{p}))))}}
		}
	case "choiceList":
		paras = choiceText(el, paras)
	}
	if p := child(child(el, "format"), "picture"); p != nil {
		paras = formatDate(strings.TrimSpace(p.Text()), paras)
	}
	b.value = paras
}

// choiceText shows a list's choice by its display text, when the list
// saves other values.
func choiceText(el *etree.Element, paras []paragraph) []paragraph {
	if len(paras) != 1 {
		return paras
	}
	v := text(paras)
	for _, o := range choiceOptions(el) {
		if o.Value == v {
			return plainText(o.Label)
		}
	}
	return paras
}

// formatDate shows an ISO date (the data's form) as a date picture asks:
// date{DD.MM.YYYY}, or a bare DD/MM/YYYY.
func formatDate(picture string, paras []paragraph) []paragraph {
	if len(paras) != 1 {
		return paras
	}
	v := text(paras)
	if len(v) != 10 || v[4] != '-' || v[7] != '-' {
		return paras
	}
	pic := picture
	if strings.HasPrefix(pic, "date{") && strings.HasSuffix(pic, "}") {
		pic = pic[5 : len(pic)-1]
	} else if strings.ContainsAny(pic, "{}") {
		return paras
	}
	y, m, d := v[:4], v[5:7], v[8:10]
	r := strings.NewReplacer("YYYY", y, "YY", y[2:], "MM", m, "DD", d)
	return []paragraph{{{text: r.Replace(pic)}}}
}

// naturalSize is a field's or draw's size: as given, else what its
// content needs (avail is the width of a top-to-bottom flow, which an
// element without w fills).
func naturalSize(b *box, avail float64, flow bool) (w, h float64) {
	el := b.el
	_, hasW := measure(el.SelectAttrValue("w", ""))
	_, hasH := measure(el.SelectAttrValue("h", ""))
	w, h = attrPt(el, "w", 0), attrPt(el, "h", 0)
	if hasW && hasH {
		return w, h
	}
	m := marginOf(el)
	font := fontOf(el, defaultFont)
	paras := b.value
	if b.kind == "draw" {
		paras, _ = valueParagraphs(child(el, "value"))
	}
	tw := 0.0
	for _, p := range paras {
		tw = max(tw, paragraphWidth(p, font))
	}
	lines := max(len(paras), 1)
	th := float64(lines) * lineHeight(font.size)
	if c := captionOf(el, font, defaultPara); c != nil {
		cw, chh := captionSize(c)
		switch c.placement {
		case "top", "bottom":
			th += chh
			tw = max(tw, cw)
		default:
			tw += cw
			th = max(th, chh)
		}
	}
	if !hasW {
		w = tw + m.left + m.right
		if flow && avail > 0 {
			w = avail
		}
		w = max(w, attrPt(el, "minW", 0))
		if mw := attrPt(el, "maxW", 0); mw > 0 {
			w = min(w, mw)
		}
	}
	if !hasH {
		h = clampH(el, th+m.top+m.bottom)
	}
	return w, h
}

// captionSize is the room a caption takes beside (w) or above (h) its
// field: its reserve, else its text's.
func captionSize(c *captionSpec) (w, h float64) {
	tw := 0.0
	for _, p := range c.paras {
		tw = max(tw, paragraphWidth(p, c.font))
	}
	w = tw + c.margin.left + c.margin.right + c.para.marginLeft + c.para.marginRight
	h = float64(len(c.paras))*lineHeight(c.font.size) + c.margin.top + c.margin.bottom
	if !c.auto {
		w, h = c.reserve, c.reserve
	}
	return w, h
}

// parts splits a field's box: inside its margin, the caption's side and
// the rest, its user interface (where its value, or signature, goes).
func parts(b *box) (caption *captionSpec, capRect, ui rect) {
	el := b.el
	content := b.r.inset(marginOf(el))
	ui = content
	caption = captionOf(el, fontOf(el, defaultFont), paraOf(el, defaultPara))
	if caption == nil {
		return nil, rect{}, ui
	}
	cw, ch := captionSize(caption)
	switch caption.placement {
	case "right":
		cw = min(cw, content.w)
		capRect = rect{content.x + content.w - cw, content.y, cw, content.h}
		ui.w -= cw
	case "top":
		ch = min(ch, content.h)
		capRect = rect{content.x, content.y, content.w, ch}
		ui.y += ch
		ui.h -= ch
	case "bottom":
		ch = min(ch, content.h)
		capRect = rect{content.x, content.y + content.h - ch, content.w, ch}
		ui.h -= ch
	case "inline":
		capRect = content
	default: // left
		cw = min(cw, content.w)
		capRect = rect{content.x, content.y, cw, content.h}
		ui.x += cw
		ui.w -= cw
	}
	return caption, capRect, ui
}

// SignatureField is a signature field of the form, as Acrobat names and
// places it.
type SignatureField struct {
	// Name is its SOM name, form1[0].body[0].SignatureField1[0]: Acrobat's
	// field names, partial names joined with ".".
	Name string
	// Path are the partial names, outermost first.
	Path    []string
	Caption string // what the form writes by it ("Semnătură utilizator")
	Tooltip string
	// Page is its page (from 1) and Rect its place in the page's PDF user
	// space (from the bottom-left corner) when the form can be laid out;
	// Page is 0 when it cannot.
	Page int
	Rect [4]float64
}

// SignatureFields lists the form's signature fields in document order.
// Hidden ones are left out; invisible ones are kept, without a page.
func (f *Form) SignatureFields() []SignatureField {
	l, err := f.layout()
	if l == nil {
		return nil
	}
	var out []SignatureField
	for _, b := range l.boxes {
		if b.master || b.kind != "field" || b.som == "" {
			continue
		}
		if _, kind := uiOf(b.el); kind != "signature" {
			continue
		}
		sf := SignatureField{Name: b.som, Path: strings.Split(b.som, "."), Tooltip: strings.TrimSpace(attrText(child(child(b.el, "assist"), "toolTip")))}
		c, _, ui := parts(b)
		if c != nil {
			sf.Caption = strings.TrimSpace(text(c.paras))
		}
		if err == nil && !b.hidden {
			sf.Page = b.page + 1
			sf.Rect = l.pdfRect(b.page, ui)
		}
		out = append(out, sf)
	}
	return out
}

// pdfRect is a box on a page in PDF user space (from the bottom-left).
func (l *layout) pdfRect(page int, r rect) [4]float64 {
	h := l.pages[page].h
	return [4]float64{r.x, h - r.y - r.h, r.x + r.w, h - r.y}
}

func attrText(el *etree.Element) string {
	if el == nil {
		return ""
	}
	return el.Text()
}

// PageSize is the size of the form's first page in points, and whether
// it is known.
func (f *Form) PageSize() (w, h float64, ok bool) {
	l, err := f.layout()
	if l == nil || err != nil {
		return 0, 0, false
	}
	return l.pages[0].w, l.pages[0].h, true
}

// Pages is how many pages the form is laid out on (0 when it cannot be).
func (f *Form) Pages() int {
	l, err := f.layout()
	if l == nil || err != nil {
		return 0
	}
	return len(l.pages)
}
