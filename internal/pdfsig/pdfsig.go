// Package pdfsig finds a document's signature fields: their full names,
// widget page and rectangle, and, for signed fields, the signature
// dictionary and how much of the file it covers.
package pdfsig

import (
	"fmt"
	"io"
	"math"
	"slices"
	"sort"

	"github.com/Refulgo/esign-app/internal/pdfread"
	"github.com/Refulgo/esign-app/internal/xfa"
	"github.com/digitorus/pdf"
)

// Coverage of the file by a signature's byte range.
const (
	CoverageWhole   = "whole"   // the signature covers the file up to its end
	CoveragePartial = "partial" // later revisions were appended after signing
)

// maxDepth bounds the field tree walk against crafted /Kids cycles.
const maxDepth = 64

// maxExtra bounds the other widgets read for one field.
const maxExtra = 10000

// Field is a signature field (/FT /Sig).
type Field struct {
	Name string     // fully qualified: partial names joined with "."
	Page int        // 1-based page of the widget; 0 for invisible signatures
	Rect [4]float64 // widget rectangle in PDF user space

	Signed   bool
	Value    pdf.Value // the signature dictionary (/V) when Signed
	End      int64     // end of the signed byte range
	Coverage string    // CoverageWhole or CoveragePartial
	// Revision is the 1-based order of signed fields by byte range end.
	Revision int
	// MDP is the DocMDP permission of a certification signature (1 no
	// changes, 2 form filling and signing, 3 also annotations); 0 for an
	// approval signature.
	MDP int
	// Lock is the signature's FieldMDP restriction, if any.
	Lock *Lock
	// FieldLock is the field's own /Lock dictionary, if any: what signing
	// it locks (a box prepared for another signer), which the signature's
	// FieldMDP reference must then say.
	FieldLock *Lock
	// Layers is set when the widget uses the legacy layered appearance
	// (/FRM with /n0../n4), whose /n1 status layer viewers replace.
	Layers *Layers
	// Dict is the field dictionary and Widget its widget annotation (the
	// same object when they are merged).
	Dict, Widget pdf.Value
	// Extra are the field's other visible widgets, after Widget: the
	// initials Refulgo eSign puts on the other pages with a signature.
	Extra []PageRect
	// Initials names the field holding the signer's initials (InitialsKey),
	// whose widgets are in Extra too; Prepared are its widgets while the
	// field is not signed: the initials boxes Refulgo eSign prepared for its
	// signer, drawn when it is signed.
	Initials string
	Prepared []Widget
	// Widgets are every widget annotation of the field and of its initials
	// field, shown or not: what removing the field removes.
	Widgets []pdf.Value
	// XFA is set for a signature field of a dynamic XFA form: its name,
	// caption and place in the form's template. Until one of the form's
	// fields is signed, the form lists none of them (Dict is null): Acrobat
	// writes them then, as Refulgo eSign does.
	XFA *xfa.SignatureField
}

// Listed reports whether the document's form lists the field (an XFA
// form's fields are not listed until one is signed).
func (f Field) Listed() bool { return f.Dict.Kind() == pdf.Dict }

// Label is how the field is shown: an XFA field's caption, else its name.
func (f Field) Label() string {
	if f.XFA != nil && f.XFA.Caption != "" {
		return f.XFA.Caption
	}
	return f.Name
}

// InitialsKey names, in a read-only push button field Refulgo eSign writes,
// the signature field whose signer's initials its widgets show (or will:
// boxes prepared for another signer). Kept out of the signature field,
// whose widgets Acrobat redraws with the signature when it saves.
const InitialsKey = "RDSInitials"

// Widget is a widget annotation and its place.
type Widget struct {
	PageRect
	Dict pdf.Value
}

// PageRect is a widget's place: its 1-based page and rectangle in PDF user
// space.
type PageRect struct {
	Page int        `json:"page"`
	Rect [4]float64 `json:"rect"`
}

// Lock is a FieldMDP restriction: after signing, the listed fields
// (Action "Include"), all but them ("Exclude") or all fields ("All") must
// not change. P (PDF 2.0, 0 when absent) also restricts the document from
// then on as a DocMDP permission does: Acrobat's "Lock document after
// signing" writes /Action /All /P 1.
type Lock struct {
	Action string   `json:"action"`
	Fields []string `json:"fields"`
	P      int      `json:"p"`
}

// Locks reports whether the lock covers the named field.
func (l *Lock) Locks(field string) bool {
	if l == nil {
		return false
	}
	listed := false
	for _, f := range l.Fields {
		listed = listed || f == field
	}
	switch l.Action {
	case "All":
		return true
	case "Include":
		return listed
	case "Exclude":
		return !listed
	}
	return false
}

// references reads the signature's /Reference transforms (DocMDP, FieldMDP).
func references(sig pdf.Value) (mdp int, lock *Lock) {
	refs := sig.Key("Reference")
	for i := 0; i < refs.Len(); i++ {
		ref := refs.Index(i)
		params := ref.Key("TransformParams")
		switch ref.Key("TransformMethod").Name() {
		case "DocMDP":
			mdp = 2 // the default (ISO 32000-1 Table 254)
			if p := params.Key("P").Int64(); p >= 1 && p <= 3 {
				mdp = int(p)
			}
		case "FieldMDP":
			lock = ParseLock(params)
		}
	}
	return mdp, lock
}

// ParseLock reads a FieldMDP lock from its parameters: a signature
// reference's /TransformParams, or a field's /Lock dictionary; nil
// without an action.
func ParseLock(params pdf.Value) *Lock {
	action := params.Key("Action").Name()
	if action == "" {
		return nil
	}
	lock := &Lock{Action: action}
	if p := params.Key("P").Int64(); p >= 1 && p <= 3 {
		lock.P = int(p)
	}
	fs := params.Key("Fields")
	for k := 0; k < fs.Len(); k++ {
		lock.Fields = append(lock.Fields, fs.Index(k).Text())
	}
	return lock
}

// Layers locates the status layers of a legacy layered signature
// appearance (Acrobat 6 era, still written by iText and OpenPDF). Files store
// a "?" in /n1 and leave /n4 (status text) empty; Acrobat shows its
// validation glyph and text in their place.
type Layers struct {
	N1 Layer  // the /n1 layer
	N4 *Layer // the /n4 text layer, when present
}

// Layer is a form XObject (an indirect object) of a layered appearance.
type Layer struct {
	Ptr    pdf.Ptr
	BBox   [4]float64
	Matrix []float64 // its /Matrix, if any
}

// formLayer reads a replaceable (indirect) form XObject of the appearance.
func formLayer(xobjects pdf.Value, name string) *Layer {
	x := xobjects.Key(name)
	if x.Kind() != pdf.Stream || x.GetPtr() == xobjects.GetPtr() || x.GetPtr().GetID() == 0 {
		return nil // absent, or written inline and so not replaceable
	}
	bb := x.Key("BBox")
	if bb.Len() != 4 {
		return nil
	}
	l := &Layer{Ptr: x.GetPtr()}
	for i := range 4 {
		l.BBox[i] = bb.Index(i).Float64()
	}
	if m := x.Key("Matrix"); m.Len() == 6 {
		for i := range 6 {
			l.Matrix = append(l.Matrix, m.Index(i).Float64())
		}
	}
	return l
}

// Read opens the document and returns its signature fields: signed ones in
// signing order (by revision), then unsigned ones in document order.
func Read(r io.ReaderAt, size int64) ([]Field, error) {
	rdr, err := pdfread.Reader(r, size)
	if err != nil {
		return nil, err
	}
	return fields(rdr, r, size), nil
}

// ReadWith is Read on a document already opened as rdr (from r, size).
func ReadWith(rdr *pdf.Reader, r io.ReaderAt, size int64) []Field { return fields(rdr, r, size) }

// Summary counts the signed fields and returns the empty (unsigned) ones,
// without validating anything: what a document shows before validation.
func Summary(fields []Field) (signed int, empty []Field) {
	for _, f := range fields {
		if f.Signed {
			signed++
		} else {
			empty = append(empty, f)
		}
	}
	return signed, empty
}

// fields walks the field tree of an open document. r and size are the file
// the reader was opened on, used to check what follows a signed range.
func fields(rdr *pdf.Reader, r io.ReaderAt, size int64) []Field {
	pages := pageIndex(rdr)
	w := walker{pages: pages, visited: map[pdf.Ptr]bool{}}
	w.walk(rdr.Trailer().Key("Root").Key("AcroForm").Key("Fields"), "", "", pdf.Value{}, 0)
	w.xfaFields(rdr)

	for i := range w.out {
		f := &w.out[i]
		if !f.Signed {
			continue
		}
		if br, err := ByteRange(f.Value, size); err == nil {
			f.End = br[2] + br[3]
		}
		f.MDP, f.Lock = references(f.Value)
		f.Coverage = CoveragePartial
		if f.End > 0 && onlyWhitespaceAfter(r, f.End, size) {
			f.Coverage = CoverageWhole
		}
	}
	w.linkInitials() // after the locks are read
	sort.SliceStable(w.out, func(i, j int) bool {
		a, b := w.out[i], w.out[j]
		if a.Signed != b.Signed {
			return a.Signed
		}
		return a.Signed && a.End < b.End
	})
	for i := range w.out {
		if w.out[i].Signed {
			w.out[i].Revision = i + 1
		}
	}
	return w.out
}

type walker struct {
	pages   pages
	visited map[pdf.Ptr]bool
	out     []Field
	// initials are the initials fields found, by the signature field
	// they belong to.
	initials map[string][]initialsField
}

// initialsField is a push button field holding a signer's initials.
type initialsField struct {
	name    string
	widgets []Widget    // those shown
	all     []pdf.Value // every widget
}

func (w *walker) walk(kids pdf.Value, name, typ string, value pdf.Value, depth int) {
	if kids.Kind() != pdf.Array || depth > maxDepth {
		return
	}
	for i := 0; i < kids.Len(); i++ {
		f := kids.Index(i)
		if !IsField(f) {
			continue
		}
		if ptr := f.GetPtr(); ptr != kids.GetPtr() {
			if w.visited[ptr] {
				continue
			}
			w.visited[ptr] = true
		}
		full := name
		if t := f.Key("T").Text(); t != "" {
			if full != "" {
				full += "."
			}
			full += t
		}
		ft := f.Key("FT").Name()
		if ft == "" {
			ft = typ
		}
		v := f.Key("V")
		if v.IsNull() {
			v = value
		}
		children := f.Key("Kids")
		if HasFields(children) {
			w.walk(children, full, ft, v, depth+1)
			continue
		}
		if owner := f.Key(InitialsKey).Text(); owner != "" && ft == "Btn" {
			w.initialsOf(owner, full, f, children)
			continue
		}
		if ft != "Sig" {
			continue
		}
		// A terminal field's widget is its first non-field kid, or the field
		// itself when field and widget are merged.
		widget := f
		if children.Kind() == pdf.Array && children.Len() > 0 {
			widget = children.Index(0)
		}
		field := Field{Name: full, Signed: isSignature(v), Value: v, Dict: f, Widget: widget, FieldLock: ParseLock(f.Key("Lock"))}
		// Zero-area or hidden widgets are invisible signatures: no page.
		var visible bool
		field.Page, field.Rect, visible = w.place(widget)
		if !visible {
			field.Page = 0
		}
		if field.Page > 0 {
			field.Layers = layers(widget)
		}
		field.Widgets = append(field.Widgets, widget)
		for k := 1; children.Kind() == pdf.Array && k < children.Len() && k <= maxExtra; k++ {
			kid := children.Index(k)
			if kid.Kind() != pdf.Dict || IsField(kid) {
				continue
			}
			field.Widgets = append(field.Widgets, kid)
			if page, rect, visible := w.place(kid); visible && page > 0 {
				field.Extra = append(field.Extra, PageRect{Page: page, Rect: rect})
			}
		}
		w.out = append(w.out, field)
	}
}

// initialsOf records the initials field f (named name) of the signature
// field owner, with its widgets: its kids, or itself when merged.
func (w *walker) initialsOf(owner, name string, f, kids pdf.Value) {
	in := initialsField{name: name}
	widgets := []pdf.Value{f}
	if kids.Kind() == pdf.Array && kids.Len() > 0 {
		widgets = widgets[:0]
		for k := 0; k < kids.Len() && k <= maxExtra; k++ {
			widgets = append(widgets, kids.Index(k))
		}
	}
	in.all = widgets
	for _, kid := range widgets {
		if page, rect, visible := w.place(kid); visible && page > 0 {
			in.widgets = append(in.widgets, Widget{PageRect{Page: page, Rect: rect}, kid})
		}
	}
	if w.initials == nil {
		w.initials = map[string][]initialsField{}
	}
	w.initials[owner] = append(w.initials[owner], in)
}

// linkInitials gives the signature fields their initials fields: the
// first one naming the field, and for a signed field only one its
// signature locks, as Refulgo eSign signs them. Any other could have been
// added after the signature, or be left open for anyone to draw in (a box
// signed in another app, which leaves the prepared initials empty), and is
// not shown as part of the signature; a field the lock names added later
// is itself a change the signature does not allow.
func (w *walker) linkInitials() {
	for i := range w.out {
		f := &w.out[i]
		cands := w.initials[f.Name]
		k := slices.IndexFunc(cands, func(c initialsField) bool { return !f.Signed || f.Lock != nil && f.Lock.Locks(c.name) })
		if k < 0 {
			continue
		}
		in := cands[k]
		f.Initials = in.name
		f.Widgets = append(f.Widgets, in.all...)
		for _, wd := range in.widgets {
			f.Extra = append(f.Extra, wd.PageRect)
			if !f.Signed {
				f.Prepared = append(f.Prepared, wd)
			}
		}
	}
}

// xfaFields matches a dynamic XFA form's signature fields to the fields
// listed, and adds those not listed yet as empty fields.
func (w *walker) xfaFields(rdr *pdf.Reader) {
	form := xfa.DetectDynamic(rdr)
	if form == nil {
		return
	}
	listed := map[string]int{}
	for i, f := range w.out {
		listed[f.Name] = i
	}
	for _, sf := range form.SignatureFields() {
		if i, ok := listed[sf.Name]; ok {
			w.out[i].XFA = &sf
			continue
		}
		w.out = append(w.out, Field{Name: sf.Name, Page: sf.Page, Rect: sf.Rect, XFA: &sf})
	}
}

// place is a widget's page and rectangle, and whether it shows: neither
// zero-area nor hidden.
func (w *walker) place(widget pdf.Value) (page int, rect [4]float64, visible bool) {
	r := widget.Key("Rect")
	for k := 0; k < 4 && k < r.Len(); k++ {
		rect[k] = r.Index(k).Float64()
	}
	visible = math.Abs(rect[2]-rect[0]) >= 1 && math.Abs(rect[3]-rect[1]) >= 1 && !Hidden(widget)
	return w.pages.of(widget), rect, visible
}

// Hidden reports whether a widget's annotation flags (/F) hide it: Hidden
// or NoView (ISO 32000-1 table 165).
func Hidden(widget pdf.Value) bool {
	const hidden, noView = 1 << 1, 1 << 5
	return widget.Key("F").Int64()&(hidden|noView) != 0
}

func layers(widget pdf.Value) *Layers {
	frm := widget.Key("AP").Key("N").Key("Resources").Key("XObject").Key("FRM")
	xobjects := frm.Key("Resources").Key("XObject")
	n1 := formLayer(xobjects, "n1")
	if n1 == nil {
		return nil
	}
	return &Layers{N1: *n1, N4: formLayer(xobjects, "n4")}
}

// pages maps page objects and annotation objects to page numbers.
type pages struct {
	byPage  map[pdf.Ptr]int
	byAnnot map[pdf.Ptr]int
}

// Inherited is page's key, or the nearest ancestor's in the page tree,
// and the dictionary holding it; null when none has it.
func Inherited(page pdf.Value, key string) (val, holder pdf.Value) {
	for n, v := 0, page; n < 64 && v.Kind() == pdf.Dict; n, v = n+1, v.Key("Parent") {
		if x := v.Key(key); !x.IsNull() {
			return x, v
		}
	}
	return pdf.Value{}, pdf.Value{}
}

// PageRotate is page's /Rotate, inherited through the page tree, as 0, 90,
// 180 or 270 (clockwise, as displayed).
func PageRotate(page pdf.Value) int {
	if r, _ := Inherited(page, "Rotate"); r.Kind() == pdf.Integer || r.Kind() == pdf.Real {
		deg := (int(r.Float64())%360 + 360) % 360
		return deg / 90 * 90
	}
	return 0
}

// PageBox is page's visible area: its /CropBox, else its /MediaBox (both
// inherited through the page tree), normalized; US Letter when neither is
// readable.
func PageBox(page pdf.Value) [4]float64 {
	for _, key := range []string{"CropBox", "MediaBox"} {
		if b, _ := Inherited(page, key); b.Kind() == pdf.Array && b.Len() == 4 {
			x0, y0, x1, y1 := b.Index(0).Float64(), b.Index(1).Float64(), b.Index(2).Float64(), b.Index(3).Float64()
			return [4]float64{min(x0, x1), min(y0, y1), max(x0, x1), max(y0, y1)}
		}
	}
	return [4]float64{0, 0, 612, 792}
}

// Pages returns the document's page dictionaries in order, walking the page
// tree once (the reader's Page(i) walks it from the root on every call).
func Pages(rdr *pdf.Reader) []pdf.Value {
	var out []pdf.Value
	seen := map[pdf.Ptr]bool{}
	var walk func(node pdf.Value, depth int)
	walk = func(node pdf.Value, depth int) {
		if node.Kind() != pdf.Dict || depth > maxDepth {
			return
		}
		if ptr := node.GetPtr(); ptr.GetID() != 0 {
			if seen[ptr] {
				return
			}
			seen[ptr] = true
		}
		if node.Key("Type").Name() == "Pages" || node.Key("Kids").Kind() == pdf.Array {
			kids := node.Key("Kids")
			for i := 0; i < kids.Len(); i++ {
				walk(kids.Index(i), depth+1)
			}
			return
		}
		out = append(out, node)
	}
	walk(rdr.Trailer().Key("Root").Key("Pages"), 0)
	return out
}

func pageIndex(rdr *pdf.Reader) pages {
	p := pages{byPage: map[pdf.Ptr]int{}, byAnnot: map[pdf.Ptr]int{}}
	for idx, pg := range Pages(rdr) {
		i := idx + 1
		p.byPage[pg.GetPtr()] = i
		annots := pg.Key("Annots")
		for k := 0; k < annots.Len(); k++ {
			if a := annots.Index(k); a.Kind() == pdf.Dict {
				p.byAnnot[a.GetPtr()] = i
			}
		}
	}
	return p
}

func (p pages) of(widget pdf.Value) int {
	if n, ok := p.byAnnot[widget.GetPtr()]; ok {
		return n
	}
	if pg := widget.Key("P"); pg.Kind() == pdf.Dict {
		return p.byPage[pg.GetPtr()]
	}
	return 0
}

// IsField reports whether v is a field dictionary rather than a bare widget.
func IsField(v pdf.Value) bool {
	if v.Kind() != pdf.Dict {
		return false
	}
	for _, k := range []string{"T", "FT", "V", "Kids"} {
		if !v.Key(k).IsNull() {
			return true
		}
	}
	return false
}

// HasFields reports whether kids holds a field (not only widgets).
func HasFields(kids pdf.Value) bool {
	for i := 0; kids.Kind() == pdf.Array && i < kids.Len(); i++ {
		if IsField(kids.Index(i)) {
			return true
		}
	}
	return false
}

func isSignature(v pdf.Value) bool {
	return v.Kind() == pdf.Dict && !v.Key("Contents").IsNull() && v.Key("ByteRange").Kind() == pdf.Array
}

// ByteRange reads a signature's /ByteRange [a0 a1 b0 b1]: the signed bytes
// are [0, a1) and [b0, b0+b1) of a file of size bytes, around the gap that
// holds /Contents.
func ByteRange(v pdf.Value, size int64) ([4]int64, error) {
	var br [4]int64
	arr := v.Key("ByteRange")
	if arr.Len() != 4 {
		return br, fmt.Errorf("byte range has %d numbers, expected 4", arr.Len())
	}
	for i := range br {
		br[i] = arr.Index(i).Int64()
	}
	// Compared without sums, which could overflow.
	if br[0] != 0 || br[1] <= 0 || br[1] >= size || br[2] <= br[1] || br[2] > size || br[3] < 0 || br[3] > size-br[2] {
		return br, fmt.Errorf("byte range %v does not fit the file", br)
	}
	return br, nil
}

// onlyWhitespaceAfter reports whether the file holds nothing but whitespace
// after end (some writers add a newline after the signed %%EOF).
func onlyWhitespaceAfter(r io.ReaderAt, end, size int64) bool {
	if end > size {
		return false
	}
	if size-end > 64 {
		return false
	}
	b := make([]byte, size-end)
	if _, err := r.ReadAt(b, end); err != nil && err != io.EOF {
		return false
	}
	for _, c := range b {
		switch c {
		case ' ', '\r', '\n', '\t', 0:
		default:
			return false
		}
	}
	return true
}
