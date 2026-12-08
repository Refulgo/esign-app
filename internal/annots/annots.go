// Package annots lists a document's annotations (comments, highlights,
// drawings) and writes new, edited and deleted ones as one incremental
// update, so the signatures it carries stay valid where they allow
// annotations (approval signatures, certification with P=3).
//
// What it writes is shaped for internal/changes, which judges each object
// by its role in the earlier revision: an edit redefines the annotation
// dictionary and points it at a new appearance stream (an existing stream
// has no role, so changing it would count as an unknown change); a delete
// takes the annotation out of its page's /Annots and frees the dictionary
// only. Apply checks its own result with the classifier.
package annots

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"math"
	"slices"
	"strings"
	"time"

	"github.com/Refulgo/esign-app/internal/changes"
	"github.com/Refulgo/esign-app/internal/pdfcrypt"
	"github.com/Refulgo/esign-app/internal/pdfread"
	"github.com/Refulgo/esign-app/internal/pdfsig"
	"github.com/Refulgo/esign-app/internal/pdfwrite"
	"github.com/Refulgo/esign-app/internal/xfa"
	"github.com/digitorus/pdf"
)

// Annot is an annotation of the document.
type Annot struct {
	// ID is the annotation's object ("12 0"), what Draft names it by.
	ID       string     `json:"id"`
	Page     int        `json:"page"`
	Subtype  string     `json:"subtype"`
	Rect     [4]float64 `json:"rect"`
	Contents string     `json:"contents"`
	Author   string     `json:"author"`
	Modified *time.Time `json:"modified"`
	// Color is the annotation's RGB colour (0–1), nil when it has none or
	// another colour space.
	Color []float64 `json:"color"`
	// Editable annotations can be deleted, TextEditable ones also have
	// their text changed (not text boxes: their appearance shows the text,
	// which Apply does not redraw), and Restyle ones (those Apply can
	// redraw) their colour.
	Editable     bool `json:"editable"`
	TextEditable bool `json:"textEditable"`
	Restyle      bool `json:"restyle"`
	// ReplyTo is the ID of the annotation this one replies to (/IRT), if
	// any: deleting that one deletes its replies too.
	ReplyTo string `json:"replyTo,omitempty"`
}

// markup are the annotation types offered for editing and deleting: the
// ones people add while reviewing. Links, widgets, popups (edited with
// their parent) and the like are left alone.
var markup = []string{"Text", "FreeText", "Line", "Square", "Circle", "Polygon", "PolyLine", "Highlight", "Underline", "Squiggly", "StrikeOut", "Stamp", "Caret", "Ink", "FileAttachment", "Sound"}

// textEditable reports whether the text of a markup annotation of type st
// can be changed: not a text box's, which its appearance draws.
func textEditable(st string) bool { return slices.Contains(markup, st) && st != "FreeText" }

// restyle are the types Apply draws itself.
var restyle = []string{"Text", "Highlight", "Ink"}

// Refusal is a reason not to change the document's annotations.
type Refusal struct{ Reason string }

func (r *Refusal) Error() string { return r.Reason }

// maxAnnots bounds the annotations read per page.
const maxAnnots = 5000

// List returns the document's annotations, page by page, popups left
// out.
func List(r io.ReaderAt, size int64) (out []Annot, err error) {
	defer func() {
		if v := recover(); v != nil { // the PDF reader panics on some input
			err = fmt.Errorf("could not read the annotations: %v", v)
		}
	}()
	rdr, err := pdfread.Reader(r, size)
	if err != nil {
		return nil, err
	}
	out = []Annot{}
	eachAnnot(pdfsig.Pages(rdr), func(page int, a pdf.Value) {
		if st := a.Key("Subtype").Name(); st != "Widget" && st != "Popup" && st != "Link" {
			out = append(out, describe(a, page))
		}
	})
	return out, nil
}

// eachAnnot calls fn with each annotation the pages list as its own object,
// and its page (1-based).
func eachAnnot(pages []pdf.Value, fn func(page int, a pdf.Value)) {
	for i, pg := range pages {
		annots := pg.Key("Annots")
		for k := 0; k < annots.Len() && k < maxAnnots; k++ {
			if a := annots.Index(k); a.Kind() == pdf.Dict && a.GetPtr().GetID() != 0 {
				fn(i+1, a)
			}
		}
	}
}

func describe(a pdf.Value, page int) Annot {
	st := a.Key("Subtype").Name()
	an := Annot{
		ID: idOf(a.GetPtr()), Page: page, Subtype: st,
		Contents: a.Key("Contents").Text(), Author: a.Key("T").Text(),
		Editable: slices.Contains(markup, st), TextEditable: textEditable(st), Restyle: slices.Contains(restyle, st),
		Rect: readRect(a.Key("Rect")),
	}
	if irt := a.Key("IRT"); irt.GetPtr().GetID() != 0 {
		an.ReplyTo = idOf(irt.GetPtr())
	}
	if t, ok := pdfwrite.ParseDate(a.Key("M").Text()); ok {
		an.Modified = &t
	}
	if c := a.Key("C"); c.Len() == 3 {
		an.Color = []float64{c.Index(0).Float64(), c.Index(1).Float64(), c.Index(2).Float64()}
	}
	return an
}

func idOf(p pdf.Ptr) string { return fmt.Sprintf("%d %d", p.GetID(), p.GetGen()) }

// Draft is a set of changes to the annotations, applied together.
type Draft struct {
	Add    []New    `json:"add"`
	Edit   []Edit   `json:"edit"`
	Delete []string `json:"delete"` // IDs
}

// Kinds of new annotations.
const (
	KindHighlight = "highlight"
	KindNote      = "note"
	KindInk       = "ink"
)

// New is an annotation to add. Coordinates are in the page's user space.
type New struct {
	Kind     string     `json:"kind"`
	Page     int        `json:"page"`
	Color    [3]float64 `json:"color"`
	Contents string     `json:"contents"`
	// Quads are a highlight's lines: each the four corners upper-left,
	// upper-right, lower-left, lower-right (QuadPoints order).
	Quads [][8]float64 `json:"quads"`
	// At is a note's icon's upper-left corner.
	At [2]float64 `json:"at"`
	// Strokes and Width are an ink drawing's lines and pen width.
	Strokes [][][2]float64 `json:"strokes"`
	Width   float64        `json:"width"`
}

// Edit changes an existing annotation's text or (when it can be redrawn)
// colour.
type Edit struct {
	ID       string      `json:"id"`
	Contents *string     `json:"contents"`
	Color    *[3]float64 `json:"color"`
}

// Empty reports whether the draft changes nothing.
func (d Draft) Empty() bool { return len(d.Add)+len(d.Edit)+len(d.Delete) == 0 }

// Limits on a draft, against runaway input.
const (
	maxNew     = 2000
	maxPoints  = 50000
	maxQuads   = 2000
	maxText    = 20000
	noteSize   = 20.0
	popupW     = 220.0
	popupH     = 120.0
	minInkPen  = 0.25
	maxInkPen  = 50
	defaultPen = 1.5
)

// Apply returns the incremental update making the draft's changes to the
// document (size bytes of r), with author (may be empty) and now as their
// author and time. It refuses a document whose signatures forbid
// annotations.
func Apply(r io.ReaderAt, size int64, d Draft, author string, now time.Time) (tail []byte, err error) {
	defer func() {
		if v := recover(); v != nil {
			err = fmt.Errorf("could not update the annotations: %v", v)
		}
	}()
	if d.Empty() {
		return nil, errors.New("no changes to the annotations")
	}
	if len(d.Add) > maxNew {
		return nil, fmt.Errorf("too many new annotations (%d)", len(d.Add))
	}
	u, crypt, err := pdfread.Update(r, size)
	if err != nil {
		return nil, fmt.Errorf("the document cannot be updated: %w", err)
	}
	if err := CanAnnotate(pdfsig.ReadWith(u.Reader(), r, size), crypt); err != nil {
		return nil, err
	}
	if xfa.DetectDynamic(u.Reader()) != nil {
		return nil, ErrXFA // signed or not
	}
	w := writer{u: u, pages: pdfsig.Pages(u.Reader()), author: author, now: pdfwrite.Text(pdfwrite.Date(now)), add: map[int][]string{}, drop: map[pdf.Ptr]bool{}}
	w.index()
	for _, id := range d.Delete {
		if err := w.delete(id); err != nil {
			return nil, err
		}
	}
	for _, e := range d.Edit {
		if err := w.edit(e); err != nil {
			return nil, err
		}
	}
	for _, n := range d.Add {
		if err := w.addNew(n); err != nil {
			return nil, err
		}
	}
	if err := w.finish(); err != nil {
		return nil, err
	}
	tail, err = u.Bytes()
	if err != nil {
		return nil, err
	}
	if err := selfCheck(r, size, tail); err != nil {
		return nil, fmt.Errorf("the annotated document failed its own check (nothing was saved): %w", err)
	}
	return tail, nil
}

// CanAnnotate says why annotations may not be changed in a document with
// these fields and encryption (nil for none), or nil: its signatures must
// allow it (no certification, or one allowing comments; no lock), and its
// permissions.
func CanAnnotate(fields []pdfsig.Field, crypt *pdfcrypt.Handler) error {
	p := changes.PolicyOf(fields)
	if p.Allows(changes.Annotation, "") {
		if !crypt.Allowed().Annotate {
			return ErrPermissions
		}
		return nil
	}
	if p.XFA {
		return ErrXFA
	}
	if slices.ContainsFunc(fields, func(f pdfsig.Field) bool { return f.Signed && f.MDP > 0 && f.MDP < 3 }) {
		return &Refusal{"The document is certified without permission to comment: adding or changing annotations would break its certification."}
	}
	return &Refusal{"The document was locked by a signer: adding or changing annotations would break that signature."}
}

// ErrPermissions refuses comments on an encrypted document whose
// permissions do not allow them, opened without its permissions password.
var ErrPermissions = &Refusal{"The document's permissions don't allow comments. Enter its permissions password to add or change them."}

// ErrXFA refuses comments on dynamic XFA forms, whose pages the form
// draws (Acrobat does not allow them either).
var ErrXFA = &Refusal{"Comments cannot be added to an XFA form."}

type writer struct {
	u      *pdfwrite.Update
	pages  []pdf.Value // the document's pages, in order
	author string
	now    string // the /M value
	byID   map[string]found
	// replies are the annotations replying to each one (/IRT).
	replies map[pdf.Ptr][]pdf.Value
	add     map[int][]string // page → new annotation references
	drop    map[pdf.Ptr]bool // annotations leaving their page
}

type found struct {
	page  int
	value pdf.Value
}

// index finds the document's annotations by ID.
func (w *writer) index() {
	w.byID = map[string]found{}
	w.replies = map[pdf.Ptr][]pdf.Value{}
	eachAnnot(w.pages, func(page int, a pdf.Value) {
		w.byID[idOf(a.GetPtr())] = found{page, a}
		if irt := a.Key("IRT").GetPtr(); irt.GetID() != 0 {
			w.replies[irt] = append(w.replies[irt], a)
		}
	})
}

// existing finds an annotation the draft may change.
func (w *writer) existing(id string) (found, error) {
	f, ok := w.byID[id]
	if !ok {
		return f, fmt.Errorf("annotation %s is not in the document", id)
	}
	if !slices.Contains(markup, f.value.Key("Subtype").Name()) {
		return f, fmt.Errorf("annotation %s cannot be changed here", id)
	}
	if w.drop[f.value.GetPtr()] {
		return f, fmt.Errorf("annotation %s is deleted", id)
	}
	return f, nil
}

func (w *writer) delete(id string) error {
	f, err := w.existing(id)
	if err != nil {
		return err
	}
	w.remove(f.value)
	return nil
}

// remove takes the annotation a out of its page, with its popup and its
// replies (annotations whose /IRT names it), which would otherwise point
// at a freed object.
func (w *writer) remove(a pdf.Value) {
	ptr := a.GetPtr()
	if w.drop[ptr] {
		return
	}
	w.drop[ptr] = true
	w.u.Free(ptr)
	// Its popup, when it is listed with the page's annotations.
	if pf, ok := w.byID[idOf(a.Key("Popup").GetPtr())]; ok {
		w.remove(pf.value)
	}
	for _, r := range w.replies[ptr] {
		w.remove(r)
	}
}

func (w *writer) edit(e Edit) error {
	if f, ok := w.byID[e.ID]; ok && w.drop[f.value.GetPtr()] {
		return nil // deleted with the annotation it replies to
	}
	f, err := w.existing(e.ID)
	if err != nil {
		return err
	}
	a := f.value
	st := a.Key("Subtype").Name()
	repl := map[string]string{"M": w.now}
	if e.Contents != nil {
		switch {
		case !textEditable(st):
			return fmt.Errorf("the text of a %s annotation cannot be changed here", st)
		case len(*e.Contents) > maxText:
			return errors.New("the comment is too long")
		}
		repl["Contents"] = pdfwrite.Text(*e.Contents)
		// Rich text, which viewers show in preference to /Contents, would
		// keep the old text.
		repl["RC"] = ""
	}
	if e.Color != nil {
		if !slices.Contains(restyle, st) {
			return fmt.Errorf("the colour of a %s annotation cannot be changed here", st)
		}
		c := clampColor(*e.Color)
		repl["C"] = "[" + pdfwrite.Nums(c[:]) + "]"
		// A new appearance stream: the old one is left as it is.
		if ap, ok := w.redraw(a, c); ok {
			repl["AP"] = "<< /N " + pdfwrite.Ref(ap) + " >>"
		}
	}
	return w.u.SetWith(a, repl)
}

// redraw draws an existing annotation again in colour c.
func (w *writer) redraw(a pdf.Value, c [3]float64) (pdf.Ptr, bool) {
	rect := readRect(a.Key("Rect"))
	switch a.Key("Subtype").Name() {
	case "Text":
		return w.u.Add(noteAppearance(c)), true
	case "Highlight":
		q := a.Key("QuadPoints")
		var quads [][8]float64
		for i := 0; i+7 < q.Len(); i += 8 {
			var quad [8]float64
			for k := range quad {
				quad[k] = q.Index(i + k).Float64()
			}
			quads = append(quads, quad)
		}
		if len(quads) == 0 {
			return pdf.Ptr{}, false
		}
		return w.u.Add(highlightAppearance(rect, quads, c)), true
	case "Ink":
		ink := a.Key("InkList")
		var strokes [][][2]float64
		for i := 0; i < ink.Len(); i++ {
			s := ink.Index(i)
			var st [][2]float64
			for k := 0; k+1 < s.Len(); k += 2 {
				st = append(st, [2]float64{s.Index(k).Float64(), s.Index(k + 1).Float64()})
			}
			strokes = append(strokes, st)
		}
		width := a.Key("BS").Key("W").Float64()
		if width <= 0 {
			width = 1
		}
		return w.u.Add(inkAppearance(rect, strokes, width, c)), true
	}
	return pdf.Ptr{}, false
}

func (w *writer) addNew(n New) error {
	if n.Page < 1 || n.Page > len(w.pages) {
		return fmt.Errorf("page %d is not in the document", n.Page)
	}
	pg := w.pages[n.Page-1]
	if pg.GetPtr().GetID() == 0 {
		return errors.New("the page is not an indirect object")
	}
	if len(n.Contents) > maxText {
		return errors.New("the comment is too long")
	}
	c := clampColor(n.Color)
	common := fmt.Sprintf("/Type /Annot /P %s /C [%s] /M %s /CreationDate %s /NM %s", pdfwrite.Ref(pg.GetPtr()), pdfwrite.Nums(c[:]), w.now, w.now, pdfwrite.Text(uniqueName()))
	if w.author != "" {
		common += " /T " + pdfwrite.Text(w.author)
	}
	if n.Contents != "" {
		common += " /Contents " + pdfwrite.Text(n.Contents)
	}
	var refs []string
	switch n.Kind {
	case KindHighlight:
		if len(n.Quads) == 0 || len(n.Quads) > maxQuads {
			return errors.New("a highlight needs the lines it covers")
		}
		var pts []float64
		for _, q := range n.Quads {
			pts = append(pts, q[:]...)
		}
		if !finite(pts) {
			return errors.New("bad highlight coordinates")
		}
		rect := boundsOf(pts, 0)
		ap := w.u.Add(highlightAppearance(rect, n.Quads, c))
		refs = append(refs, pdfwrite.Ref(w.u.Add(fmt.Sprintf("<< /Subtype /Highlight %s /F 4 /Rect [%s] /QuadPoints [%s] /AP << /N %s >> >>",
			common, pdfwrite.Nums(rect[:]), pdfwrite.Nums(pts), pdfwrite.Ref(ap)))))
	case KindNote:
		if !finite(n.At[:]) {
			return errors.New("bad note position")
		}
		x, y := n.At[0], n.At[1]
		rect := [4]float64{x, y - noteSize, x + noteSize, y}
		ap := w.u.Add(noteAppearance(c))
		note := w.u.Add("null") // defined once its popup is
		popup := w.u.Add(fmt.Sprintf("<< /Type /Annot /Subtype /Popup /Parent %s /P %s /Rect [%s] /Open false /F 28 >>",
			pdfwrite.Ref(note), pdfwrite.Ref(pg.GetPtr()), pdfwrite.Nums([]float64{x + noteSize, y - popupH, x + noteSize + popupW, y})))
		// NoZoom and NoRotate, as sticky notes are: the icon keeps its size
		// and stays upright.
		w.u.Set(note, fmt.Sprintf("<< /Subtype /Text %s /F 28 /Name /Comment /Open false /Rect [%s] /Popup %s /AP << /N %s >> >>",
			common, pdfwrite.Nums(rect[:]), pdfwrite.Ref(popup), pdfwrite.Ref(ap)))
		refs = append(refs, pdfwrite.Ref(note), pdfwrite.Ref(popup))
	case KindInk:
		width := n.Width
		if width == 0 {
			width = defaultPen
		}
		width = min(max(width, minInkPen), maxInkPen)
		var pts []float64
		count := 0
		var list []string
		for _, st := range n.Strokes {
			if len(st) == 0 {
				continue
			}
			var s []float64
			for _, p := range st {
				s = append(s, p[0], p[1])
			}
			count += len(st)
			pts = append(pts, s...)
			list = append(list, "["+pdfwrite.Nums(s)+"]")
		}
		if count == 0 || count > maxPoints || !finite(pts) {
			return errors.New("a drawing needs between 1 and 50000 points")
		}
		rect := boundsOf(pts, width)
		ap := w.u.Add(inkAppearance(rect, n.Strokes, width, c))
		refs = append(refs, pdfwrite.Ref(w.u.Add(fmt.Sprintf("<< /Subtype /Ink %s /F 4 /Rect [%s] /InkList [%s] /BS << /W %s >> /AP << /N %s >> >>",
			common, pdfwrite.Nums(rect[:]), strings.Join(list, " "), pdfwrite.Nums([]float64{width}), pdfwrite.Ref(ap)))))
	default:
		return fmt.Errorf("no annotation kind %q", n.Kind)
	}
	w.add[n.Page] = append(w.add[n.Page], refs...)
	return nil
}

// finish writes each changed page's /Annots, wherever it is stored.
func (w *writer) finish() error {
	drop := func(a pdf.Value) bool { return a.GetPtr().GetID() != 0 && w.drop[a.GetPtr()] }
	for i, pg := range w.pages {
		refs := w.add[i+1]
		changed := len(refs) > 0
		annots := pg.Key("Annots")
		for i := 0; !changed && i < annots.Len(); i++ {
			changed = drop(annots.Index(i))
		}
		if !changed {
			continue
		}
		if err := w.u.EditAnnots(pg, drop, refs...); err != nil {
			return err
		}
	}
	return nil
}

// selfCheck classifies the update as the validator will and requires every
// change to be one to the annotations.
func selfCheck(r io.ReaderAt, size int64, tail []byte) error {
	doc, total := pdfwrite.Concat(r, size, tail), size+int64(len(tail))
	rep, err := changes.Classify(doc, total, size, changes.Policy{})
	if err != nil {
		return err
	}
	if len(rep.Changes) == 0 {
		return errors.New("no change was found")
	}
	for _, c := range rep.Changes {
		if c.Kind != changes.Annotation {
			return fmt.Errorf("an unexpected change: %s", c.Label)
		}
	}
	return nil
}

// ---- appearances ---------------------------------------------------------------

// highlightAppearance fills the quads in c, multiplied with the page so
// the text shows through. bbox is the annotation's rectangle, in page
// space, so the quads need no transformation.
func highlightAppearance(bbox [4]float64, quads [][8]float64, c [3]float64) string {
	var b strings.Builder
	fmt.Fprintf(&b, "/GS0 gs %s rg\n", pdfwrite.Nums(c[:]))
	for _, q := range quads {
		// Upper-left, upper-right, lower-right, lower-left.
		fmt.Fprintf(&b, "%s m %s l %s l %s l h f\n", pdfwrite.Nums(q[0:2]), pdfwrite.Nums(q[2:4]), pdfwrite.Nums(q[6:8]), pdfwrite.Nums(q[4:6]))
	}
	return pdfwrite.FlateStream(fmt.Sprintf("/Type /XObject /Subtype /Form /BBox [%s] /Resources << /ExtGState << /GS0 << /BM /Multiply /ca 1 /CA 1 >> >> >>", pdfwrite.Nums(bbox[:])), []byte(b.String()))
}

// noteAppearance draws a sticky note's icon (noteSize square): a speech
// bubble in c with three lines of "text".
func noteAppearance(c [3]float64) string {
	ops := "q 0.6 w 0.25 G " + pdfwrite.Nums(c[:]) + " rg\n" +
		"1.5 5.5 m 1.5 18.5 l 18.5 18.5 l 18.5 5.5 l 9 5.5 l 5 1.5 l 6 5.5 l h B\n" +
		"0.3 G 0.9 w 4.5 14.5 m 15.5 14.5 l S 4.5 11.5 m 15.5 11.5 l S 4.5 8.5 m 12 8.5 l S\nQ"
	return pdfwrite.FlateStream("/Type /XObject /Subtype /Form /BBox [0 0 20 20] /Resources << >>", []byte(ops))
}

// inkAppearance strokes the drawing in c at width, smoothed as handwritten
// signatures are.
func inkAppearance(bbox [4]float64, strokes [][][2]float64, width float64, c [3]float64) string {
	ops := fmt.Sprintf("q %s RG %s w 1 J 1 j\n%sQ", pdfwrite.Nums(c[:]), pdfwrite.Nums([]float64{width}), pdfwrite.StrokeOps(strokes))
	return pdfwrite.FlateStream(fmt.Sprintf("/Type /XObject /Subtype /Form /BBox [%s] /Resources << >>", pdfwrite.Nums(bbox[:])), []byte(ops))
}

// ---- helpers ----------------------------------------------------------------------

func clampColor(c [3]float64) [3]float64 {
	for i, v := range c {
		if math.IsNaN(v) {
			v = 0
		}
		c[i] = min(max(v, 0), 1)
	}
	return c
}

func finite(v []float64) bool {
	for _, f := range v {
		if math.IsNaN(f) || math.IsInf(f, 0) || math.Abs(f) > 1e6 {
			return false
		}
	}
	return true
}

// boundsOf is the box around the points (x, y pairs), grown by pad.
func boundsOf(pts []float64, pad float64) [4]float64 {
	r := [4]float64{math.Inf(1), math.Inf(1), math.Inf(-1), math.Inf(-1)}
	for i := 0; i+1 < len(pts); i += 2 {
		r[0], r[1] = min(r[0], pts[i]), min(r[1], pts[i+1])
		r[2], r[3] = max(r[2], pts[i]), max(r[3], pts[i+1])
	}
	return [4]float64{r[0] - pad, r[1] - pad, r[2] + pad, r[3] + pad}
}

func readRect(v pdf.Value) [4]float64 {
	var r [4]float64
	for k := 0; k < 4 && k < v.Len(); k++ {
		r[k] = v.Index(k).Float64()
	}
	return norm(r)
}

func norm(r [4]float64) [4]float64 {
	return [4]float64{min(r[0], r[2]), min(r[1], r[3]), max(r[0], r[2]), max(r[1], r[3])}
}

// uniqueName is an annotation's /NM: unique within the document.
func uniqueName() string {
	b := make([]byte, 12)
	rand.Read(b)
	return "rdsesign-" + hex.EncodeToString(b)
}
