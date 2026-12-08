package sign

import (
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"maps"
	"slices"
	"strconv"
	"strings"

	"github.com/Refulgo/esign-app/internal/changes"
	"github.com/Refulgo/esign-app/internal/pdfsig"
	"github.com/Refulgo/esign-app/internal/pdfwrite"
	"github.com/Refulgo/esign-app/internal/xfa"
	"github.com/digitorus/pdf"
)

// Box is an empty signature field for someone to sign later.
type Box struct {
	Page int        `json:"page"` // 1-based
	Rect [4]float64 `json:"rect"` // PDF user space
	Name string     `json:"name"` // the field's name; empty: the next free SignatureN
	// Lock, when set, is what signing the box locks (the field's /Lock,
	// which the signing app turns into its signature's FieldMDP lock).
	Lock *BoxLock `json:"lock"`
	// Initials, when set, adds initials boxes for the signer: more widgets
	// of the field, which Refulgo eSign fills with the signer's initials.
	Initials *BoxInitials `json:"initials"`
}

// Box lock actions.
const (
	LockInclude = "Include" // the fields listed
	// LockOthers locks every field but the document's signature fields, so
	// the other signers can still sign theirs.
	LockOthers = "AllButSignatures"
)

// BoxLock is what signing a box locks.
type BoxLock struct {
	Action string   `json:"action"` // LockInclude or LockOthers
	Fields []string `json:"fields"` // for LockInclude: fully qualified names
}

// BoxInitials places initials boxes for a box's signer: in the boxes
// drawn by hand (one per page), and in Corner (as Placement.Corner; ""
// for none) of every other page but the box's.
type BoxInitials struct {
	Corner string            `json:"corner"`
	Boxes  []pdfsig.PageRect `json:"boxes"`
}

// Placement places a signature without a box drawn by hand (signing
// several documents): in the first empty signature field, when asked and
// there is one, else in a corner of the first or last page.
type Placement struct {
	EmptyField bool    `json:"emptyField"`
	LastPage   bool    `json:"lastPage"`
	Corner     string  `json:"corner"` // bottom-right (default), bottom-left, top-right, top-left
	Width      float64 `json:"width"`  // as the reader sees the page, in points
	Height     float64 `json:"height"`
}

// placementMargin is the distance from the page's edges, in points.
const placementMargin = 36

// place resolves p in the document: an empty field's name, or a page and a
// rectangle in its user space.
func (p Placement) place(rdr *pdf.Reader, fields []pdfsig.Field) (field string, page int, rect [4]float64, err error) {
	if p.EmptyField {
		for _, f := range fields {
			if f.Signed || f.Page == 0 || lockedBy(fields, f.Name) {
				continue
			}
			return f.Name, 0, rect, nil
		}
	}
	page = 1
	if p.LastPage {
		page = rdr.NumPage()
	}
	if page < 1 {
		return "", 0, rect, errors.New("the document has no pages")
	}
	rect, err = cornerRect(rdr.Page(page).V, p.Corner, p.Width, p.Height)
	if err != nil {
		return "", 0, rect, &Refusal{"The page is too small for the signature."}
	}
	return "", page, rect, nil
}

var errTooSmall = errors.New("the page is too small")

// cornerRect is a w × h box (as the reader sees the page, shrunk to fit)
// in a corner of page pg, placementMargin from its edges, in the page's
// user space.
func cornerRect(pg pdf.Value, corner string, w, h float64) ([4]float64, error) {
	return cornerRectAt(pg, corner, w, h, 0)
}

// cornerRectAt is cornerRect moved shift points further from the corner,
// along the page's bottom or top edge (initials of several signers side by
// side).
func cornerRectAt(pg pdf.Value, corner string, w, h, shift float64) ([4]float64, error) {
	box, rotate := pdfsig.PageBox(pg), pdfsig.PageRotate(pg)
	vw, vh := readerSize(box[2]-box[0], box[3]-box[1], rotate) // the page as the reader sees it
	w, h = min(w, vw-2*placementMargin), min(h, vh-2*placementMargin)
	if w < 10 || h < 10 || shift+w > vw-2*placementMargin {
		return [4]float64{}, errTooSmall
	}
	// The box's lower-left corner, as the reader sees the page.
	u, v := vw-placementMargin-w-shift, float64(placementMargin)
	switch corner {
	case "bottom-left":
		u = placementMargin + shift
	case "top-right":
		v = vh - placementMargin - h
	case "top-left":
		u, v = placementMargin+shift, vh-placementMargin-h
	}
	// Back to the page's user space (the page is shown turned clockwise).
	at := func(u, v float64) (float64, float64) {
		switch rotate {
		case 90:
			return box[2] - v, box[1] + u
		case 180:
			return box[2] - u, box[3] - v
		case 270:
			return box[0] + v, box[3] - u
		}
		return box[0] + u, box[1] + v
	}
	x0, y0 := at(u, v)
	x1, y1 := at(u+w, v+h)
	return normRect([4]float64{x0, y0, x1, y1}), nil
}

// Initials puts the signer's initials on the document's other pages with a
// signature, as more widgets of its field: the signature covers them, and
// changing one afterwards shows as a change to the signed field.
type Initials struct {
	Drawing *pdfwrite.Drawing // the handwritten initials, when set
	Text    string            // else these, in type ("" for the certificate's)
	Corner  string            // as Placement.Corner; default bottom-right
	// Boxes are initials boxes drawn by hand, one per page (the last for a
	// page counts): their pages get the initials there (the signature's
	// page too) instead of in the corner.
	Boxes []pdfsig.PageRect
}

// initialsW and initialsH are the initials' box, as the reader sees the
// page, in points.
const initialsW, initialsH = 72, 36

// kids are more widgets of a signed field, drawn by content: initials on
// other pages.
type kids struct {
	at      []kid
	content contentFunc
}

type kid struct {
	page pdf.Value
	rect [4]float64
}

// initialsGap is the room between initials side by side in a corner.
const initialsGap = 8

// initialsKids places the initials of cert's holder (in): in the box
// drawn for a page, else in the corner of every page but skip (the
// signature's, 1-based), leaving out pages too small for them; nil when in
// is.
func (nf *newFields) initialsKids(in *Initials, skip int, cert *x509.Certificate) *kids {
	if in == nil {
		return nil
	}
	return &kids{content: in.content(cert), at: nf.placeKids(skip, cornerName(in.Corner), in.Boxes)}
}

// maxSlots bounds the places tried beside each other in a corner.
const maxSlots = 8

// placeKids places initials boxes: the boxes drawn (the last for a page
// counts), else, unless corner is "", in corner of every page but skip,
// moved along the page's edge until it covers no widget already there
// (other signers' initials). The places are taken from then on.
func (nf *newFields) placeKids(skip int, corner string, boxes []pdfsig.PageRect) []kid {
	drawn := map[int][4]float64{}
	for _, b := range boxes {
		if r := normRect(b.Rect); r[2]-r[0] >= 1 && r[3]-r[1] >= 1 {
			drawn[b.Page] = r
		}
	}
	var out []kid
	for i, pg := range nf.allPages() {
		n := i + 1
		if pg.GetPtr().GetID() == 0 {
			continue
		}
		rect, ok := drawn[n]
		if !ok && corner != "" && n != skip {
			for slot := 0; slot < maxSlots; slot++ {
				r, err := cornerRectAt(pg, corner, initialsW, initialsH, float64(slot)*(initialsW+initialsGap))
				if err != nil {
					break // no room left along the edge
				}
				if rect, ok = r, !nf.covers(n, r); ok {
					break
				}
			}
		}
		if ok {
			out = append(out, kid{page: pg, rect: rect})
			nf.taken[n] = append(nf.taken[n], rect)
		}
	}
	return out
}

// reserve takes the places of the widgets the update adds where they are
// drawn (the boxes, their hand-drawn initials and the new signature's
// own), before any initials go in a corner, so none goes under them.
func (nf *newFields) reserve(boxes []Box, more ...pdfsig.PageRect) {
	for _, b := range boxes {
		more = append(more, pdfsig.PageRect{Page: b.Page, Rect: b.Rect})
		if b.Initials != nil {
			more = append(more, b.Initials.Boxes...)
		}
	}
	for _, r := range more {
		if r.Page > 0 {
			nf.taken[r.Page] = append(nf.taken[r.Page], normRect(r.Rect))
		}
	}
}

// allPages are the document's pages, read once per update.
func (nf *newFields) allPages() []pdf.Value {
	if nf.pageList == nil {
		nf.pageList = pdfsig.Pages(nf.u.Reader())
	}
	return nf.pageList
}

// covers reports whether rect covers a widget on page n.
func (nf *newFields) covers(n int, rect [4]float64) bool {
	return slices.ContainsFunc(nf.taken[n], func(r [4]float64) bool { return overlaps(r, rect) })
}

// overlaps reports whether two normalized rectangles share some area.
func overlaps(a, b [4]float64) bool {
	return a[0] < b[2] && b[0] < a[2] && a[1] < b[3] && b[1] < a[3]
}

// cornerName is a corner as Placement.Corner names it, the default
// spelled out.
func cornerName(c string) string {
	if c == "" {
		return "bottom-right"
	}
	return c
}

// lockedBy reports whether an earlier signature locks the field.
func lockedBy(fields []pdfsig.Field, name string) bool {
	for _, g := range fields {
		if g.Signed && g.Lock.Locks(name) {
			return true
		}
	}
	return false
}

// PrepareFields returns the incremental update adding empty signature
// fields (boxes) to the document, and their names. Added after a signature,
// they show as a change after signing; added with it (Request.Boxes), that
// signature covers them.
func PrepareFields(r io.ReaderAt, size int64, boxes []Box) ([]byte, []string, error) {
	if len(boxes) == 0 {
		return nil, nil, errors.New("no signature boxes to add")
	}
	u, err := newUpdate(r, size)
	if err != nil {
		return nil, nil, err
	}
	if xfa.DetectDynamic(u.Reader()) != nil {
		return nil, nil, &Refusal{"Boxes for other signers cannot be added to an XFA form: its signature fields are part of its design."}
	}
	fields := pdfsig.ReadWith(u.Reader(), r, size)
	nf := makeNewFields(u, fields, changes.PolicyOf(fields), changes.FormField, map[string]string{})
	nf.reserve(boxes)
	if err := nf.addBoxes(boxes); err != nil {
		return nil, nil, err
	}
	if err := nf.exceptNewBoxes(fields, ""); err != nil {
		return nil, nil, err
	}
	if err := nf.finish(); err != nil {
		return nil, nil, err
	}
	tail, err := u.Bytes()
	return tail, nf.names, err
}

// newFields collects the signature fields one update adds, then lists them
// in their pages' /Annots and the form's /Fields at once: appending one at
// a time would make each append replace the last.
type newFields struct {
	u       *pdfwrite.Update
	used    map[string]bool
	policy  changes.Policy   // what the earlier signatures allow
	widgets []widgetRef      // for their pages' /Annots
	fields  []string         // for the form's /Fields
	drop    map[pdf.Ptr]bool // widgets leaving their pages' /Annots
	names   []string         // of the boxes added
	added   []string         // of the boxes added and their initials fields
	// form holds entries for /AcroForm (/SigFlags when signing); root,
	// entries for the catalog (/Perms when certifying).
	form, root map[string]string
	// kind is the change the new fields make, as the earlier signatures
	// judge it: changes.FormField, or changes.DocTimestamp (allowed always).
	kind string
	// pages holds entries to set in pages' dictionaries (an XFA form drawn
	// as its pages), written with their /Annots; drawing has the pages the
	// form adds.
	pages   map[pdf.Ptr]pageEdit
	drawing *xfa.Drawing
	// sigNames are the names of the document's signature fields and of
	// those the update adds; taken are the places (normalized) of their
	// widgets, by page, which corner initials move beside; pageList is
	// the document's pages (allPages).
	sigNames []string
	taken    map[int][][4]float64
	pageList []pdf.Value
}

// pageEdit is a page and the entries an update sets in it.
type pageEdit struct {
	pg   pdf.Value
	repl map[string]string
}

// makeNewFields starts an update's new fields of kind (see newFields) in a
// document with fields, whose signatures allow policy, with form's entries
// for /AcroForm.
func makeNewFields(u *pdfwrite.Update, fields []pdfsig.Field, policy changes.Policy, kind string, form map[string]string) newFields {
	var sigNames []string
	taken := map[int][][4]float64{}
	for _, f := range fields {
		sigNames = append(sigNames, f.Name)
		if f.Initials != "" {
			sigNames = append(sigNames, f.Initials)
		}
		if f.Page > 0 {
			taken[f.Page] = append(taken[f.Page], normRect(f.Rect))
		}
		for _, e := range f.Extra {
			taken[e.Page] = append(taken[e.Page], normRect(e.Rect))
		}
	}
	return newFields{u: u, used: usedNames(u.Reader(), fields), policy: policy, form: form, root: map[string]string{}, kind: kind, drop: map[pdf.Ptr]bool{}, sigNames: sigNames, taken: taken}
}

// widgetRef is a widget and its page: one of the document's (page), or
// one the update adds (page null).
type widgetRef struct {
	page pdf.Value
	ptr  pdf.Ptr
	ref  string
}

// usedNames are the names of the document's fields, top-level ones
// included.
func usedNames(rdr *pdf.Reader, fields []pdfsig.Field) map[string]bool {
	used := map[string]bool{}
	for _, f := range fields {
		used[f.Name] = true
	}
	top := rdr.Trailer().Key("Root").Key("AcroForm").Key("Fields")
	for i := 0; i < top.Len(); i++ {
		used[top.Index(i).Key("T").Text()] = true
	}
	return used
}

// name returns want when it is free, else the first free SignatureN.
func (nf *newFields) name(want string) (string, error) {
	if want != "" {
		if nf.used[want] {
			return "", &Refusal{fmt.Sprintf("The document already has a field named “%s”.", want)}
		}
		nf.used[want] = true
		return want, nil
	}
	for n := 1; ; n++ {
		if name := "Signature" + strconv.Itoa(n); !nf.used[name] {
			nf.used[name] = true
			return name, nil
		}
	}
}

// add adds a signature field merged with its widget: signed with sig when
// it is set, else empty; lock, when set, is its /Lock dictionary. content
// draws its appearance.
func (nf *newFields) add(b Box, sig *pdf.Ptr, lock string, content contentFunc) (string, error) {
	rdr := nf.u.Reader()
	if b.Page < 1 || b.Page > rdr.NumPage() {
		return "", fmt.Errorf("page %d is not in the document", b.Page)
	}
	pg := rdr.Page(b.Page).V
	if pg.GetPtr().GetID() == 0 {
		return "", errors.New("the page is not an indirect object")
	}
	name, err := nf.name(b.Name)
	if err != nil {
		return "", err
	}
	if err := nf.allowed(name); err != nil {
		return "", err
	}
	nf.sigNames = append(nf.sigNames, name)
	field := "/FT /Sig /T " + pdfwrite.Text(name)
	if sig != nil {
		field += " /V " + pdfwrite.Ref(*sig)
	}
	if lock != "" {
		field += " /Lock " + lock
	}
	appearance := func(rect [4]float64, rotate int) (pdf.Ptr, bool) {
		if content == nil {
			return pdf.Ptr{}, false
		}
		return addAppearance(nf.u, rect, rotate, content)
	}
	nf.fields = append(nf.fields, nf.widget(field, sig != nil, pg, b.Rect, appearance))
	return name, nil
}

// allowed refuses a new field named name the earlier signatures do not
// allow: a certification allows signing existing fields only, and a field
// lock (All, or Exclude without this name) covers new fields too, judged
// by name as the validator judges the new field.
func (nf *newFields) allowed(name string) error {
	if !nf.policy.Allows(nf.kind, name) {
		return &Refusal{"The document is certified or locked: it can only be signed in one of its empty signature fields. A new signature field, box or initials would break its signatures."}
	}
	return nil
}

// addInitials adds the initials field of the signature field owner: a
// read-only push button (pdfsig.InitialsKey names owner) with a widget per
// kid, drawn by ks.content; signed, its widgets are locked (its signer's
// initials), else they are boxes for them. It returns the field's name, ""
// when there are no kids. Kept out of the signature field: Acrobat redraws
// a signature field's widgets with the signature when it saves.
func (nf *newFields) addInitials(owner string, ks *kids, signed bool) (string, error) {
	if ks == nil || len(ks.at) == 0 {
		return "", nil
	}
	name := owner + " initials"
	for n := 2; nf.used[name]; n++ {
		name = fmt.Sprintf("%s initials %d", owner, n)
	}
	if err := nf.allowed(name); err != nil {
		return "", err
	}
	nf.used[name] = true
	parent := nf.u.Add("null") // defined below, once its kids are
	appearance := nf.sharedAppearance(ks.content)
	refs := make([]string, 0, len(ks.at))
	for _, k := range ks.at {
		refs = append(refs, nf.widget("/Parent "+pdfwrite.Ref(parent), signed, k.page, k.rect, appearance))
	}
	const readOnlyPushButton = 1 | 1<<16
	nf.u.Set(parent, fmt.Sprintf("<< /FT /Btn /Ff %d /T %s /%s %s /Kids [%s] >>", readOnlyPushButton, pdfwrite.Text(name), pdfsig.InitialsKey, pdfwrite.Text(owner), strings.Join(refs, " ")))
	nf.fields = append(nf.fields, pdfwrite.Ref(parent))
	nf.sigNames = append(nf.sigNames, name)
	return name, nil
}

// appearanceFunc adds the appearance of a widget at rect on a page shown
// rotated by rotate; false for none.
type appearanceFunc func(rect [4]float64, rotate int) (pdf.Ptr, bool)

// widget adds a widget annotation on page pg at rect with the field
// entries (or /Parent) given, signed or not, and lists it in the page's
// /Annots; appearance draws it.
func (nf *newFields) widget(entries string, signed bool, pg pdf.Value, rect [4]float64, appearance appearanceFunc) string {
	return nf.widgetAt(entries, signed, pg, pg.GetPtr(), rect, appearance)
}

// widgetAt is widget on the page ptr: pg, or a page the update adds (pg
// null).
func (nf *newFields) widgetAt(entries string, signed bool, pg pdf.Value, ptr pdf.Ptr, rect [4]float64, appearance appearanceFunc) string {
	rect = normRect(rect)
	rotate := pdfsig.PageRotate(pg)
	widget := fmt.Sprintf("<< /Type /Annot /Subtype /Widget %s /Rect [%s] /P %s", entries, pdfwrite.Nums(rect[:]), pdfwrite.Ref(ptr))
	if signed {
		widget += " /F 132" // print, locked
	} else {
		widget += " /F 4" // print
	}
	if apRef, ok := appearance(rect, rotate); ok {
		widget += " /AP << /N " + pdfwrite.Ref(apRef) + " >>"
	}
	if mk := widgetMK(rotate); mk != "" {
		widget += " /MK " + mk
	}
	ref := pdfwrite.Ref(nf.u.Add(widget + " >>"))
	nf.widgets = append(nf.widgets, widgetRef{pg, ptr, ref})
	return ref
}

// sharedAppearance adds content's appearance for widgets, one stream per
// size and rotation.
func (nf *newFields) sharedAppearance(content contentFunc) appearanceFunc {
	type key struct {
		w, h   float64
		rotate int
	}
	shared := map[key]pdf.Ptr{}
	return func(rect [4]float64, rotate int) (pdf.Ptr, bool) {
		k := key{rect[2] - rect[0], rect[3] - rect[1], rotate}
		if p, ok := shared[k]; ok {
			return p, true
		}
		p, ok := addAppearance(nf.u, rect, rotate, content)
		if ok {
			shared[k] = p
		}
		return p, ok
	}
}

// addBoxes adds empty fields for other signers, with their initials
// fields and locks. A lock of every field but the signature fields leaves
// out their initials fields too.
func (nf *newFields) addBoxes(boxes []Box) error {
	type pending struct {
		ptr  pdf.Ptr
		lock *BoxLock
		name string
	}
	var locks []pending
	for _, b := range boxes {
		lock := ""
		var ptr pdf.Ptr
		if b.Lock != nil {
			switch b.Lock.Action {
			case LockInclude:
				if len(b.Lock.Fields) == 0 {
					return &Refusal{"A box's lock names no fields."}
				}
			case LockOthers:
			default:
				return fmt.Errorf("no box lock action %q", b.Lock.Action)
			}
			// Written once every box has its name (LockOthers lists them).
			ptr = nf.u.Add("null")
			lock = pdfwrite.Ref(ptr)
		}
		name, err := nf.add(b, nil, lock, boxContent)
		if err != nil {
			return err
		}
		nf.names = append(nf.names, name)
		nf.added = append(nf.added, name)
		if in := b.Initials; in != nil {
			ks := &kids{content: initialsBoxContent, at: nf.placeKids(b.Page, in.Corner, in.Boxes)}
			initials, err := nf.addInitials(name, ks, false)
			if err != nil {
				return err
			}
			if initials != "" {
				nf.added = append(nf.added, initials)
			}
		}
		if b.Lock != nil {
			locks = append(locks, pending{ptr, b.Lock, name})
		}
	}
	for _, l := range locks {
		lock := &pdfsig.Lock{Action: l.lock.Action, Fields: l.lock.Fields}
		if l.lock.Action == LockOthers {
			lock = &pdfsig.Lock{Action: "Exclude", Fields: slices.DeleteFunc(slices.Clone(nf.sigNames), func(n string) bool { return n == l.name })}
		}
		nf.u.Set(l.ptr, lockDict(lock))
	}
	return nil
}

// exceptNewBoxes adds the boxes this update added to the excepted fields
// of the document's empty signature fields (fields) that lock all others,
// but skip (the field signed, whose lock the signature writes): signing
// those must not lock the new boxes' signers out.
func (nf *newFields) exceptNewBoxes(fields []pdfsig.Field, skip string) error {
	for _, f := range fields {
		if f.Signed || !f.Listed() || f.FieldLock == nil || f.FieldLock.Action != "Exclude" || f.Name == skip || len(nf.added) == 0 {
			continue
		}
		// A new lock object, the field pointed at it: a change to an empty
		// signature field, which earlier signatures allow (as is the lock
		// redefined in place, for validators that know its role).
		lk := nf.u.Add(lockDict(exceptAdded(f.FieldLock, nf.added)))
		if err := nf.u.SetWith(f.Dict, map[string]string{"Lock": pdfwrite.Ref(lk)}); err != nil {
			return err
		}
	}
	return nil
}

// exceptAdded is lock with the fields added excepted too, when it excepts
// the fields it lists (Exclude); else lock.
func exceptAdded(lock *pdfsig.Lock, added []string) *pdfsig.Lock {
	if lock == nil || lock.Action != "Exclude" || len(added) == 0 {
		return lock
	}
	l := *lock
	l.Fields = append(slices.Clone(l.Fields), added...)
	return &l
}

// lockDict is a field's lock dictionary.
func lockDict(l *pdfsig.Lock) string { return "<< /Type /SigFieldLock " + lockEntries(l) + " >>" }

// lockEntries are a FieldMDP lock's entries, as both a field's /Lock and
// a signature's /TransformParams write them.
func lockEntries(l *pdfsig.Lock) string {
	s := "/Action /" + l.Action
	if l.Action != "All" {
		names := make([]string, len(l.Fields))
		for i, f := range l.Fields {
			names[i] = pdfwrite.Text(f)
		}
		s += " /Fields [" + strings.Join(names, " ") + "]"
	}
	if l.P != 0 {
		s += " /P " + strconv.Itoa(l.P)
	}
	return s
}

// finish lists the new widgets in their pages and the form (created when
// there is none), and writes the form and catalog entries.
func (nf *newFields) finish() error {
	u := nf.u
	var pages []pdf.Value // in order of first widget
	byPage := map[pdf.Ptr][]string{}
	added := map[pdf.Ptr][]string{} // on pages the update adds
	for _, w := range nf.widgets {
		if w.page.Kind() == pdf.Null {
			added[w.ptr] = append(added[w.ptr], w.ref)
			continue
		}
		if _, ok := byPage[w.ptr]; !ok {
			pages = append(pages, w.page)
		}
		byPage[w.ptr] = append(byPage[w.ptr], w.ref)
	}
	var drop func(pdf.Value) bool
	if len(nf.drop) > 0 {
		drop = func(a pdf.Value) bool { return a.GetPtr().GetID() != 0 && nf.drop[a.GetPtr()] }
		// The pages listing a widget that leaves them.
		for _, pg := range pdfsig.Pages(u.Reader()) {
			if _, ok := byPage[pg.GetPtr()]; ok || pg.GetPtr().GetID() == 0 {
				continue
			}
			annots := pg.Key("Annots")
			for k := 0; k < annots.Len(); k++ {
				if drop(annots.Index(k)) {
					pages = append(pages, pg)
					byPage[pg.GetPtr()] = nil
					break
				}
			}
		}
	}
	refs := nf.fields
	for _, pg := range pages {
		if err := nf.editPage(pg, drop, byPage[pg.GetPtr()]); err != nil {
			return err
		}
	}
	for p, e := range nf.pages {
		if _, done := byPage[p]; !done {
			if err := nf.editPage(e.pg, nil, nil); err != nil {
				return err
			}
		}
	}
	if nf.drawing != nil {
		if err := nf.drawing.AddPages(u, added); err != nil {
			return err
		}
	}
	root := u.Reader().Trailer().Key("Root")
	if len(refs) > 0 {
		fields, err := u.AppendTo(root.Key("AcroForm"), "Fields", refs...)
		if err != nil {
			return err
		}
		if fields != "" {
			nf.form["Fields"] = fields
		}
	}
	if len(nf.form) > 0 {
		af, err := u.DictWith(root, "AcroForm", nf.form)
		if err != nil {
			return err
		}
		if af != "" {
			nf.root["AcroForm"] = af
		}
	}
	if len(nf.root) == 0 {
		return nil
	}
	return u.SetWith(root, nf.root)
}

// editPage rewrites a page's /Annots, without the annotations drop (when
// set) selects and with refs appended, and sets the page's entries an
// update gives it (pages).
func (nf *newFields) editPage(pg pdf.Value, drop func(pdf.Value) bool, refs []string) error {
	repl := map[string]string{}
	maps.Copy(repl, nf.pages[pg.GetPtr()].repl)
	if drop != nil || len(refs) > 0 {
		arr, err := nf.u.EditArray(pg, "Annots", drop, refs...)
		if err != nil {
			return err
		}
		if arr != "" {
			repl["Annots"] = arr
		}
	}
	if len(repl) == 0 {
		return nil
	}
	return nf.u.SetWith(pg, repl)
}

// fill signs an existing empty signature field: /V on the field (and
// lock as its /Lock, when set) and an appearance on its widget. The form's
// /SigFlags is set by finish.
func (nf *newFields) fill(f pdfsig.Field, sigRef pdf.Ptr, lock string, content contentFunc) error {
	u := nf.u
	if f.Dict.GetPtr().GetID() == 0 || f.Widget.GetPtr().GetID() == 0 {
		return errors.New("the signature field is not an indirect object")
	}
	widgetRepl := map[string]string{"F": "132"}
	if f.Page > 0 {
		rotate := pdfsig.PageRotate(u.Reader().Page(f.Page).V)
		if apRef, ok := addAppearance(u, normRect(f.Rect), rotate, content); ok {
			widgetRepl["AP"] = "<< /N " + pdfwrite.Ref(apRef) + " >>"
		}
		if mk := widgetMK(rotate); mk != "" && f.Widget.Key("MK").Kind() != pdf.Dict {
			widgetRepl["MK"] = mk
		}
	}
	fieldRepl := map[string]string{"V": pdfwrite.Ref(sigRef)}
	if lock != "" {
		// The field's own lock, if any, is part of it (Request.fieldLock).
		fieldRepl["Lock"] = lock
	}
	if f.Dict.GetPtr() == f.Widget.GetPtr() {
		maps.Copy(widgetRepl, fieldRepl)
	} else if err := u.SetWith(f.Dict, fieldRepl); err != nil {
		return err
	}
	return u.SetWith(f.Widget, widgetRepl)
}

// fillPrepared draws content (the signer's initials) in the initials boxes
// prepared for the field's signer (the widgets of its initials field), and
// locks them. Widgets of the same size and rotation share one appearance
// stream.
func (nf *newFields) fillPrepared(f pdfsig.Field, content contentFunc) error {
	appearance := nf.sharedAppearance(content)
	pages := nf.allPages()
	for _, p := range f.Prepared {
		w := p.Dict
		if w.GetPtr().GetID() == 0 || p.Page > len(pages) {
			continue // written inside the /Kids array: left as it is
		}
		rotate := pdfsig.PageRotate(pages[p.Page-1])
		ap, ok := appearance(normRect(p.Rect), rotate)
		if !ok {
			continue
		}
		repl := map[string]string{"F": "132", "AP": "<< /N " + pdfwrite.Ref(ap) + " >>"}
		if mk := widgetMK(rotate); mk != "" && w.Key("MK").Kind() != pdf.Dict {
			repl["MK"] = mk
		}
		if err := nf.u.SetWith(w, repl); err != nil {
			return err
		}
	}
	return nil
}
