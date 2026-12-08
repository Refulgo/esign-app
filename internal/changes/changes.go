// Package changes classifies what later revisions of a document changed
// after a signature, the way Acrobat lists "changes made after signing".
//
// Each incremental update's own cross-reference section names the objects it
// writes; an object whose content is unchanged is ignored. A changed object
// is classified by its role in the document (catalog, form field, widget,
// page, page content, annotation, DSS, metadata), then judged against the
// signer's permissions: DocMDP for certification signatures, FieldMDP locks,
// and Acrobat's defaults for approval signatures.
package changes

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"maps"
	"math"
	"slices"
	"sort"
	"strconv"
	"strings"

	"github.com/Refulgo/esign-app/internal/pdfread"
	"github.com/Refulgo/esign-app/internal/pdfsig"
	"github.com/Refulgo/esign-app/internal/pdfwrite"
	"github.com/Refulgo/esign-app/internal/xfa"
	"github.com/digitorus/pdf"
)

// Change kinds.
const (
	DSS                 = "dss"                  // validation data (document security store)
	Metadata            = "metadata"             // document information or XMP metadata
	DocTimestamp        = "doc-timestamp"        // a document timestamp
	Signature           = "signature"            // a field signed
	FormFill            = "form-fill"            // a form field's value or appearance
	SignatureAppearance = "signature-appearance" // an empty signature field's widget
	FormField           = "form-field"           // a form field created
	Annotation          = "annotation"           // a comment or other annotation
	PageContent         = "page-content"         // what a page shows
	Pages               = "pages"                // pages added, removed or reordered
	Catalog             = "catalog"              // document-level structure
	FieldRemoved        = "field-removed"
	SignedFieldRemoved  = "signed-field-removed"
	SignedFieldChanged  = "signed-field-changed" // a signed field's widget or appearance
	SignatureRewritten  = "signature-rewritten"  // a signed signature replaced
	XFAData             = "xfa-data"             // an XFA form's data (filling it in)
	XFADesign           = "xfa-design"           // an XFA form's template or settings
	Other               = "other"
)

// Verdicts.
const (
	None       = "none"       // nothing changed after the signature
	Allowed    = "allowed"    // only changes the signer allowed
	Disallowed = "disallowed" // other changes after an approval signature
	Forbidden  = "forbidden"  // changes the signer's permissions forbid
)

// Change is one thing a later revision changed.
type Change struct {
	Revision int    `json:"revision"` // 1-based revision of the file that made it
	Kind     string `json:"kind"`
	Label    string `json:"label"`
	Page     int    `json:"page,omitempty"`
	Field    string `json:"field,omitempty"`
	Allowed  bool   `json:"allowed"`
	// Forbidden: not allowed, and against the signer's explicit permissions
	// (or replacing or removing a signature, which nothing allows).
	Forbidden bool `json:"forbidden,omitempty"`
}

// Policy is what the signer allowed.
type Policy struct {
	// MDP is the DocMDP permission in force (0 for none: approval
	// signatures in a document without a certification signature).
	MDP   int
	Locks []*pdfsig.Lock
	// XFA is set once a dynamic XFA form is signed: Acrobat reports any
	// later update but filling the form's data in and signing it as a
	// change after signing (validation data, timestamps, comments, fields
	// filled in outside the form's data).
	XFA bool
}

// Add narrows p by a signed field's permissions: its certification's and
// its lock's (the strictest permission wins), and its field lock.
func (p *Policy) Add(f pdfsig.Field) {
	p.XFA = p.XFA || f.XFA != nil
	perms := []int{f.MDP}
	if f.Lock != nil {
		perms = append(perms, f.Lock.P)
		p.Locks = append(p.Locks, f.Lock)
	}
	for _, q := range perms {
		if q > 0 && (p.MDP == 0 || q < p.MDP) {
			p.MDP = q
		}
	}
}

// PolicyOf is what the signatures among fields allow from now on.
func PolicyOf(fields []pdfsig.Field) Policy {
	var p Policy
	for _, f := range fields {
		if f.Signed {
			p.Add(f)
		}
	}
	return p
}

// Allows reports whether p allows a change of kind (to field, when it is
// about one).
func (p Policy) Allows(kind, field string) bool { return allowed(kind, field, p) }

// Report lists the changes after a signature.
type Report struct {
	Changes []Change `json:"changes"`
	Verdict string   `json:"verdict"`
}

// Classify reports the changes made after the revision ending at signedEnd.
func Classify(r io.ReaderAt, size, signedEnd int64, p Policy) (rep Report, err error) {
	defer func() {
		// digitorus/pdf panics on some malformed input.
		if v := recover(); v != nil {
			err = fmt.Errorf("could not read the document's revisions: %v", v)
		}
	}()
	rep.Verdict = None
	if signedEnd >= size {
		return rep, nil
	}
	all := pdfsig.Revisions(r, size, 0)
	first := pdfsig.LaterRevision(all, signedEnd)
	prev, err := open(r, signedEnd)
	if err != nil {
		return rep, err
	}
	// The bytes after the signed revision as a whole, whatever the
	// revisions found in them: unless they are in the shape writers
	// produce, other apps may read them otherwise than the reader.
	full, err := open(r, size)
	if err != nil {
		return rep, err
	}
	if shapeProblem(r, size, signedEnd, prev.XrefInformation.StartPos, full) != "" {
		ch := Change{Revision: min(len(all), max(first, 0)+1), Kind: Other, Label: "Objects only some PDF apps read were added"}
		ch.Forbidden = forbidden(ch, p)
		rep.Changes = append(rep.Changes, ch)
	}
	if first == len(all) {
		rep.Verdict = verdict(rep.Changes)
		return rep, nil
	}
	prevRoles := rolesOf(prev)
	prevEnd := signedEnd
	seen := map[Change]bool{}
	for i, end := range all[first:] {
		cur, err := open(r, end)
		if err != nil {
			return rep, err
		}
		curRoles := rolesOf(cur)
		c := classifier{old: prev, cur: cur, oldR: prevRoles, curR: curRoles, rev: first + i + 1, policy: p}
		updated, linked := updatedObjects(r, cur, prevEnd, end, prev.XrefInformation.StartPos)
		if !linked {
			// The revision's sections do not lead back to the previous
			// revision's (a /Prev to an older one, or none): objects it does
			// not list may resolve differently, so every object is compared.
			updated = everyObject(updated, prev, cur)
		}
		for _, ch := range c.run(updated) {
			if !seen[ch] {
				seen[ch] = true
				rep.Changes = append(rep.Changes, ch)
			}
		}
		prev, prevRoles, prevEnd = cur, curRoles, end
	}
	rep.Verdict = verdict(rep.Changes)
	return rep, nil
}

func open(r io.ReaderAt, end int64) (*pdf.Reader, error) {
	return pdfread.Reader(io.NewSectionReader(r, 0, end), end)
}

func verdict(cs []Change) string {
	v := None
	for _, c := range cs {
		switch {
		case c.Forbidden:
			return Forbidden
		case !c.Allowed:
			v = Disallowed
		case v == None:
			v = Allowed
		}
	}
	return v
}

// forbidden reports whether a disallowed change also breaks the signer's
// explicit permissions (or replaces a signature, which nothing allows).
func forbidden(c Change, p Policy) bool {
	return p.MDP > 0 || c.Kind == SignatureRewritten || c.Kind == SignedFieldRemoved || locked(c.Field, p)
}

func locked(field string, p Policy) bool {
	for _, l := range p.Locks {
		if field != "" && l.Locks(field) {
			return true
		}
	}
	return false
}

// allowed applies the permissions to a change kind.
func allowed(kind, field string, p Policy) bool {
	switch kind {
	case Metadata:
		return true
	case DocTimestamp:
		return !p.XFA
	case Signature:
		return p.MDP != 1
	case DSS:
		// ISO 32000-2 exempts validation data, but Acrobat reports it as a
		// change a certification with no changes allowed forbids, and
		// after a signature on an XFA form.
		return p.MDP != 1 && !p.XFA
	case FormFill, SignatureAppearance:
		// Readying a signature field for its signer is allowed also on an
		// XFA form, whose next signer signs one of its fields.
		return p.MDP != 1 && !locked(field, p) && (kind == SignatureAppearance || !p.XFA)
	case XFAData:
		// Which fields the data change is not told apart: any lock
		// forbids it.
		return (p.MDP == 0 || p.MDP >= 2) && len(p.Locks) == 0
	case FormField:
		// A certification allows filling and signing the fields it covers,
		// not new ones (as Acrobat judges it).
		return p.MDP == 0 && !locked(field, p)
	case Annotation:
		return (p.MDP == 0 || p.MDP == 3) && !p.XFA
	}
	return false
}

// ---- roles -------------------------------------------------------------------

type field struct {
	name   string
	sig    bool
	signed bool // a signature field holding a signature
}

type roles struct {
	catalog, acroform, dss, info, metadata uint32
	fields                                 map[uint32]field  // field dictionaries and their widgets
	sigDicts                               map[uint32]string // signature dictionary → field name
	appearances                            map[uint32]field  // widget appearance streams → their field
	fieldParts                             map[uint32]field  // a field's own /Lock and /SV dictionaries
	pages                                  map[uint32]int    // page → number
	pageNodes                              map[uint32]bool
	contents                               map[uint32]int // content streams → page
	annots                                 map[uint32]int // non-widget annotations → page
	annotArrays                            map[uint32]int // a page's indirect /Annots array → page
	dssParts                               map[uint32]bool
	// resources are the objects a page or page tree node's /Resources
	// reach (fonts, images, forms and what they use) → page (0 for a page
	// tree node's inherited resources): what the pages show.
	resources map[uint32]int
	// formQ is the form's default alignment (/AcroForm /Q), which fields
	// without their own inherit.
	formQ int64
	// xfaPackets are the XFA form's packet streams (name), xfaArray its
	// /XFA array when stored as an object of its own.
	xfaPackets map[uint32]string
	xfaArray   uint32
	// formDR are the form's /DR and its subdictionaries stored as objects
	// of their own → their path below /DR ("" for /DR itself).
	formDR map[uint32]string
	// names is the catalog's /Names dictionary when it is an object of its
	// own; tagging are the objects of the structure tree (tags for
	// accessibility) and of the /Names /AP tree (named annotation
	// appearances): what writers update with the annotations they add.
	// Walked when first needed (isTagging), from root.
	names   uint32
	root    pdf.Value
	tagging map[uint32]bool
}

func id(v pdf.Value) uint32 { return v.GetPtr().GetID() }

func rolesOf(rdr *pdf.Reader) *roles {
	ro := &roles{
		fields: map[uint32]field{}, sigDicts: map[uint32]string{}, appearances: map[uint32]field{}, fieldParts: map[uint32]field{},
		pages: map[uint32]int{}, pageNodes: map[uint32]bool{}, contents: map[uint32]int{},
		annots: map[uint32]int{}, annotArrays: map[uint32]int{}, dssParts: map[uint32]bool{},
		xfaPackets: map[uint32]string{}, resources: map[uint32]int{}, formDR: map[uint32]string{},
	}
	trailer := rdr.Trailer()
	root := trailer.Key("Root")
	ro.catalog = id(root)
	if info := trailer.Key("Info"); info.Kind() == pdf.Dict {
		ro.info = id(info)
	}
	if md := root.Key("Metadata"); pdfwrite.Indirect(md, root) && md.Kind() == pdf.Stream && md.Key("Subtype").Name() == "XML" {
		ro.metadata = id(md)
	}
	if af := root.Key("AcroForm"); pdfwrite.Indirect(af, root) {
		ro.acroform = id(af)
	}
	ro.formQ = root.Key("AcroForm").Key("Q").Int64()
	if n := root.Key("Names"); pdfwrite.Indirect(n, root) {
		ro.names = id(n)
	}
	ro.root = root
	if dr := root.Key("AcroForm").Key("DR"); dr.Kind() == pdf.Dict {
		if pdfwrite.Indirect(dr, root.Key("AcroForm")) {
			ro.formDR[id(dr)] = ""
		}
		for _, k := range dr.Keys() {
			if sub := dr.Key(k); sub.Kind() == pdf.Dict && pdfwrite.Indirect(sub, dr) {
				ro.formDR[id(sub)] = "/" + k
			}
		}
	}
	x := root.Key("AcroForm").Key("XFA")
	if x.Kind() == pdf.Array && pdfwrite.Indirect(x, root.Key("AcroForm")) {
		ro.xfaArray = id(x)
	}
	for _, p := range xfa.Streams(x) {
		if id(p.Stream) != 0 {
			ro.xfaPackets[id(p.Stream)] = p.Name
		}
	}
	if dss := root.Key("DSS"); dss.Kind() == pdf.Dict {
		if pdfwrite.Indirect(dss, root) {
			ro.dss = id(dss)
		}
		collect(dss, ro.dssParts, 0)
	}

	page := 0
	var walkPages func(node pdf.Value, depth int)
	walkPages = func(node pdf.Value, depth int) {
		if depth > 64 || node.Kind() != pdf.Dict {
			return
		}
		if node.Key("Type").Name() == "Pages" || node.Key("Kids").Kind() == pdf.Array {
			ro.pageNodes[id(node)] = true
			ro.addResources(node.Key("Resources"), node, 0, 0)
			kids := node.Key("Kids")
			for i := 0; i < kids.Len(); i++ {
				if k := kids.Index(i); !ro.pageNodes[id(k)] {
					walkPages(k, depth+1)
				}
			}
			return
		}
		page++
		ro.pages[id(node)] = page
		ro.addResources(node.Key("Resources"), node, page, 0)
		c := node.Key("Contents")
		if pdfwrite.Indirect(c, node) {
			ro.contents[id(c)] = page
		}
		for i := 0; i < c.Len(); i++ {
			if s := c.Index(i); id(s) != 0 {
				ro.contents[id(s)] = page
			}
		}
		annots := node.Key("Annots")
		if pdfwrite.Indirect(annots, node) {
			ro.annotArrays[id(annots)] = page
		}
		for i := 0; i < annots.Len(); i++ {
			if a := annots.Index(i); pdfwrite.Indirect(a, annots) && a.Key("Subtype").Name() != "Widget" {
				ro.annots[id(a)] = page
			}
		}
	}
	walkPages(root.Key("Pages"), 0)

	visited := map[uint32]bool{}
	var walkFields func(kids pdf.Value, name, typ string, value pdf.Value, depth int)
	walkFields = func(kids pdf.Value, name, typ string, value pdf.Value, depth int) {
		for i := 0; depth < 64 && i < kids.Len(); i++ {
			f := kids.Index(i)
			if f.Kind() != pdf.Dict || visited[id(f)] && id(f) != id(kids) {
				continue
			}
			visited[id(f)] = true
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
				v = value // inherited, as by a widget of a signed field
			}
			info := field{name: full, sig: ft == "Sig", signed: ft == "Sig" && v.Kind() == pdf.Dict}
			if pdfwrite.Indirect(f, kids) {
				ro.fields[id(f)] = info
			}
			if info.signed && pdfwrite.Indirect(v, f) {
				ro.sigDicts[id(v)] = full
			}
			for _, k := range []string{"Lock", "SV"} {
				if d := f.Key(k); d.Kind() == pdf.Dict && pdfwrite.Indirect(d, f) {
					ro.fieldParts[id(d)] = info
				}
			}
			ro.addAppearances(f, info)
			children := f.Key("Kids")
			for k := 0; k < children.Len(); k++ {
				w := children.Index(k)
				if w.Key("T").IsNull() && w.Key("FT").IsNull() && w.Key("Kids").IsNull() { // a widget
					if pdfwrite.Indirect(w, children) {
						ro.fields[id(w)] = info
					}
					ro.addAppearances(w, info)
				}
			}
			walkFields(children, full, ft, v, depth+1)
		}
	}
	walkFields(root.Key("AcroForm").Key("Fields"), "", "", pdf.Value{}, 0)
	return ro
}

// addAppearances records the appearance streams of a widget.
func (ro *roles) addAppearances(w pdf.Value, f field) {
	ap := w.Key("AP")
	for _, k := range []string{"N", "D", "R"} {
		a := ap.Key(k)
		if a.Kind() == pdf.Stream && id(a) != 0 {
			ro.appearances[id(a)] = f
		}
		if a.Kind() == pdf.Dict {
			for _, state := range a.Keys() {
				if s := a.Key(state); s.Kind() == pdf.Stream && id(s) != 0 {
					ro.appearances[id(s)] = f
				}
			}
		}
	}
}

// maxResources bounds the objects addResources records.
const maxResources = 1 << 16

// addResources records the indirect objects below v, a page's resources
// (held by parent), as what page shows. Back references (/Parent, /P) are
// not followed.
func (ro *roles) addResources(v, parent pdf.Value, page, depth int) {
	if depth > 16 || len(ro.resources) >= maxResources {
		return
	}
	if pdfwrite.Indirect(v, parent) {
		if _, seen := ro.resources[id(v)]; seen {
			return
		}
		ro.resources[id(v)] = page
	}
	switch v.Kind() {
	case pdf.Dict, pdf.Stream:
		for _, k := range v.Keys() {
			if k != "Parent" && k != "P" {
				ro.addResources(v.Key(k), v, page, depth+1)
			}
		}
	case pdf.Array:
		for i := 0; i < v.Len(); i++ {
			ro.addResources(v.Index(i), v, page, depth+1)
		}
	}
}

// resourcesHas reports whether a page or page tree node draws oid through
// its resources.
func (ro *roles) resourcesHas(oid uint32) bool {
	_, ok := ro.resources[oid]
	return ok
}

// shows gives the page that draws oid, as content or through its
// resources (0: a page tree node's, every page under it).
func (ro *roles) shows(oid uint32) (page int, ok bool) {
	if p := ro.contents[oid]; p > 0 {
		return p, true
	}
	page, ok = ro.resources[oid]
	return page, ok
}

// collect records the indirect objects below v (DSS parts).
func collect(v pdf.Value, into map[uint32]bool, depth int) {
	if depth > 4 {
		return
	}
	into[id(v)] = true
	switch v.Kind() {
	case pdf.Dict:
		for _, k := range v.Keys() {
			collect(v.Key(k), into, depth+1)
		}
	case pdf.Array:
		for i := 0; i < v.Len(); i++ {
			collect(v.Index(i), into, depth+1)
		}
	}
}

// ---- updated objects -----------------------------------------------------------

// updatedObjects lists the objects a revision writes or frees: those of
// every cross-reference section from rdr's startxref back through /Prev
// (and /XRefStm) to the sections stored before from, where the previous
// revision ends. A revision may hold several sections without an %%EOF
// between them.
//
// The result maps each object to whether the revision frees it: the newest
// section naming an object decides, and within a classic section with an
// /XRefStm (a hybrid file) an entry in use in either counts as in use.
//
// linked reports whether the sections lead back to prevStart, the previous
// revision's last section: when they do not, objects they do not list may
// resolve to other definitions than the previous revision's.
func updatedObjects(r io.ReaderAt, rdr *pdf.Reader, from, to, prevStart int64) (freed map[uint32]bool, linked bool) {
	freed = map[uint32]bool{}
	seen := map[int64]bool{}
	head := make([]byte, 64)
	// read parses the section at start, unless it is absent (0), belongs
	// to an earlier revision or was read already. A classic section's bytes
	// end where the newer section that led to it starts (end), or with the
	// revision.
	end := to
	read := func(start int64) (section, bool) {
		if start <= 0 || start < from || seen[start] || len(seen) >= 1024 {
			return section{}, false
		}
		seen[start] = true
		n, _ := r.ReadAt(head, start)
		if bytes.HasPrefix(bytes.TrimLeft(head[:n], " \t\r\n"), []byte("xref")) {
			return classicSection(r, start, end), true
		}
		return streamSection(rdr, head[:n]), true
	}
	for next := rdr.XrefInformation.StartPos; ; {
		sec, ok := read(next)
		if !ok {
			linked = next == prevStart
			break
		}
		if stm, ok := read(sec.xrefStm); ok {
			for oid, f := range stm.entries {
				if wasFreed, ok := sec.entries[oid]; !ok || wasFreed {
					sec.entries[oid] = f
				}
			}
		}
		for oid, f := range sec.entries {
			if _, decided := freed[oid]; !decided {
				freed[oid] = f
			}
		}
		end, next = next, sec.prev
	}
	return freed, linked
}

// maxObjects bounds the objects everyObject lists.
const maxObjects = 1 << 21

// everyObject is updated with every other object number either revision
// may define added, as written (not freed): compared one by one.
func everyObject(updated map[uint32]bool, old, cur *pdf.Reader) map[uint32]bool {
	n := max(old.Trailer().Key("Size").Int64(), cur.Trailer().Key("Size").Int64())
	n = min(max(n, 0), maxObjects)
	for oid := uint32(1); int64(oid) < n; oid++ {
		if _, ok := updated[oid]; !ok {
			updated[oid] = false
		}
	}
	return updated
}

// section is one cross-reference section: the objects it writes (false)
// or frees (true), and the sections it points to.
type section struct {
	entries       map[uint32]bool
	prev, xrefStm int64
}

// classicSection parses "xref" subsections up to "trailer", and the
// trailer's /Prev and /XRefStm. end bounds the section's bytes (the next
// section's start, or the revision's end). Only which objects a revision
// writes is read here: whether the bytes after the signed revision can be
// read otherwise elsewhere is shapeProblem's to say.
func classicSection(r io.ReaderAt, start, end int64) section {
	sec := section{entries: map[uint32]bool{}}
	raw := make([]byte, max(0, min(end-start, 64<<20)))
	n, _ := r.ReadAt(raw, start)
	data, _, _ := bytes.Cut(raw[:n], []byte("startxref"))
	table, trailer, _ := bytes.Cut(data, []byte("trailer"))
	if tr, _ := (&lexer{b: trailer}).value(0); tr.k == 'd' {
		sec.prev, sec.xrefStm = tr.d["Prev"].n, tr.d["XRefStm"].n
	}
	fields := strings.Fields(strings.TrimPrefix(strings.TrimSpace(string(table)), "xref"))
	for i := 0; i+1 < len(fields); {
		first, err1 := strconv.ParseUint(fields[i], 10, 32)
		count, err2 := strconv.Atoi(fields[i+1])
		if err1 != nil || err2 != nil {
			break
		}
		i += 2
		for k := 0; k < count; k++ {
			if i+2 >= len(fields) {
				return sec
			}
			// In use ("n") or freed ("f"); object 0 heads the free list.
			if oid := uint32(first) + uint32(k); oid != 0 && (fields[i+2] == "n" || fields[i+2] == "f") {
				sec.entries[oid] = fields[i+2] == "f"
			}
			i += 3
		}
	}
	return sec
}

func isSpace(c byte) bool { return strings.IndexByte("\x00\t\n\f\r ", c) >= 0 }
func isDelim(c byte) bool { return strings.IndexByte("()<>[]{}/%", c) >= 0 }

// streamSection reads the cross-reference stream object whose first bytes
// ("N G obj …") are head. Its entries are nil when the reader cannot
// resolve the stream.
func streamSection(rdr *pdf.Reader, head []byte) section {
	var sec section
	f := strings.Fields(string(head))
	if len(f) < 3 || f[2] != "obj" {
		return sec
	}
	num, err := strconv.ParseUint(f[0], 10, 32)
	if err != nil {
		return sec
	}
	x, err := rdr.GetObject(uint32(num))
	if err != nil || x.Kind() != pdf.Stream {
		return sec
	}
	sec.entries = map[uint32]bool{}
	sec.prev = x.Key("Prev").Int64()
	w := x.Key("W")
	if w.Len() != 3 {
		return sec
	}
	var widths [3]int
	for i := range widths {
		n := w.Index(i).Int64()
		if n < 0 || n > 8 {
			return sec
		}
		widths[i] = int(n)
	}
	index := x.Key("Index")
	var ranges [][2]int64
	for i := 0; i+1 < index.Len(); i += 2 {
		ranges = append(ranges, [2]int64{index.Index(i).Int64(), index.Index(i + 1).Int64()})
	}
	if len(ranges) == 0 {
		ranges = [][2]int64{{0, x.Key("Size").Int64()}}
	}
	rc := x.Reader()
	data, _ := io.ReadAll(io.LimitReader(rc, 64<<20))
	rc.Close()
	xrefEntries(data, widths, ranges, func(oid, typ, _, _ int64) bool {
		// Freed (0), in use (1) or in an object stream (2).
		if typ <= 2 && oid > 0 && oid <= math.MaxUint32 && uint32(oid) != uint32(num) {
			sec.entries[uint32(oid)] = typ == 0
		}
		return true
	})
	return sec
}

// ---- classification ------------------------------------------------------------

type classifier struct {
	old, cur   *pdf.Reader
	oldR, curR *roles
	rev        int
	policy     Policy
	out        []Change
	// shown are the pages (0: pages under a node) new objects are drawn
	// on, reported unless the page's content is reported changed already.
	shown []int
	// outsideDSS are the objects the previous revision reaches other than
	// through its /DSS (outsideDSSObjects), computed when first needed.
	outsideDSS map[uint32]bool
}

func (c *classifier) add(kind, label string, page int, field string) {
	ch := Change{Revision: c.rev, Kind: kind, Label: label, Page: page, Field: field, Allowed: allowed(kind, field, c.policy)}
	ch.Forbidden = !ch.Allowed && forbidden(ch, c.policy)
	c.out = append(c.out, ch)
}

func (c *classifier) run(updated map[uint32]bool) []Change {
	added := map[uint32]bool{}
	ids := slices.Sorted(maps.Keys(updated))
	for _, oid := range ids {
		ov, err := c.old.GetObject(oid)
		existed := err == nil && ov.Kind() != pdf.Null
		nv, err := c.cur.GetObject(oid)
		// Freed by this revision's own cross-reference entries, whatever the
		// reader resolves (it may fall back to an older entry).
		if updated[oid] || err != nil || nv.Kind() == pdf.Null {
			if existed {
				// Freed or unreadable now: judged by what it was.
				c.changed(oid, ov, pdf.Value{})
			}
			continue
		}
		if !existed {
			added[oid] = true
			c.added(oid, nv)
			continue
		}
		if canonicalIn(ov, c.oldR.formQ) == canonicalIn(nv, c.curR.formQ) {
			continue // rewritten without change
		}
		c.changed(oid, ov, nv)
	}
	c.filled(added, updated)
	// A catalog in place of the signed revision's (some signers write a
	// new one) is compared with it, as if rewritten in place.
	if c.curR.catalog != c.oldR.catalog {
		c.catalog(c.old.Trailer().Key("Root"), c.cur.Trailer().Key("Root"))
	}
	for _, page := range c.shown {
		if !slices.ContainsFunc(c.out, func(ch Change) bool {
			return (ch.Kind == PageContent || ch.Kind == Pages) && (page == 0 || ch.Page == page)
		}) {
			c.pageContent(page)
		}
	}
	// Fields that disappeared from the form.
	for oid, f := range c.oldR.fields {
		if _, still := c.curR.fields[oid]; still || f.name == "" {
			continue
		}
		if f.signed {
			c.add(SignedFieldRemoved, fmt.Sprintf("Signed field “%s” removed", f.name), 0, f.name)
		} else {
			c.add(FieldRemoved, fmt.Sprintf("Form field “%s” removed", f.name), 0, f.name)
		}
	}
	return c.out
}

// added classifies a new object by the role the new revision gives it.
func (c *classifier) added(oid uint32, v pdf.Value) {
	r := c.curR
	switch {
	case r.sigDicts[oid] != "":
		c.signatureAdded(r.sigDicts[oid], v)
	case r.fields[oid].name != "":
		f := r.fields[oid]
		if f.signed {
			c.signatureAdded(f.name, sigValue(v))
		} else if c.oldR.fields[oid].name == "" {
			c.add(FormField, fmt.Sprintf("Form field “%s” added", f.name), c.pageOf(v), f.name)
		}
	case r.pages[oid] > 0:
		c.add(Pages, "Page added", r.pages[oid], "")
	case r.pageNodes[oid]:
		c.add(Pages, "Pages added, removed or reordered", 0, "")
	case r.annots[oid] > 0:
		c.add(Annotation, fmt.Sprintf("%s added", annotName(v)), r.annots[oid], "")
	case r.drawn(oid):
		// Drawn on a page (content, or a font or image its resources
		// use): also when the page is not rewritten, through a reference
		// the signed revision held to an object it did not define.
		if page, _ := r.shows(oid); !slices.Contains(c.shown, page) {
			c.shown = append(c.shown, page)
		}
	case oid == r.dss || r.dssParts[oid]:
		c.add(DSS, "Validation data added", 0, "")
	}
	// Other new objects support something classified above (appearance
	// streams, fonts, signature values) or nothing at all.
}

// drawn reports whether oid is drawn on a page.
func (ro *roles) drawn(oid uint32) bool {
	_, ok := ro.shows(oid)
	return ok
}

// filled judges the objects of the previous revision that referred to an
// object it did not define, which the revision adds (an annotation's or a
// widget's appearance, a catalog entry): changed without being rewritten,
// they are compared as if rewritten. Objects drawn on a page are judged in
// added already.
func (c *classifier) filled(added, updated map[uint32]bool) {
	if len(added) == 0 {
		return
	}
	holders := map[uint32]bool{}
	walkRefs(c.cur, nil, func(holder, child uint32) {
		if _, rewritten := updated[holder]; !added[child] || holder == 0 || rewritten {
			return
		}
		if _, drawn := c.curR.shows(child); drawn && c.oldR.pageRole(holder) {
			return
		}
		holders[holder] = true
	})
	for _, h := range slices.Sorted(maps.Keys(holders)) {
		ov, err := c.old.GetObject(h)
		if err != nil || ov.Kind() == pdf.Null {
			continue
		}
		nv, err := c.cur.GetObject(h)
		if err == nil && canonicalIn(ov, c.oldR.formQ) != canonicalIn(nv, c.curR.formQ) {
			c.changed(h, ov, nv)
		}
	}
}

// pageRole reports a page, page tree node, content stream or resource:
// what added judges through shows.
func (ro *roles) pageRole(oid uint32) bool {
	return ro.pages[oid] > 0 || ro.pageNodes[oid] || ro.contents[oid] > 0 || ro.resourcesHas(oid)
}

// maxWalk bounds the objects walkRefs visits.
const maxWalk = 1 << 21

// walkRefs visits the objects reachable from rdr's trailer, calling fn for
// every reference: the object holding it (0 for the trailer) and the one
// it names. skip, when set, leaves an entry of an object out.
func walkRefs(rdr *pdf.Reader, skip func(holder uint32, key string) bool, fn func(holder, child uint32)) {
	seen := map[uint32]bool{}
	var queue []pdf.Value
	var scan func(v pdf.Value, holder uint32, depth int)
	visit := func(child, parent pdf.Value, holder uint32, depth int) {
		if !pdfwrite.Indirect(child, parent) {
			scan(child, holder, depth+1)
			return
		}
		cid := id(child)
		fn(holder, cid)
		if !seen[cid] && len(seen) < maxWalk {
			seen[cid] = true
			queue = append(queue, child)
		}
	}
	scan = func(v pdf.Value, holder uint32, depth int) {
		if depth > 32 {
			return
		}
		switch v.Kind() {
		case pdf.Dict, pdf.Stream:
			for _, k := range v.Keys() {
				if skip == nil || !skip(holder, k) {
					visit(v.Key(k), v, holder, depth)
				}
			}
		case pdf.Array:
			for i := 0; i < v.Len(); i++ {
				visit(v.Index(i), v, holder, depth)
			}
		}
	}
	scan(rdr.Trailer(), 0, 0)
	for len(queue) > 0 {
		v := queue[0]
		queue = queue[1:]
		scan(v, id(v), 0)
	}
}

// dssOnly reports whether oid, listed in the previous revision's DSS, is
// reached by nothing else there: only then is a change to it validation
// data (an annotation's appearance or an action listed in the DSS too is
// what it is elsewhere).
func (c *classifier) dssOnly(oid uint32) bool {
	if c.outsideDSS == nil {
		c.outsideDSS = map[uint32]bool{}
		catalog := c.oldR.catalog
		walkRefs(c.old, func(holder uint32, key string) bool {
			return holder == catalog && key == "DSS"
		}, func(_, child uint32) { c.outsideDSS[child] = true })
	}
	return !c.outsideDSS[oid]
}

// pageContent reports page's content changed (0: the pages').
func (c *classifier) pageContent(page int) {
	if page == 0 {
		c.add(PageContent, "Content of the pages changed", 0, "")
	} else {
		c.add(PageContent, fmt.Sprintf("Content of page %d changed", page), page, "")
	}
}

// sigValue is the signature value of a signed field or of one of its
// widgets, which inherit it from their parent.
func sigValue(v pdf.Value) pdf.Value {
	if sig := v.Key("V"); !sig.IsNull() {
		return sig
	}
	return v.Key("Parent").Key("V")
}

func (c *classifier) signatureAdded(name string, sig pdf.Value) {
	if sig.Key("Type").Name() == "DocTimeStamp" || sig.Key("SubFilter").Name() == "ETSI.RFC3161" {
		c.add(DocTimestamp, "Document timestamp added", 0, name)
		return
	}
	c.add(Signature, fmt.Sprintf("Signature field “%s” signed", name), 0, name)
}

// changed classifies a modified (or freed: nv null) object by its role in
// the old revision only: a later revision must not be able to relabel an
// existing object (page content, an image it draws) as metadata or
// validation data to get its change allowed. New DSS objects are judged in
// added; new metadata through the catalog's /Metadata entry.
func (c *classifier) changed(oid uint32, ov, nv pdf.Value) {
	o, n := c.oldR, c.curR
	switch {
	case o.sigDicts[oid] != "":
		c.add(SignatureRewritten, fmt.Sprintf("Signature “%s” replaced after signing", o.sigDicts[oid]), 0, o.sigDicts[oid])
	case oid == o.catalog:
		c.catalog(ov, nv)
	case oid == o.acroform:
		c.form(ov, nv)
	case o.hasFormDR(oid):
		c.dr(ov, nv, o.formDR[oid])
	case o.fields[oid].name != "":
		c.field(o.fields[oid], n.fields[oid], ov, nv)
	case o.resourcesHas(oid):
		// What a page draws (a font, an image), whatever else lists it
		// (a DSS, a widget's appearance).
		c.pageContent(o.resources[oid])
	case o.fieldParts[oid].name != "":
		// A signature field's lock or seed value, as the field itself.
		if f := o.fieldParts[oid]; f.signed {
			c.add(SignedFieldChanged, fmt.Sprintf("Signature field “%s” changed after signing", f.name), 0, f.name)
		} else {
			c.add(fillKind(f), fmt.Sprintf("Signature field “%s” changed", f.name), 0, f.name)
		}
	case o.appearances[oid].name != "":
		f := o.appearances[oid]
		if f.signed {
			c.add(SignedFieldChanged, fmt.Sprintf("Appearance of signature “%s” changed after signing", f.name), 0, f.name)
		} else {
			c.add(fillKind(f), fmt.Sprintf("Appearance of field “%s” changed", f.name), 0, f.name)
		}
	case o.pages[oid] > 0:
		c.page(o.pages[oid], ov, nv)
	case o.contents[oid] > 0:
		c.pageContent(o.contents[oid])
	case o.pageNodes[oid]:
		c.pageNode(ov, nv)
	case o.annots[oid] > 0:
		c.add(Annotation, fmt.Sprintf("%s changed", annotName(nv)), o.annots[oid], "")
	case o.annotArrays[oid] > 0:
		// A page's own /Annots array, rewritten in place: judged by the
		// entries it gains and loses, as a change to the page's /Annots.
		c.annots(o.annotArrays[oid], ov, nv)
	case o.xfaPackets[oid] != "":
		c.xfaPacket(o.xfaPackets[oid], ov, nv)
	case oid == o.xfaArray:
		c.xfa(ov, nv)
	case (oid == o.dss || o.dssParts[oid]) && c.dssOnly(oid):
		c.add(DSS, "Validation data added", 0, "")
	case oid == o.names:
		c.names(ov, nv)
	case o.isTagging(oid):
		c.add(Annotation, "Tags or annotation appearances changed", 0, "")
	case oid == o.info || oid == o.metadata:
		c.add(Metadata, "Document properties changed", 0, "")
	default:
		c.add(Other, otherLabel(nv), 0, "")
	}
}

// inheritable are the page attributes a page tree node passes to the
// pages below it (ISO 32000-1, 7.7.3.4).
var inheritable = map[string]bool{"Resources": true, "MediaBox": true, "CropBox": true, "Rotate": true}

// pageNode classifies a changed page tree node: its pages, and the
// attributes its pages inherit.
func (c *classifier) pageNode(ov, nv pdf.Value) {
	reordered := false
	for _, k := range diffKeys(ov, nv) {
		switch {
		case k == "Kids" || k == "Count" || k == "Parent":
			reordered = true
		case inheritable[k]:
			c.add(PageContent, fmt.Sprintf("Pages changed (/%s)", k), 0, "")
		}
	}
	if reordered {
		c.add(Pages, "Pages added, removed or reordered", 0, "")
	}
}

var catalogAllowed = map[string]string{
	"DSS": DSS, "Metadata": Metadata, "Version": Metadata,
	// Developer extensions declare what other entries hold (the PAdES
	// extension a DSS or document timestamp brings): reported through them.
	"Extensions": "",
	"AcroForm":   "", // reported through its fields
	"Perms":      "", // set by certification signatures
}

func (c *classifier) catalog(ov, nv pdf.Value) {
	for _, k := range diffKeys(ov, nv) {
		if k == "AcroForm" {
			c.form(ov.Key(k), nv.Key(k))
		}
		if k == "Names" {
			c.names(ov.Key(k), nv.Key(k))
			continue
		}
		kind, ok := catalogAllowed[k]
		switch {
		case !ok:
			c.add(Catalog, fmt.Sprintf("Document structure changed (/%s)", k), 0, "")
		case kind == DSS:
			c.add(DSS, "Validation data added", 0, "")
		case kind == Metadata:
			c.add(Metadata, "Document properties changed", 0, "")
		}
	}
}

// form classifies a changed /AcroForm dictionary. Fields added and
// removed are reported per field; /SigFlags (set by signing) and a /DA
// where there was none (a default for new fields) follow from them, /DR is
// judged by dr, and the XFA packets by xfa. Other entries
// (/NeedAppearances, which has viewers draw the fields again from their
// values, a changed /DA, which fields without their own inherit, /CO, /Q)
// change how the form is shown or computed: a form fill.
func (c *classifier) form(ov, nv pdf.Value) {
	for _, k := range diffKeys(ov, nv) {
		switch {
		case k == "Fields" || k == "SigFlags":
		case k == "DR":
			c.dr(ov.Key(k), nv.Key(k), "")
		case k == "DA" && ov.Key(k).IsNull():
			// A default for new fields, where there was none.
		case k == "XFA":
			c.xfa(ov.Key(k), nv.Key(k))
		default:
			c.add(FormFill, fmt.Sprintf("Form settings changed (/%s)", k), 0, "")
		}
	}
}

// dr classifies a changed /AcroForm /DR, or one of its subdictionaries
// (path, below /DR). Names added are resources for new fields' appearances,
// as signers add fonts; a name removed or given another resource changes
// how fields drawn from it look: a form fill.
func (c *classifier) dr(ov, nv pdf.Value, path string) {
	for _, k := range diffKeys(ov, nv) {
		o, n := ov.Key(k), nv.Key(k)
		switch {
		case o.IsNull():
		case path == "" && o.Kind() == pdf.Dict && n.Kind() == pdf.Dict:
			c.dr(o, n, "/"+k)
		default:
			c.add(FormFill, fmt.Sprintf("Form resources changed (/DR%s /%s)", path, k), 0, "")
		}
	}
}

// isTagging reports whether oid is in the structure tree or the named
// appearances, walking them the first time.
func (ro *roles) isTagging(oid uint32) bool {
	if ro.tagging == nil {
		ro.tagging = map[uint32]bool{}
		ro.addTagging(ro.root.Key("StructTreeRoot"), ro.root)
		ro.addTagging(ro.root.Key("Names").Key("AP"), ro.root.Key("Names"))
	}
	return ro.tagging[oid]
}

// maxTagging bounds the objects addTagging records.
const maxTagging = 1 << 16

// addTagging records the objects below v (held by parent): the structure
// tree or the named appearances, without their way back up (/P, /Parent)
// or to the pages (/Pg), which have roles of their own.
func (ro *roles) addTagging(v, parent pdf.Value) {
	var walk func(v, parent pdf.Value, depth int)
	walk = func(v, parent pdf.Value, depth int) {
		if depth > 64 || len(ro.tagging) >= maxTagging {
			return
		}
		if pdfwrite.Indirect(v, parent) {
			if ro.tagging[id(v)] {
				return
			}
			ro.tagging[id(v)] = true
		}
		switch v.Kind() {
		case pdf.Dict:
			for _, k := range v.Keys() {
				if k != "P" && k != "Parent" && k != "Pg" {
					walk(v.Key(k), v, depth+1)
				}
			}
		case pdf.Array:
			for i := 0; i < v.Len(); i++ {
				walk(v.Index(i), v, depth+1)
			}
		}
	}
	walk(v, parent, 0)
}

// names classifies a changed /Names dictionary: named annotation
// appearances (/AP) go with the annotations; other trees (destinations,
// embedded files, scripts) change the document's structure.
func (c *classifier) names(ov, nv pdf.Value) {
	for _, k := range diffKeys(ov, nv) {
		if k == "AP" {
			c.add(Annotation, "Tags or annotation appearances changed", 0, "")
		} else {
			c.add(Catalog, fmt.Sprintf("Document structure changed (/Names /%s)", k), 0, "")
		}
	}
}

func (ro *roles) hasFormDR(oid uint32) bool {
	_, ok := ro.formDR[oid]
	return ok
}

// xfa classifies the packets an XFA form's /XFA array swaps for other
// objects, in place (rewritten in place, a packet is judged as an object
// by xfaPacket). Packets added, removed, repeated or reordered change the
// form's design: a viewer reads the packets in order.
func (c *classifier) xfa(ov, nv pdf.Value) {
	op, np := xfa.Streams(ov), xfa.Streams(nv)
	if !slices.EqualFunc(op, np, func(a, b xfa.Stream) bool { return a.Name == b.Name }) {
		c.add(XFADesign, "XFA form packets added, removed or reordered", 0, "")
		return
	}
	for i, n := range np {
		if o := op[i]; id(o.Stream) != id(n.Stream) || id(n.Stream) == 0 {
			c.xfaPacket(n.Name, o.Stream, n.Stream)
		}
	}
}

// xfaPacket classifies a changed XFA packet: data (filling the form in),
// or its design, unless written again with the same meaning.
func (c *classifier) xfaPacket(name string, ov, nv pdf.Value) {
	if canonical(ov) == canonical(nv) {
		return
	}
	if nv.Kind() == pdf.Stream {
		data := xfa.ReadStream(nv) // read once for both checks
		if xfa.DataPacket(name, data) {
			c.add(XFAData, fmt.Sprintf("Form data changed (XFA %s)", name), 0, "")
			return
		}
		if ov.Kind() == pdf.Stream && xfa.SameXML(xfa.ReadStream(ov), data) {
			return
		}
	}
	c.add(XFADesign, fmt.Sprintf("XFA form design changed (%s)", name), 0, "")
}

// fillKind is what a change to an unsigned field's value or appearance
// is: readying an empty signature field, or filling a field in.
func fillKind(f field) string {
	if f.sig {
		return SignatureAppearance
	}
	return FormFill
}

// fieldShape are the entries of an unsigned field or widget that place it,
// name it or give it actions: changing them is not filling it in.
var fieldShape = map[string]bool{"Rect": true, "A": true, "AA": true, "T": true, "FT": true}

// annotUnseen are the annotation flags that keep a widget off the page
// (Invisible, Hidden, NoView).
const annotUnseen = 1 | 2 | 32

func (c *classifier) field(of, nf field, ov, nv pdf.Value) {
	name := of.name
	switch {
	case of.sig && !of.signed && nf.signed:
		c.signatureAdded(name, nv.Key("V"))
	case of.signed && canonical(ov.Key("V")) != canonical(nv.Key("V")):
		c.add(SignatureRewritten, fmt.Sprintf("Signature “%s” replaced after signing", name), 0, name)
	case of.signed:
		// The widget of a signed field (its rectangle, appearance, flags):
		// what the signature shows on the page.
		c.add(SignedFieldChanged, fmt.Sprintf("Signature field “%s” changed after signing", name), 0, name)
	case nv.Kind() == pdf.Dict && (slices.ContainsFunc(diffKeys(ov, nv), func(k string) bool { return fieldShape[k] }) ||
		ov.Key("F").Int64()&annotUnseen != nv.Key("F").Int64()&annotUnseen):
		// Where the field is, what it runs, which field it is or whether
		// it is shown at all: not filling it in.
		c.add(FormField, fmt.Sprintf("Form field “%s” changed", name), c.pageOf(nv), name)
	default:
		// Value, appearance state or flags of a field or its widget.
		if of.sig {
			c.add(fillKind(of), fmt.Sprintf("Appearance of signature field “%s” changed", name), 0, name)
		} else {
			c.add(fillKind(of), fmt.Sprintf("Form field “%s” filled in", name), 0, name)
		}
	}
}

func (c *classifier) page(num int, ov, nv pdf.Value) {
	for _, k := range diffKeys(ov, nv) {
		if k == "Tabs" {
			// The order annotations are visited in, set with them.
			c.add(Annotation, fmt.Sprintf("Order of the annotations on page %d changed", num), num, "")
			continue
		}
		if k != "Annots" {
			c.add(PageContent, fmt.Sprintf("Page %d changed (/%s)", num, k), num, "")
			continue
		}
		c.annots(num, ov.Key("Annots"), nv.Key("Annots"))
	}
}

// annots classifies the entries a page's /Annots array gains and loses.
func (c *classifier) annots(num int, oldArr, newArr pdf.Value) {
	// Annotations written inside the array have no object of their own to
	// judge: any change among them is reported as one.
	if !slices.Equal(directAnnots(oldArr), directAnnots(newArr)) {
		c.add(Annotation, "Annotations changed", num, "")
	}
	oldIDs, newIDs := annotIDs(oldArr), annotIDs(newArr)
	for aid, a := range newIDs {
		if _, ok := oldIDs[aid]; ok {
			continue
		}
		if f := c.curR.fields[aid]; f.name != "" {
			if f.signed {
				c.signatureAdded(f.name, sigValue(a))
			} else if c.oldR.fields[aid].name == "" {
				c.add(FormField, fmt.Sprintf("Form field “%s” added", f.name), num, f.name)
			}
			continue
		}
		c.add(Annotation, fmt.Sprintf("%s added", annotName(a)), num, "")
	}
	for aid, a := range oldIDs {
		if _, ok := newIDs[aid]; ok {
			continue
		}
		if f := c.oldR.fields[aid]; f.name != "" {
			continue // reported as a removed field
		}
		c.add(Annotation, fmt.Sprintf("%s removed", annotName(a)), num, "")
	}
}

// directAnnots renders the annotations written inside arr (not as objects
// of their own), for comparison.
func directAnnots(arr pdf.Value) []string {
	var out []string
	for i := 0; i < arr.Len(); i++ {
		if a := arr.Index(i); !pdfwrite.Indirect(a, arr) {
			out = append(out, canonical(a))
		}
	}
	return out
}

func annotIDs(arr pdf.Value) map[uint32]pdf.Value {
	out := map[uint32]pdf.Value{}
	for i := 0; i < arr.Len(); i++ {
		if a := arr.Index(i); pdfwrite.Indirect(a, arr) {
			out[id(a)] = a
		}
	}
	return out
}

func annotName(a pdf.Value) string {
	switch s := a.Key("Subtype").Name(); s {
	case "":
		return "Annotation"
	case "Text":
		return "Comment"
	case "FreeText":
		return "Text box"
	default:
		return s + " annotation"
	}
}

func otherLabel(v pdf.Value) string {
	if t := v.Key("Type").Name(); t != "" {
		return fmt.Sprintf("Other objects changed (/%s)", t)
	}
	return "Other objects changed"
}

// diffKeys lists the dictionary keys whose values differ.
func diffKeys(a, b pdf.Value) []string {
	keys := map[string]bool{}
	for _, k := range a.Keys() {
		keys[k] = true
	}
	for _, k := range b.Keys() {
		keys[k] = true
	}
	var out []string
	for k := range keys {
		if canonicalEntry(k, a.Key(k)) != canonicalEntry(k, b.Key(k)) {
			out = append(out, k)
		}
	}
	sort.Strings(out)
	return out
}

// defaultZero are field entries whose absence means 0, unless a parent
// field (or for /Q the form) gives another: Acrobat drops them when it
// writes a field again, which changes nothing.
var defaultZero = []string{"Ff", "Q"}

// flagReadOnly is a field's read-only flag (/Ff bit 1). Signing with a
// lock sets it on the fields locked (Acrobat's "Lock document" on every
// field, the signature fields included): it only keeps viewers from
// editing them, while the lock itself compares their values, so it is
// left out of comparisons.
const flagReadOnly = 1

// canonicalEntry is canonical for the value of dictionary entry k, an
// entry set to its default rendered as absent, and /Ff without the
// read-only flag.
func canonicalEntry(k string, v pdf.Value) string {
	if slices.Contains(defaultZero, k) && v.Kind() == pdf.Integer {
		n := v.Int64()
		if k == "Ff" {
			n &^= flagReadOnly
		}
		if n == 0 {
			return absent
		}
		return strconv.FormatInt(n, 10)
	}
	return canonical(v)
}

// absent is canonical for a missing entry (a null value).
const absent = "null"

// canonical renders a value for comparison: references by object number,
// nested direct objects in full, stream data as a hash.
func canonical(v pdf.Value) string { return canonicalIn(v, 0) }

// canonicalIn is canonical for a value of a document whose form's default
// alignment is formQ: a field's /Ff and /Q are rendered as the values in
// effect (inherited when absent, the read-only flag left out), so dropping
// an entry that repeats its default changes nothing, while dropping one
// that overrides an inherited value does.
func canonicalIn(v pdf.Value, formQ int64) string {
	var b strings.Builder
	canon(&b, v, v.GetPtr(), 0, formQ)
	return b.String()
}

// effective is the value of field entry k (/Ff or /Q) in effect for v:
// its own, else its nearest parent field's, else for /Q the form's (formQ)
// when v is a field or a widget of one. /Ff is without the read-only flag.
func effective(v pdf.Value, k string, formQ int64) int64 {
	field := false
	for n, depth := v, 0; depth < 32 && (n.Kind() == pdf.Dict || n.Kind() == pdf.Stream); depth++ {
		field = field || !n.Key("FT").IsNull()
		if e := n.Key(k); e.Kind() == pdf.Integer {
			val := e.Int64()
			if k == "Ff" {
				val &^= flagReadOnly
			}
			return val
		}
		// Only fields pass entries down (a pop-up's /Parent is the
		// annotation it belongs to).
		if n = n.Key("Parent"); n.Key("Kids").Kind() != pdf.Array {
			break
		}
	}
	if k == "Q" && field {
		return formQ
	}
	return 0
}

// isField reports whether v is a form field or a widget of one: what
// /Ff and /Q apply to.
func isField(v pdf.Value) bool {
	return !v.Key("FT").IsNull() || v.Key("Subtype").Name() == "Widget" || v.Key("Parent").Key("Kids").Kind() == pdf.Array
}

func canon(b *strings.Builder, v pdf.Value, parent pdf.Ptr, depth int, formQ int64) {
	if depth > 0 && v.GetPtr() != parent && id(v) != 0 {
		fmt.Fprintf(b, "%dR", id(v))
		return
	}
	if depth > 32 {
		b.WriteString("…")
		return
	}
	switch v.Kind() {
	case pdf.Null:
		b.WriteString("null")
	case pdf.Bool:
		b.WriteString(strconv.FormatBool(v.Bool()))
	case pdf.Integer:
		b.WriteString(strconv.FormatInt(v.Int64(), 10))
	case pdf.Real:
		// At single precision: writers that read numbers as floats write
		// a box again rounded (612.00001 as 612), which changes nothing.
		b.WriteString(strconv.FormatFloat(float64(float32(v.Float64())), 'g', -1, 32))
	case pdf.String:
		b.WriteString("(" + hex.EncodeToString([]byte(v.RawString())) + ")")
	case pdf.Name:
		b.WriteString("/" + v.Name())
	case pdf.Array:
		b.WriteString("[")
		for i := 0; i < v.Len(); i++ {
			canon(b, v.Index(i), v.GetPtr(), depth+1, formQ)
			b.WriteByte(' ')
		}
		b.WriteString("]")
	case pdf.Dict, pdf.Stream:
		b.WriteString("<<")
		field := isField(v)
		for _, k := range v.Keys() {
			if v.Kind() == pdf.Stream && (k == "Length" || k == "Filter" || k == "DecodeParms") {
				continue // the decoded data is compared instead
			}
			e := v.Key(k)
			if field && slices.Contains(defaultZero, k) && e.Kind() == pdf.Integer {
				continue // below
			}
			b.WriteString("/" + k + " ")
			canon(b, e, v.GetPtr(), depth+1, formQ)
			b.WriteByte(' ')
		}
		// A field's /Ff and /Q as in effect, present or inherited (absent
		// when 0).
		for _, k := range defaultZero {
			if e := v.Key(k); field && (e.Kind() == pdf.Integer || e.IsNull()) {
				if n := effective(v, k, formQ); n != 0 {
					fmt.Fprintf(b, "/%s %d ", k, n)
				}
			}
		}
		b.WriteString(">>")
		if v.Kind() == pdf.Stream {
			h := sha256.New()
			rc := v.Reader()
			io.Copy(h, io.LimitReader(rc, 256<<20))
			rc.Close()
			fmt.Fprintf(b, "stream:%x", h.Sum(nil))
		}
	}
}

// pageOf finds the page of a widget or field (its own /P).
func (c *classifier) pageOf(v pdf.Value) int {
	if p := v.Key("P"); p.Kind() == pdf.Dict {
		return c.curR.pages[id(p)]
	}
	return 0
}
