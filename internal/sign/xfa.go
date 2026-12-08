package sign

import (
	"errors"
	"fmt"
	"io"
	"maps"
	"slices"
	"strings"

	"github.com/Refulgo/esign-app/internal/pdfread"
	"github.com/Refulgo/esign-app/internal/pdfsig"
	"github.com/Refulgo/esign-app/internal/pdfwrite"
	"github.com/Refulgo/esign-app/internal/xfa"
	"github.com/digitorus/pdf"
)

// Signing a dynamic XFA form as Acrobat does: in one of the signature
// fields of its template, which the form's AcroForm lists from the first
// signature on, as a field tree mirroring the template's SOM names
// (form1[0] › body[0] › … › SignatureField1[0]). The first signature also
// writes the form, drawn, as the document's page and drops /NeedsRendering,
// so it covers what the signer saw. The XFA packets are left as they are.

// ErrXFAUpdate refuses adding anything after the signatures of an XFA
// form: Acrobat reports any later update of one as a change after signing
// (changes.Policy.XFA).
var ErrXFAUpdate = &Refusal{"Validation data cannot be added to an XFA form after it is signed: the form would show as changed after signing. It is added inside each signature when signing instead."}

// UnshownXFA refuses signing an XFA form the page does not show (problem
// says why, xfa.Form.Unshown): the signer has not seen it.
func UnshownXFA(problem string) *Refusal {
	return &Refusal{"This XFA form cannot be shown (" + problem + "), so it cannot be signed: the signature would cover a form you have not seen."}
}

// xfaRefusal says why req cannot sign an XFA form, or nil.
func xfaRefusal(req Request) error {
	switch {
	case req.Field == "" && req.Auto == nil:
		return &Refusal{"This is an XFA form: it can only be signed in one of its signature fields."}
	case len(req.Boxes) > 0:
		return &Refusal{"Boxes for other signers cannot be added to an XFA form: its signature fields are part of its design."}
	case req.Initials != nil:
		return &Refusal{"Initials cannot be added to an XFA form."}
	case req.Certify != 0:
		return &Refusal{"An XFA form cannot be certified: the next signer could not fill in their part of it."}
	case req.Lock:
		return &Refusal{"An XFA form cannot be locked after signing: the next signer could not fill in their part of it."}
	}
	return nil
}

// firstEmptyXFA is the first of an XFA form's signature fields that is
// neither signed nor locked (signing several documents).
func firstEmptyXFA(fields []pdfsig.Field) (string, error) {
	for _, f := range fields {
		if f.XFA != nil && !f.Signed && !lockedBy(fields, f.Name) {
			return f.Name, nil
		}
	}
	return "", &Refusal{"The XFA form has no empty signature field left."}
}

// drawXFA writes the form as the document's pages, when it is not drawn
// yet and nothing is signed (redrawing a signed document's pages would
// break its signatures); Sign refuses a form it cannot draw. finish writes
// the pages' entries with their /Annots, and the pages the form adds.
func (nf *newFields) drawXFA(form *xfa.Form, fields []pdfsig.Field) error {
	if form.Rendered() || slices.ContainsFunc(fields, func(f pdfsig.Field) bool { return f.Signed }) {
		return nil
	}
	d, err := form.DrawInto(nf.u)
	if err != nil {
		return err
	}
	nf.drawing = d
	nf.pages = map[pdf.Ptr]pageEdit{}
	for _, dp := range d.Pages {
		if !dp.New() {
			nf.pages[dp.Ref] = pageEdit{dp.Page, dp.Entries}
		}
	}
	maps.Copy(nf.root, d.Catalog)
	return nil
}

// xfaNode is a field of the tree an update adds.
type xfaNode struct {
	ptr     pdf.Ptr
	partial string
	parent  string // its parent's reference, "" at the top
	kids    []string
}

func (n *xfaNode) add(ref string) { n.kids = append(n.kids, ref) }

// addXFA lists an XFA form's signature fields the form does not list yet,
// as Acrobat does: target signed with sig (content draws it), the others
// empty for their signers. Fields an earlier signature does not allow to
// add are left out, unless it is the target (then signing is refused).
func (nf *newFields) addXFA(fields []pdfsig.Field, target string, sig pdf.Ptr, content contentFunc) error {
	u := nf.u
	existing := fieldNodes(u.Reader().Trailer().Key("Root").Key("AcroForm").Key("Fields"))
	created := map[string]*xfaNode{}
	var order []*xfaNode // created nodes, parents first
	// Existing fields gaining kids, in order.
	type gain struct {
		v    pdf.Value
		kids []string
	}
	var gains []*gain
	gainOf := map[pdf.Ptr]*gain{}
	under := func(v pdf.Value) func(string) {
		return func(ref string) {
			g := gainOf[v.GetPtr()]
			if g == nil {
				g = &gain{v: v}
				gainOf[v.GetPtr()] = g
				gains = append(gains, g)
			}
			g.kids = append(g.kids, ref)
		}
	}
	for _, f := range fields {
		if f.XFA == nil || f.Listed() || len(f.XFA.Path) == 0 {
			continue
		}
		signed := f.Name == target
		if !nf.policy.Allows(nf.kind, f.Name) {
			if signed {
				return &Refusal{"The document is certified or locked: this signature field cannot be added to it."}
			}
			continue
		}
		path := f.XFA.Path
		// The nearest node this update made, or the form has; into puts a
		// reference under it (in /AcroForm /Fields at the top).
		parent, into, start := "", func(ref string) { nf.fields = append(nf.fields, ref) }, 0
		for k := len(path) - 1; k >= 1; k-- {
			name := strings.Join(path[:k], ".")
			if n := created[name]; n != nil {
				parent, into, start = pdfwrite.Ref(n.ptr), n.add, k
				break
			}
			if v, ok := existing[name]; ok {
				parent, into, start = pdfwrite.Ref(v.GetPtr()), under(v), k
				break
			}
		}
		for k := start; k < len(path)-1; k++ {
			n := &xfaNode{ptr: u.Add("null"), partial: path[k], parent: parent}
			into(pdfwrite.Ref(n.ptr))
			created[strings.Join(path[:k+1], ".")] = n
			order = append(order, n)
			parent, into = pdfwrite.Ref(n.ptr), n.add
		}
		widget, err := nf.xfaWidget(f, parent, signed, sig, content)
		if err != nil {
			return err
		}
		into(widget)
	}
	for _, n := range order {
		body := "<< /T " + pdfwrite.Text(n.partial) + " /Kids [" + strings.Join(n.kids, " ") + "]"
		if n.parent != "" {
			body += " /Parent " + n.parent
		}
		u.Set(n.ptr, body+" >>")
	}
	for _, g := range gains {
		arr, err := u.AppendTo(g.v, "Kids", g.kids...)
		if err != nil {
			return err
		}
		if arr != "" {
			if err := u.SetWith(g.v, map[string]string{"Kids": arr}); err != nil {
				return err
			}
		}
	}
	return nil
}

// xfaWidget adds the merged field and widget of an XFA signature field
// under parent: signed with sig when signed is set, else empty with a
// blank appearance, as Acrobat leaves the form's other signature fields.
func (nf *newFields) xfaWidget(f pdfsig.Field, parent string, signed bool, sig pdf.Ptr, content contentFunc) (string, error) {
	rdr := nf.u.Reader()
	page, rect := f.Page, f.Rect
	if page < 1 {
		page, rect = 1, [4]float64{} // an invisible signature: no room on the page
	}
	var pg pdf.Value // null for a page the form adds
	var ptr pdf.Ptr
	switch {
	case nf.drawing != nil && page <= len(nf.drawing.Pages):
		dp := nf.drawing.Pages[page-1]
		pg, ptr = dp.Page, dp.Ref
	case page <= rdr.NumPage():
		pg = rdr.Page(page).V
		ptr = pg.GetPtr()
	default:
		return "", fmt.Errorf("the signature field %q is on page %d, which the document does not have", f.Name, page)
	}
	if ptr.GetID() == 0 {
		return "", errors.New("the page is not an indirect object")
	}
	entries := "/FT /Sig /T " + pdfwrite.Text(f.XFA.Path[len(f.XFA.Path)-1]) + " /TM " + pdfwrite.Text(f.Name)
	if f.XFA.Tooltip != "" {
		entries += " /TU " + pdfwrite.Text(f.XFA.Tooltip)
	}
	if parent != "" {
		entries += " /Parent " + parent
	}
	appearance := func(r [4]float64, rotate int) (pdf.Ptr, bool) {
		if signed {
			return addAppearance(nf.u, r, rotate, content)
		}
		w, h := r[2]-r[0], r[3]-r[1]
		if w < 1 || h < 1 {
			return pdf.Ptr{}, false
		}
		return nf.u.Add(pdfwrite.Stream(fmt.Sprintf("/Type /XObject /Subtype /Form /BBox [0 0 %s] /Resources << >>", pdfwrite.Nums([]float64{w, h})), []byte("% DSBlank\n"))), true
	}
	if signed {
		entries += " /V " + pdfwrite.Ref(sig)
	}
	return nf.widgetAt(entries, signed, pg, ptr, rect, appearance), nil
}

// fieldNodes maps the full names of a form's fields, terminal or not, to
// their dictionaries.
func fieldNodes(top pdf.Value) map[string]pdf.Value {
	out := map[string]pdf.Value{}
	seen := map[pdf.Ptr]bool{}
	var walk func(kids pdf.Value, name string, depth int)
	walk = func(kids pdf.Value, name string, depth int) {
		for i := 0; depth < 64 && i < kids.Len(); i++ {
			f := kids.Index(i)
			if f.Kind() != pdf.Dict || f.GetPtr().GetID() == 0 || seen[f.GetPtr()] {
				continue
			}
			seen[f.GetPtr()] = true
			t := f.Key("T").Text()
			if t == "" {
				continue
			}
			full := t
			if name != "" {
				full = name + "." + t
			}
			out[full] = f
			walk(f.Key("Kids"), full, depth+1)
		}
	}
	walk(top, "", 0)
	return out
}

// xfaIntact checks that the signed document keeps the XFA form's packets
// as they were.
func xfaIntact(r io.ReaderAt, size int64, tail []byte, before []xfa.Packet) error {
	rdr, err := pdfread.Reader(pdfwrite.Concat(r, size, tail), size+int64(len(tail)))
	if err != nil {
		return err
	}
	var after []xfa.Packet
	for _, s := range xfa.Streams(rdr.Trailer().Key("Root").Key("AcroForm").Key("XFA")) {
		after = append(after, xfa.Packet{Name: s.Name, Ref: s.Stream.GetPtr()})
	}
	if !slices.Equal(after, before) {
		return errors.New("the XFA form changed")
	}
	return nil
}
