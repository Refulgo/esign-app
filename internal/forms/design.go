package forms

import (
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"

	"github.com/Refulgo/esign-app/internal/changes"
	"github.com/Refulgo/esign-app/internal/pdfread"
	"github.com/Refulgo/esign-app/internal/pdfsig"
	"github.com/Refulgo/esign-app/internal/pdfwrite"
	"github.com/Refulgo/esign-app/internal/xfa"
	"github.com/digitorus/pdf"
)

// Design is a set of changes to a form's fields: fields to add and fields
// to remove (by name), made together.
type Design struct {
	Add    []NewField `json:"add"`
	Remove []string   `json:"remove"`
}

// Empty reports whether the design changes nothing.
func (d Design) Empty() bool { return len(d.Add) == 0 && len(d.Remove) == 0 }

// NewField is a field to add. Radio buttons sharing a Name make one group,
// each button chosen by its Export value.
type NewField struct {
	Kind string `json:"kind"`
	Name string `json:"name"`
	// Page (1-based) and Rect (PDF user space) place its widget.
	Page      int        `json:"page"`
	Rect      [4]float64 `json:"rect"`
	Multiline bool       `json:"multiline"`
	Required  bool       `json:"required"`
	// Options are a combo or list box's choices.
	Options []string `json:"options"`
	// Export is a radio button's value (its on state).
	Export string `json:"export"`
}

// ErrSignedDesign refuses changing the fields of a signed document: new
// fields and removed ones show as changes after signing.
var ErrSignedDesign = &Refusal{"The document is signed: adding or removing form fields would show as a change after signing."}

// CanDesign says why the fields of a document with these signature fields
// (read from rdr) may not be added or removed (an XFA form, a signed
// document, or its permissions when encrypted), or nil.
func CanDesign(rdr *pdf.Reader, sigFields []pdfsig.Field) error {
	if xfa.Detect(rdr) != nil {
		return ErrXFA
	}
	if signed, _ := pdfsig.Summary(sigFields); signed > 0 {
		return ErrSignedDesign
	}
	crypt, err := pdfread.Crypt(rdr)
	if err != nil {
		return err
	}
	return permitted(crypt, true)
}

// Limits on a design.
const (
	maxNewFields = 1000
	maxName      = 200
)

// Fields drawn by Refulgo eSign: a thin grey border on white, Helvetica at
// automatic size.
const (
	newDA     = "/Helv 0 Tf 0 g"
	buttonDA  = "/ZaDb 0 Tf 0 g"
	helvFont  = "<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica /Encoding /WinAnsiEncoding >>"
	zadbFont  = "<< /Type /Font /Subtype /Type1 /BaseFont /ZapfDingbats >>"
	newBorder = "<< /W 1 /S /S >>"
)

// Change returns the incremental update adding and removing the design's
// fields in the document (size bytes of r). It refuses signed documents
// and XFA forms.
func Change(r io.ReaderAt, size int64, d Design) (tail []byte, err error) {
	defer func() {
		if v := recover(); v != nil {
			err = fmt.Errorf("could not change the form: %v", v)
		}
	}()
	if d.Empty() {
		return nil, nil
	}
	if len(d.Add) > maxNewFields {
		return nil, fmt.Errorf("too many new fields (%d)", len(d.Add))
	}
	u, _, err := pdfread.Update(r, size)
	if err != nil {
		return nil, fmt.Errorf("the document cannot be updated: %w", err)
	}
	rdr := u.Reader()
	sigs := pdfsig.ReadWith(rdr, r, size)
	if err := CanDesign(rdr, sigs); err != nil {
		return nil, err
	}
	dw := designer{u: u, pages: pdfsig.Pages(rdr), names: map[string]bool{}, byName: map[string]*node{}, annots: map[int][]string{}, drop: map[pdf.Ptr]bool{}, holders: map[pdf.Ptr]pdf.Value{}, kids: map[pdf.Ptr][]string{}}
	for _, n := range read(rdr) {
		dw.names[n.Name] = true
		dw.byName[n.Name] = n
	}
	for _, f := range sigs {
		dw.names[f.Name] = true
	}
	if err := dw.remove(d.Remove); err != nil {
		return nil, err
	}
	if err := dw.add(d.Add); err != nil {
		return nil, err
	}
	if err := dw.finish(); err != nil {
		return nil, err
	}
	tail, err = u.Bytes()
	if err != nil {
		return nil, err
	}
	if err := selfCheck(r, size, tail, changes.FormField, changes.FieldRemoved, changes.FormFill); err != nil {
		return nil, fmt.Errorf("the changed form failed its own check (nothing was saved): %w", err)
	}
	return tail, nil
}

type designer struct {
	u      *pdfwrite.Update
	pages  []pdf.Value
	names  map[string]bool  // fields in the document (removed ones left out)
	byName map[string]*node // the fillable ones as read
	// annots are the widgets to add to each page (1-based), fields the new
	// top-level fields.
	annots map[int][]string
	fields []string
	// drop are the objects leaving the document (fields, widgets), holders
	// the parents whose /Kids lose some or gain kids (buttons joining a
	// radio group the document has).
	drop    map[pdf.Ptr]bool
	holders map[pdf.Ptr]pdf.Value
	kids    map[pdf.Ptr][]string
	// fieldsArr: the form's /Fields loses some.
	fieldsArr bool
}

// remove takes the named fields out: their widgets out of their pages, the
// field out of its parent's /Kids or the form's /Fields; their objects are
// freed.
func (dw *designer) remove(names []string) error {
	for _, name := range names {
		n, ok := dw.byName[name]
		switch {
		case !ok:
			return fmt.Errorf("the form has no field “%s” to remove", name)
		case !n.indirect:
			return fmt.Errorf("the field “%s” cannot be removed here", name)
		case dw.drop[n.dict.GetPtr()]:
			continue
		}
		dw.drop[n.dict.GetPtr()] = true
		dw.u.Free(n.dict.GetPtr())
		for _, wd := range n.widgets {
			if wd.GetPtr() != n.dict.GetPtr() {
				dw.drop[wd.GetPtr()] = true
				dw.u.Free(wd.GetPtr())
			}
		}
		if parent := n.dict.Key("Parent"); parent.Kind() == pdf.Dict && parent.GetPtr().GetID() != 0 {
			dw.holders[parent.GetPtr()] = parent
		} else {
			dw.fieldsArr = true
		}
		delete(dw.names, name)
	}
	return nil
}

// add writes the new fields: one merged field and widget each, radio
// buttons as kids of one field per name (the document's group of that
// name, if it has one).
func (dw *designer) add(fs []NewField) error {
	radios := map[string]*radioGroup{}
	var order []string
	for _, f := range fs {
		if err := dw.check(f); err != nil {
			return err
		}
		pg := dw.pages[f.Page-1]
		rotate := pdfsig.PageRotate(pg)
		rect := normRect(f.Rect)
		l := newLook(rect, rotate)
		switch f.Kind { // the symbol buttons draw
		case KindCheckbox:
			l.caption = "4"
		case KindRadio:
			l.caption = "l"
		}
		common := fmt.Sprintf("/Type /Annot /Subtype /Widget /Rect [%s] /P %s /F 4 /MK %s /BS %s", pdfwrite.Nums(rect[:]), pdfwrite.Ref(pg.GetPtr()), mkWith(rotate, l.caption), newBorder)
		flags := int64(0)
		if f.Required {
			flags |= flagRequired
		}
		var body string
		switch f.Kind {
		case KindText:
			if f.Multiline {
				flags |= flagMultiline
			}
			ap := dw.u.Add(textAppearance(l, "", 0, f.Multiline, 0))
			body = fmt.Sprintf("<< %s /FT /Tx /T %s /Ff %d /DA %s /AP << /N %s >> >>", common, pdfwrite.Text(f.Name), flags, pdfwrite.Text(newDA), pdfwrite.Ref(ap))
		case KindCheckbox:
			on, off := dw.u.Add(buttonAppearance(l, KindCheckbox, true)), dw.u.Add(buttonAppearance(l, KindCheckbox, false))
			body = fmt.Sprintf("<< %s /FT /Btn /T %s /Ff %d /V /Off /AS /Off /DA %s /AP << /N << /Yes %s /Off %s >> >> >>", common, pdfwrite.Text(f.Name), flags, pdfwrite.Text(buttonDA), pdfwrite.Ref(on), pdfwrite.Ref(off))
		case KindCombo, KindList:
			if f.Kind == KindCombo {
				flags |= flagCombo
			}
			opts := make([]string, len(f.Options))
			list := make([]Option, len(f.Options))
			for i, o := range f.Options {
				opts[i] = pdfwrite.Text(o)
				list[i] = Option{Value: o, Label: o}
			}
			stream := textAppearance(l, "", 0, false, 0)
			if f.Kind == KindList {
				stream = listAppearance(l, list, -1)
			}
			ap := dw.u.Add(stream)
			body = fmt.Sprintf("<< %s /FT /Ch /T %s /Ff %d /Opt [%s] /DA %s /AP << /N %s >> >>", common, pdfwrite.Text(f.Name), flags, strings.Join(opts, " "), pdfwrite.Text(newDA), pdfwrite.Ref(ap))
		case KindRadio:
			g := radios[f.Name]
			if g == nil {
				if n := dw.group(f); n != nil {
					if !n.indirect || n.dict.Key("Kids").Kind() != pdf.Array {
						return fmt.Errorf("the radio group “%s” cannot take more buttons here", f.Name)
					}
					g = &radioGroup{parent: n.dict.GetPtr(), joined: true}
					dw.holders[g.parent] = n.dict
					for _, w := range n.Widgets {
						g.states = append(g.states, pdfwrite.Name(w.On))
					}
				} else {
					g = &radioGroup{flags: flags | flagRadio | flagNoToggle, parent: dw.u.Add("null")}
				}
				radios[f.Name] = g
				order = append(order, f.Name)
			}
			g.flags |= flags
			state := pdfwrite.Name(f.Export)
			if slices.Contains(g.states, state) {
				return fmt.Errorf("the radio group “%s” has two buttons for “%s”", f.Name, f.Export)
			}
			g.states = append(g.states, state)
			on, off := dw.u.Add(buttonAppearance(l, KindRadio, true)), dw.u.Add(buttonAppearance(l, KindRadio, false))
			kid := dw.u.Add(fmt.Sprintf("<< %s /Parent %s /AS /Off /DA %s /AP << /N << %s %s /Off %s >> >> >>", common, pdfwrite.Ref(g.parent), pdfwrite.Text(buttonDA), state, pdfwrite.Ref(on), pdfwrite.Ref(off)))
			g.kids = append(g.kids, pdfwrite.Ref(kid))
			dw.annots[f.Page] = append(dw.annots[f.Page], pdfwrite.Ref(kid))
			continue
		default:
			return fmt.Errorf("no field kind %q", f.Kind)
		}
		ref := pdfwrite.Ref(dw.u.Add(body))
		dw.annots[f.Page] = append(dw.annots[f.Page], ref)
		dw.fields = append(dw.fields, ref)
		dw.names[f.Name] = true
	}
	for _, name := range order {
		g := radios[name]
		if g.joined {
			dw.kids[g.parent] = g.kids
			continue
		}
		dw.u.Set(g.parent, fmt.Sprintf("<< /FT /Btn /T %s /Ff %d /V /Off /Kids [%s] >>", pdfwrite.Text(name), g.flags, strings.Join(g.kids, " ")))
		dw.fields = append(dw.fields, pdfwrite.Ref(g.parent))
		dw.names[name] = true
	}
	return nil
}

type radioGroup struct {
	parent pdf.Ptr
	joined bool // the document's group (its /Kids gain the kids)
	flags  int64
	kids   []string
	states []string
}

// group is the document's radio group a new radio button joins, or nil.
func (dw *designer) group(f NewField) *node {
	if n := dw.byName[f.Name]; f.Kind == KindRadio && n != nil && n.Kind == KindRadio && dw.names[f.Name] {
		return n
	}
	return nil
}

// check refuses a new field that does not fit the document.
func (dw *designer) check(f NewField) error {
	r := normRect(f.Rect)
	switch {
	case f.Page < 1 || f.Page > len(dw.pages):
		return fmt.Errorf("page %d is not in the document", f.Page)
	case dw.pages[f.Page-1].GetPtr().GetID() == 0:
		return errors.New("the page is not an indirect object")
	case !finite(r[:]) || r[2]-r[0] < 4 || r[3]-r[1] < 4:
		return errors.New("a field needs a box of at least 4 × 4 points")
	case strings.TrimSpace(f.Name) == "" || len(f.Name) > maxName:
		return errors.New("a field needs a name")
	case strings.Contains(f.Name, "."):
		return fmt.Errorf("a field's name cannot contain a dot (“%s”)", f.Name)
	case dw.names[f.Name] && dw.group(f) == nil: // for radio buttons, a group of this design counts only once added
		return fmt.Errorf("the form already has a field named “%s”", f.Name)
	case f.Kind == KindRadio && strings.TrimSpace(f.Export) == "":
		return errors.New("a radio button needs a value")
	case (f.Kind == KindCombo || f.Kind == KindList) && len(f.Options) == 0:
		return errors.New("a list needs at least one option")
	case len(f.Options) > maxOptions:
		return errors.New("too many options")
	}
	return nil
}

// finish rewrites the arrays that gained or lost entries: the pages'
// /Annots, the parents' /Kids and the form's /Fields (with its /DA and the
// fonts the new fields name in /DR).
func (dw *designer) finish() error {
	dropped := func(v pdf.Value) bool { return v.GetPtr().GetID() != 0 && dw.drop[v.GetPtr()] }
	for i, pg := range dw.pages {
		refs := dw.annots[i+1]
		changed := len(refs) > 0
		annots := pg.Key("Annots")
		for k := 0; !changed && k < annots.Len(); k++ {
			changed = dropped(annots.Index(k))
		}
		if changed {
			if err := dw.u.EditAnnots(pg, dropped, refs...); err != nil {
				return err
			}
		}
	}
	for _, parent := range dw.holders {
		if dw.drop[parent.GetPtr()] {
			continue
		}
		kids, err := dw.u.EditArray(parent, "Kids", dropped, dw.kids[parent.GetPtr()]...)
		if err != nil {
			return err
		}
		if kids != "" {
			if err := dw.u.SetWith(parent, map[string]string{"Kids": kids}); err != nil {
				return err
			}
		}
	}
	if len(dw.fields) == 0 && !dw.fieldsArr {
		return nil
	}
	root := dw.u.Reader().Trailer().Key("Root")
	af := root.Key("AcroForm")
	repl := map[string]string{}
	fields, err := dw.u.EditArray(af, "Fields", dropped, dw.fields...)
	if err != nil {
		return err
	}
	if fields != "" {
		repl["Fields"] = fields
	}
	if len(dw.fields) > 0 {
		if af.Key("DA").IsNull() {
			repl["DA"] = pdfwrite.Text(newDA)
		}
		if err := dw.fonts(af, repl); err != nil {
			return err
		}
	}
	if len(repl) == 0 {
		return nil
	}
	return dw.u.SetIn(root, "AcroForm", repl)
}

// fonts adds Helv and ZaDb, which the new fields' /DA name, to the form's
// /DR fonts when they are missing.
func (dw *designer) fonts(af pdf.Value, repl map[string]string) error {
	dr := af.Key("DR")
	fonts := dr.Key("Font")
	add := map[string]string{}
	for name, font := range map[string]string{"Helv": helvFont, "ZaDb": zadbFont} {
		if fonts.Key(name).IsNull() {
			add[name] = font
		}
	}
	if len(add) == 0 {
		return nil
	}
	drRepl := map[string]string{}
	switch {
	case fonts.Kind() != pdf.Dict:
		drRepl["Font"] = "<< /Helv " + helvFont + " /ZaDb " + zadbFont + " >>"
	case pdfwrite.Indirect(fonts, dr):
		return dw.u.SetWith(fonts, add)
	default:
		s, err := pdfwrite.SerializeWith(fonts, add)
		if err != nil {
			return err
		}
		drRepl["Font"] = s
	}
	switch {
	case dr.Kind() != pdf.Dict:
		repl["DR"] = "<< /Font " + drRepl["Font"] + " >>"
	case pdfwrite.Indirect(dr, af):
		return dw.u.SetWith(dr, drRepl)
	default:
		s, err := pdfwrite.SerializeWith(dr, drRepl)
		if err != nil {
			return err
		}
		repl["DR"] = s
	}
	return nil
}

// newLook is how a new field is drawn, upright on a page shown rotated by
// rotate degrees.
func newLook(rect [4]float64, rotate int) look {
	l := look{w: rect[2] - rect[0], h: rect[3] - rect[1], rotate: rotate, bg: "1 g", bc: "0.6 G", bw: 1, bstyle: "S", da: da{color: "0 g"}}
	if rotate == 90 || rotate == 270 {
		l.w, l.h = l.h, l.w
	}
	return l
}

// mkWith is a new widget's /MK: its colours, rotation and symbol.
func mkWith(rotate int, caption string) string {
	mk := "<< /BC [0.6] /BG [1]"
	if rotate != 0 {
		mk += fmt.Sprintf(" /R %d", rotate)
	}
	if caption != "" {
		mk += " /CA " + pdfwrite.Text(caption)
	}
	return mk + " >>"
}

func normRect(r [4]float64) [4]float64 {
	return [4]float64{min(r[0], r[2]), min(r[1], r[3]), max(r[0], r[2]), max(r[1], r[3])}
}

func finite(v []float64) bool {
	for _, f := range v {
		if f != f || f > 1e6 || f < -1e6 {
			return false
		}
	}
	return true
}
