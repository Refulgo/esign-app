package forms

import (
	"errors"
	"fmt"
	"io"
	"maps"
	"slices"
	"strings"
	"unicode/utf8"

	"github.com/Refulgo/esign-app/internal/changes"
	"github.com/Refulgo/esign-app/internal/pdfcrypt"
	"github.com/Refulgo/esign-app/internal/pdfread"
	"github.com/Refulgo/esign-app/internal/pdfsig"
	"github.com/Refulgo/esign-app/internal/pdfwrite"
	"github.com/Refulgo/esign-app/internal/xfa"
	"github.com/digitorus/pdf"
)

// Refusal is a reason not to fill a document's form in.
type Refusal struct{ Reason string }

func (r *Refusal) Error() string { return r.Reason }

// ErrXFA refuses changing an XFA form's fields: they are its template's.
var ErrXFA = &Refusal{"This is an XFA form: its fields cannot be added or removed."}

// maxText bounds a text value.
const maxText = 100000

// CanFill says why the form of a document with these signature fields
// (read from rdr) may not be filled in at all (its signatures, or its
// permissions when encrypted), or nil. Fields a lock covers are refused one
// by one (Field.Locked).
func CanFill(rdr *pdf.Reader, sigFields []pdfsig.Field) error {
	if err := canFill(xfa.Detect(rdr), sigFields); err != nil {
		return err
	}
	crypt, err := pdfread.Crypt(rdr)
	if err != nil {
		return err
	}
	return permitted(crypt, false)
}

// Refusals of an encrypted document's permissions, opened without its
// permissions password.
var (
	ErrNoFill   = &Refusal{"The document's permissions don't allow filling in its form. Enter its permissions password to fill it in."}
	ErrNoDesign = &Refusal{"The document's permissions don't allow changing its form fields. Enter its permissions password to change them."}
)

// permitted says why a document's encryption (nil for none) does not allow
// filling its form in, or with design adding and removing fields (which
// needs both comments and changes allowed), or nil.
func permitted(crypt *pdfcrypt.Handler, design bool) error {
	p := crypt.Allowed()
	switch {
	case design && !(p.Annotate && p.Modify):
		return ErrNoDesign
	case !p.FillForms:
		return ErrNoFill
	}
	return nil
}

// canFill is CanFill for a document with XFA form f (nil for none).
func canFill(f *xfa.Form, sigFields []pdfsig.Field) error {
	if f != nil {
		if err := canFillXFA(f, sigFields); err != nil {
			return err
		}
	}
	p := changes.PolicyOf(sigFields)
	if p.MDP == 1 {
		return &Refusal{"The document is certified without permission to change it: filling its form in would break its certification."}
	}
	return nil
}

// Apply returns the incremental update giving the named fields of the
// document (size bytes of r) the values (see Field.Value), with their
// appearances; nil when no value differs from the field's. It refuses
// fields that are read-only or locked by a signature, and documents whose
// signatures forbid filling the form in.
func Apply(r io.ReaderAt, size int64, values map[string]string) (tail []byte, err error) {
	defer func() {
		if v := recover(); v != nil {
			err = fmt.Errorf("could not fill the form in: %v", v)
		}
	}()
	if len(values) == 0 {
		return nil, nil
	}
	u, crypt, err := pdfread.Update(r, size)
	if err != nil {
		return nil, fmt.Errorf("the document cannot be updated: %w", err)
	}
	rdr := u.Reader()
	sigs := pdfsig.ReadWith(rdr, r, size)
	form := xfa.Detect(rdr)
	if err := canFill(form, sigs); err != nil {
		return nil, err
	}
	if err := permitted(crypt, false); err != nil {
		return nil, err
	}
	var data *xfa.Data
	if form != nil {
		if data, err = form.Data(true); err != nil {
			return nil, err
		}
	}
	if form != nil && form.Dynamic {
		// Its fields are the template's: filled in through its data only.
		if err := fillData(data, values); err != nil {
			return nil, err
		}
		return finish(r, size, u, nil, data)
	}
	policy := changes.PolicyOf(sigs)
	byName := map[string]*node{}
	for _, n := range read(rdr) {
		if _, dup := byName[n.Name]; !dup {
			byName[n.Name] = n
		}
	}
	w := writer{u: u, objs: map[pdf.Ptr]*object{}}
	for _, name := range slices.Sorted(maps.Keys(values)) {
		n, ok := byName[name]
		switch {
		case !ok:
			return nil, fmt.Errorf("the form has no field “%s”", name)
		case n.ReadOnly:
			return nil, &Refusal{fmt.Sprintf("The field “%s” is read-only.", n.Label)}
		case !policy.Allows(changes.FormFill, name):
			return nil, &Refusal{fmt.Sprintf("The field “%s” was locked by a signer: changing it would break that signature.", n.Label)}
		case !n.indirect:
			return nil, fmt.Errorf("the field “%s” cannot be filled in here", n.Label)
		}
		value := values[name]
		if n.Kind == KindText {
			if value, err = fit(value, n.Multiline, n.MaxLen, n.Label); err != nil {
				return nil, err
			}
		}
		if err := w.fill(n, value); err != nil {
			return nil, err
		}
		if data != nil {
			if err := setStatic(data, n, value); err != nil {
				return nil, err
			}
		}
	}
	return finish(r, size, u, &w, data)
}

// finish writes the fields' changes (w, nil for none) and the XFA form's
// data, when they changed, and checks the update; nil when nothing
// changed.
func finish(r io.ReaderAt, size int64, u *pdfwrite.Update, w *writer, data *xfa.Data) ([]byte, error) {
	dataChanged := data != nil && data.Changed()
	if (w == nil || len(w.objs) == 0) && !dataChanged {
		return nil, nil
	}
	if w != nil {
		for _, o := range w.objs {
			if err := u.SetWith(o.v, o.repl); err != nil {
				return nil, err
			}
		}
	}
	kinds := []string{changes.FormFill}
	if dataChanged {
		added, err := data.Write(u)
		if err != nil {
			return nil, err
		}
		kinds = append(kinds, changes.XFAData)
		if added {
			kinds = append(kinds, changes.XFADesign) // a data packet added to the form
		}
	}
	tail, err := u.Bytes()
	if err != nil {
		return nil, err
	}
	if err := selfCheck(r, size, tail, kinds...); err != nil {
		return nil, fmt.Errorf("the filled-in document failed its own check (nothing was saved): %w", err)
	}
	return tail, nil
}

// writer collects the entries to replace in each object, written once.
type writer struct {
	u    *pdfwrite.Update
	objs map[pdf.Ptr]*object
}

type object struct {
	v    pdf.Value
	repl map[string]string
}

func (w *writer) set(v pdf.Value, key, val string) {
	o := w.objs[v.GetPtr()]
	if o == nil {
		o = &object{v: v, repl: map[string]string{}}
		w.objs[v.GetPtr()] = o
	}
	o.repl[key] = val
}

// fit makes text fit a field: one line unless multiline, at most maxLen
// characters (0: any number); refused when too long or not UTF-8.
func fit(value string, multiline bool, maxLen int, label string) (string, error) {
	if len(value) > maxText || !utf8.ValidString(value) {
		return "", fmt.Errorf("the text for “%s” is too long", label)
	}
	if !multiline {
		value = firstLine(value)
	}
	if maxLen > 0 && utf8.RuneCountInString(value) > maxLen {
		value = string([]rune(value)[:maxLen])
	}
	return value, nil
}

// fill sets field n to value, unless it has it already.
func (w *writer) fill(n *node, value string) error {
	switch n.Kind {
	case KindText: // value made to fit (fit)
		if value == n.Value {
			return nil
		}
		w.setValue(n, pdfwrite.Text(value))
		comb := 0
		if n.Comb {
			comb = n.MaxLen
		}
		for _, wd := range n.widgets {
			w.appearance(wd, textAppearance(lookOf(wd, n.daOf(wd)), value, n.alignOf(wd), n.Multiline, comb))
		}
	case KindCombo, KindList:
		chosen := slices.IndexFunc(n.Options, func(o Option) bool { return o.Value == value })
		switch {
		case value == n.Value:
			return nil
		case chosen < 0 && !(n.Kind == KindCombo && n.Editable) && value != "":
			return fmt.Errorf("“%s” is not one of the options of “%s”", value, n.Label)
		case len(value) > maxText:
			return fmt.Errorf("the text for “%s” is too long", n.Label)
		}
		w.setValue(n, pdfwrite.Text(value))
		if n.Kind == KindList {
			sel := ""
			if chosen >= 0 {
				sel = fmt.Sprintf("[%d]", chosen)
			}
			w.set(n.dict, "I", sel)
		}
		for _, wd := range n.widgets {
			l := lookOf(wd, n.daOf(wd))
			if n.Kind == KindList {
				w.appearance(wd, listAppearance(l, n.Options, chosen))
			} else {
				w.appearance(wd, textAppearance(l, n.label(value), n.alignOf(wd), false, 0))
			}
		}
	case KindCheckbox, KindRadio:
		if value == "" {
			value = Off
		}
		if value != Off && !slices.ContainsFunc(n.Widgets, func(x Widget) bool { return x.On == value }) {
			return fmt.Errorf("“%s” is not a state of “%s”", value, n.Label)
		}
		if value == n.Value {
			return nil
		}
		w.set(n.dict, "V", pdfwrite.Name(value))
		for i, wd := range n.widgets {
			on := n.Widgets[i].On
			state := Off
			if on == value {
				state = on
			}
			w.set(wd, "AS", pdfwrite.Name(state))
			if !hasState(wd, on) {
				// No appearance for its states: one is drawn for each.
				l := lookOf(wd, n.daOf(wd))
				onAP := w.u.Add(buttonAppearance(l, n.Kind, true))
				offAP := w.u.Add(buttonAppearance(l, n.Kind, false))
				w.set(wd, "AP", fmt.Sprintf("<< /N << %s %s /Off %s >> >>", pdfwrite.Name(on), pdfwrite.Ref(onAP), pdfwrite.Ref(offAP)))
			}
		}
	}
	return nil
}

// setValue sets a field's /V; a rich text value (/RV), which viewers would
// show instead, is dropped.
func (w *writer) setValue(n *node, v string) {
	w.set(n.dict, "V", v)
	if n.hasRV {
		w.set(n.dict, "RV", "")
	}
}

// appearance points widget wd at a new appearance stream (an existing one
// is left as it is: changing it would not read as filling the form in).
func (w *writer) appearance(wd pdf.Value, stream string) {
	w.set(wd, "AP", "<< /N "+pdfwrite.Ref(w.u.Add(stream))+" >>")
}

// daOf is the default appearance of a widget: its own, else the field's.
func (n *node) daOf(wd pdf.Value) string {
	if s := wd.Key("DA").Text(); s != "" {
		return s
	}
	return n.da
}

func (n *node) alignOf(wd pdf.Value) int {
	if q := wd.Key("Q"); !q.IsNull() {
		return int(min(max(q.Int64(), 0), 2))
	}
	return n.Align
}

// hasState reports whether a button widget has a normal appearance for its
// on state.
func hasState(wd pdf.Value, on string) bool {
	return wd.Key("AP").Key("N").Key(on).Kind() == pdf.Stream
}

// selfCheck classifies the update as the validator will and requires every
// change to be of one of the kinds.
func selfCheck(r io.ReaderAt, size int64, tail []byte, kinds ...string) error {
	doc, total := pdfwrite.Concat(r, size, tail), size+int64(len(tail))
	rep, err := changes.Classify(doc, total, size, changes.Policy{})
	if err != nil {
		return err
	}
	if len(rep.Changes) == 0 {
		return errors.New("no change was found")
	}
	var odd []string
	for _, c := range rep.Changes {
		if !slices.Contains(kinds, c.Kind) {
			odd = append(odd, c.Label)
		}
	}
	if len(odd) > 0 {
		return fmt.Errorf("unexpected changes: %s", strings.Join(odd, "; "))
	}
	return nil
}
