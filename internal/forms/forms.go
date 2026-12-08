// Package forms reads a document's fillable form fields (AcroForm text
// fields, check boxes, radio buttons, combo and list boxes) and writes new
// values as one incremental update, with appearances drawn for them, so
// the signatures it carries stay valid where they allow form filling
// (approval signatures, certification with P=2 or 3, fields no lock
// covers).
//
// What it writes is shaped for internal/changes: only existing field and
// widget dictionaries are redefined (/V, /AS, and /AP pointing at a new
// appearance stream; an existing stream is never rewritten), and nothing
// else changes, so every change classifies as filling the form in. Apply
// checks its own result with the classifier.
package forms

import (
	"fmt"
	"io"
	"math"
	"slices"
	"strings"

	"github.com/Refulgo/esign-app/internal/changes"
	"github.com/Refulgo/esign-app/internal/pdfread"
	"github.com/Refulgo/esign-app/internal/pdfsig"
	"github.com/Refulgo/esign-app/internal/pdfwrite"
	"github.com/Refulgo/esign-app/internal/xfa"
	"github.com/digitorus/pdf"
)

// Field kinds (an XFA form's fields are named alike).
const (
	KindText     = xfa.KindText
	KindCheckbox = xfa.KindCheckbox
	KindRadio    = xfa.KindRadio
	KindCombo    = xfa.KindCombo
	KindList     = xfa.KindList
)

// Off is the value of a check box or radio group with nothing chosen.
const Off = xfa.Off

// Field is a fillable form field.
type Field struct {
	// Name is the fully qualified name: partial names joined with ".".
	Name string `json:"name"`
	// Label is how the field is described: its tooltip (/TU), else the
	// last part of its name.
	Label string `json:"label"`
	Kind  string `json:"kind"`
	// Value is the field's value: the text of a text field, the chosen
	// option's value of a choice, a check box's or radio group's on state
	// (Off for none).
	Value string `json:"value"`
	// Options are a choice field's options.
	Options []Option `json:"options"`
	// Multiline text fields take several lines, comb ones one character per
	// cell (MaxLen cells); Editable combo boxes take a value of their own.
	Multiline bool `json:"multiline"`
	Comb      bool `json:"comb"`
	Editable  bool `json:"editable"`
	MaxLen    int  `json:"maxLen"`
	Required  bool `json:"required"`
	// ReadOnly fields cannot be filled in (read-only, password and file
	// fields).
	ReadOnly bool `json:"readOnly"`
	// Locked is set when a signature locks the field: filling it would
	// break that signature.
	Locked bool `json:"locked"`
	// Align is the text alignment: 0 left, 1 centred, 2 right.
	Align int `json:"align"`
	// FontSize is the text size the form asks for; 0 for automatic.
	FontSize float64  `json:"fontSize"`
	Widgets  []Widget `json:"widgets"`
}

// Option is an option of a choice field: the value stored, and the text
// shown.
type Option struct {
	Value string `json:"value"`
	Label string `json:"label"`
}

// Widget is where a field shows: its 1-based page (0 when not on a page)
// and rectangle in PDF user space. Hidden ones (annotation flags Hidden
// or NoView) get no control to fill them in.
type Widget struct {
	Page int        `json:"page"`
	Rect [4]float64 `json:"rect"`
	// On is the state a check box or radio button widget shows when
	// chosen.
	On     string `json:"on,omitempty"`
	Hidden bool   `json:"hidden,omitempty"`
}

// FlagReadOnly is a field's read-only flag (/Ff bit 1).
const FlagReadOnly = 1 << 0

// Field flags (/Ff), ISO 32000-1 tables 226, 228, 230.
const (
	flagReadOnly   = FlagReadOnly
	flagRequired   = 1 << 1
	flagMultiline  = 1 << 12
	flagPassword   = 1 << 13
	flagNoToggle   = 1 << 14
	flagRadio      = 1 << 15
	flagPushButton = 1 << 16
	flagCombo      = 1 << 17
	flagEdit       = 1 << 18
	flagFileSelect = 1 << 20
	flagMultiSel   = 1 << 21
	flagComb       = 1 << 24
)

// Limits against runaway input.
const (
	maxDepth   = 64
	maxWidgets = 10000
	maxOptions = 5000
)

// node is a terminal field as read from the document.
type node struct {
	Field
	dict    pdf.Value   // the field dictionary holding /V
	widgets []pdf.Value // its widget annotations (dict itself when merged)
	// indirect: the field and every widget are objects of their own, which
	// an update can redefine.
	indirect bool
	da       string // default appearance, inherited
	hasRV    bool   // rich text value, which viewers show over /V
}

// List returns the document's fillable fields, in the form's order.
func List(r io.ReaderAt, size int64) (out []Field, err error) {
	defer func() {
		if v := recover(); v != nil { // the PDF reader panics on some input
			err = fmt.Errorf("could not read the form fields: %v", v)
		}
	}()
	rdr, err := pdfread.Reader(r, size)
	if err != nil {
		return nil, err
	}
	policy := changes.PolicyOf(pdfsig.ReadWith(rdr, r, size))
	out = []Field{}
	form := xfa.Detect(rdr)
	if form != nil && form.Dynamic {
		return listDynamic(form), nil
	}
	nodes := read(rdr)
	if form != nil && len(nodes) > 0 {
		markStatic(form, nodes)
	}
	for _, n := range nodes {
		n.Locked = !policy.Allows(changes.FormFill, n.Name)
		out = append(out, n.Field)
	}
	return out, nil
}

// inherited are the entries a field inherits from its ancestors.
type inherited struct {
	ft     string
	v      pdf.Value
	ff     int64
	da     string
	q      int64
	opt    pdf.Value
	maxLen int64
}

type walker struct {
	pages   map[pdf.Ptr]int // page and annotation objects → page number
	visited map[pdf.Ptr]bool
	out     []*node
	// each, when set, is given every terminal field instead (Filled).
	each func(f, kids pdf.Value, name string, in inherited)
}

// read walks the field tree and returns its fillable terminal fields.
func read(rdr *pdf.Reader) []*node {
	w := walker{pages: map[pdf.Ptr]int{}, visited: map[pdf.Ptr]bool{}}
	for i, pg := range pdfsig.Pages(rdr) {
		w.pages[pg.GetPtr()] = i + 1
		annots := pg.Key("Annots")
		for k := 0; k < annots.Len(); k++ {
			if a := annots.Index(k); a.Kind() == pdf.Dict && a.GetPtr().GetID() != 0 {
				if _, ok := w.pages[a.GetPtr()]; !ok {
					w.pages[a.GetPtr()] = i + 1
				}
			}
		}
	}
	af := rdr.Trailer().Key("Root").Key("AcroForm")
	w.walk(af.Key("Fields"), "", inherited{da: af.Key("DA").Text(), q: af.Key("Q").Int64()}, 0)
	return w.out
}

func (w *walker) walk(kids pdf.Value, name string, in inherited, depth int) {
	if kids.Kind() != pdf.Array || depth > maxDepth {
		return
	}
	for i := 0; i < kids.Len(); i++ {
		f := kids.Index(i)
		if !pdfsig.IsField(f) {
			continue
		}
		if ptr := f.GetPtr(); ptr != kids.GetPtr() && ptr.GetID() != 0 {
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
		cur := in
		if ft := f.Key("FT").Name(); ft != "" {
			cur.ft = ft
		}
		if v := f.Key("V"); !v.IsNull() {
			cur.v = v
		}
		if ff := f.Key("Ff"); !ff.IsNull() {
			cur.ff = ff.Int64()
		}
		if da := f.Key("DA"); !da.IsNull() {
			cur.da = da.Text()
		}
		if q := f.Key("Q"); !q.IsNull() {
			cur.q = q.Int64()
		}
		if opt := f.Key("Opt"); !opt.IsNull() {
			cur.opt = opt
		}
		if ml := f.Key("MaxLen"); !ml.IsNull() {
			cur.maxLen = ml.Int64()
		}
		children := f.Key("Kids")
		if pdfsig.HasFields(children) {
			w.walk(children, full, cur, depth+1)
			continue
		}
		if w.each != nil {
			w.each(f, kids, full, cur)
			continue
		}
		if n := w.terminal(f, kids, full, cur); n != nil {
			w.out = append(w.out, n)
		}
	}
}

// terminal reads a terminal field (one whose kids, if any, are widgets).
func (w *walker) terminal(f, holder pdf.Value, name string, in inherited) *node {
	kind := kindOf(in.ft, in.ff)
	if kind == "" || name == "" {
		return nil
	}
	n := &node{dict: f, da: in.da, indirect: pdfwrite.Indirect(f, holder), hasRV: !f.Key("RV").IsNull()}
	n.Name, n.Kind = name, kind
	n.Label = f.Key("TU").Text()
	if n.Label == "" {
		n.Label = name[strings.LastIndex(name, ".")+1:]
	}
	n.Required = in.ff&flagRequired != 0
	n.ReadOnly = in.ff&(flagReadOnly|flagPassword|flagFileSelect) != 0
	n.Align = int(min(max(in.q, 0), 2))
	n.FontSize = parseDA(in.da).size
	if kind == KindText {
		n.Multiline = in.ff&flagMultiline != 0
		n.MaxLen = int(min(max(in.maxLen, 0), 100000))
		n.Comb = in.ff&flagComb != 0 && n.MaxLen > 0 && !n.Multiline
	}
	if kind == KindCombo {
		n.Editable = in.ff&flagEdit != 0
	}

	kids := f.Key("Kids")
	if kids.Kind() == pdf.Array && kids.Len() > 0 {
		for k := 0; k < kids.Len() && k < maxWidgets; k++ {
			if wd := kids.Index(k); wd.Kind() == pdf.Dict {
				n.widgets = append(n.widgets, wd)
				n.indirect = n.indirect && pdfwrite.Indirect(wd, kids)
			}
		}
	} else {
		n.widgets = []pdf.Value{f}
	}
	for i, wd := range n.widgets {
		n.Widgets = append(n.Widgets, Widget{Page: w.pageOf(wd), Rect: readRect(wd.Key("Rect")), On: onState(wd, kind, i), Hidden: pdfsig.Hidden(wd)})
	}

	switch kind {
	case KindText:
		n.Value = in.v.Text()
	case KindCheckbox, KindRadio:
		n.Value = in.v.Name()
		if n.Value == "" {
			// No value: the state the widgets show.
			for _, wd := range n.widgets {
				if as := wd.Key("AS").Name(); as != "" && as != Off {
					n.Value = as
					break
				}
			}
		}
		if n.Value == "" {
			n.Value = Off
		}
	case KindCombo, KindList:
		n.Options = options(in.opt)
		if in.v.Kind() == pdf.Array {
			if in.v.Len() > 0 {
				n.Value = in.v.Index(0).Text()
			}
		} else {
			n.Value = in.v.Text()
		}
	}
	return n
}

// kindOf is the kind of field ft with flags ff; "" for those not filled
// here (push buttons, signatures, multiple-choice lists).
func kindOf(ft string, ff int64) string {
	switch ft {
	case "Tx":
		return KindText
	case "Btn":
		switch {
		case ff&flagPushButton != 0:
			return ""
		case ff&flagRadio != 0:
			return KindRadio
		}
		return KindCheckbox
	case "Ch":
		switch {
		case ff&flagCombo != 0:
			return KindCombo
		case ff&flagMultiSel != 0:
			return ""
		}
		return KindList
	}
	return ""
}

func (w *walker) pageOf(widget pdf.Value) int {
	if n, ok := w.pages[widget.GetPtr()]; ok && widget.GetPtr().GetID() != 0 {
		return n
	}
	if pg := widget.Key("P"); pg.Kind() == pdf.Dict {
		return w.pages[pg.GetPtr()]
	}
	return 0
}

// onState is the state a check box or radio button widget shows when
// chosen: the name of its appearance other than Off. Without one, a check
// box's is Yes, the i-th radio button's its index.
func onState(widget pdf.Value, kind string, i int) string {
	if kind != KindCheckbox && kind != KindRadio {
		return ""
	}
	ap := widget.Key("AP")
	for _, k := range []string{"N", "D"} {
		if states := ap.Key(k); states.Kind() == pdf.Dict {
			for _, s := range states.Keys() {
				if s != Off {
					return s
				}
			}
		}
	}
	if kind == KindCheckbox {
		return "Yes"
	}
	return fmt.Sprint(i)
}

// options reads a choice field's /Opt: text strings, or [value text] pairs.
func options(opt pdf.Value) []Option {
	out := []Option{}
	for i := 0; i < opt.Len() && i < maxOptions; i++ {
		o := opt.Index(i)
		if o.Kind() == pdf.Array && o.Len() >= 2 {
			out = append(out, Option{Value: o.Index(0).Text(), Label: o.Index(1).Text()})
		} else {
			out = append(out, Option{Value: o.Text(), Label: o.Text()})
		}
	}
	return out
}

// label is the text a choice field shows for value.
func (n *node) label(value string) string {
	if i := slices.IndexFunc(n.Options, func(o Option) bool { return o.Value == value }); i >= 0 {
		return n.Options[i].Label
	}
	return value
}

func readRect(v pdf.Value) [4]float64 {
	var r [4]float64
	for k := 0; k < 4 && k < v.Len(); k++ {
		f := v.Index(k).Float64()
		if math.IsNaN(f) || math.IsInf(f, 0) {
			f = 0
		}
		r[k] = f
	}
	return normRect(r)
}
