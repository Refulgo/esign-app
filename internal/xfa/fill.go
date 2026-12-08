package xfa

import (
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/Refulgo/esign-app/internal/pdfwrite"
	"github.com/beevik/etree"
)

// Filling a form in: its fields, read from the template as the layout
// merges them with the data, and new values written into the data (the
// datasets packet), which is what Acrobat keeps of a filled XFA form.

// Field kinds, named as internal/forms names AcroForm fields'.
const (
	KindText     = "text"
	KindCheckbox = "checkbox"
	KindRadio    = "radio"
	KindCombo    = "combo"
	KindList     = "list"
)

// Off is the value of a check box or radio group with nothing chosen.
const Off = "Off"

// Field is a field of the form that can be filled in.
type Field struct {
	// Name is its SOM name (form1[0].body[0].NUME[0]); an exclusive
	// group's for radio buttons.
	Name  string
	Label string // its caption, else its tooltip, else its name
	Kind  string
	// Value is the text of a text field, the value saved for a choice, a
	// check box's or radio button's on value (Off for none).
	Value     string
	Options   []Option
	Multiline bool
	Editable  bool // a combo box taking a value of its own
	MaxLen    int
	Required  bool
	ReadOnly  bool // read-only, or bound to no data that can hold it
	Align     int  // 0 left, 1 centred, 2 right
	FontSize  float64
	Widgets   []Widget
}

// Option is a choice's value saved and text shown.
type Option struct{ Value, Label string }

// Widget is where a field (a radio group's button) shows: its page (from
// 1) and its rectangle in PDF user space, when the form can be laid out
// (else page 0).
type Widget struct {
	Page int
	Rect [4]float64
	On   string // a check box's or radio button's on value
}

// Data is a form's fields and data, read to be filled in (Form.Data).
type Data struct {
	fields []*dataField
	byName map[string]*dataField
	// datasets is the packet the data is in, when read to be changed;
	// Packet its index in the /XFA array, -1 when the form has none (one
	// is added).
	datasets *etree.Document
	Packet   int
	changed  bool
}

type dataField struct {
	Field // Value is worked out from raw (value)
	bind  *dataScope
	raw   string // the value as the data holds it
	off   string // a check box's value when unchecked
}

// errXDP refuses a form stored as one XDP stream (template and data
// together).
var errXDP = errors.New("this XFA form is stored as one XDP stream: filling it in is not supported")

// emptyDatasets is the data of a form that has none.
const emptyDatasets = `<xfa:datasets xmlns:xfa="http://www.xfa.org/schema/xfa-data/1.0/"><xfa:data/></xfa:datasets>`

// Data reads the form's fields and data. When write is set the data is
// read for Set (a copy of its own, created when the form has none), else
// only to list the fields.
func (f *Form) Data(write bool) (d *Data, err error) {
	defer func() {
		if v := recover(); v != nil { // digitorus/pdf panics on some input
			d, err = nil, fmt.Errorf("could not read the XFA form: %v", v)
		}
	}()
	if f.xdp {
		return nil, errXDP
	}
	d = &Data{byName: map[string]*dataField{}, Packet: slices.IndexFunc(f.Packets, func(p Packet) bool { return p.Name == "datasets" })}
	p := f.parsed
	if p == nil || p.template == nil { // a static form: not parsed by Detect
		p = parse(ReadStream(f.templateStream), ReadStream(f.datasetsStream), false, f.pages)
		if p == nil {
			return nil, errors.New("could not read the XFA form")
		}
	}
	if write {
		// The template is only read: shared; the data is the form's own.
		raw := ReadStream(f.datasetsStream)
		if strings.TrimSpace(string(raw)) == "" {
			raw = []byte(emptyDatasets)
		}
		d.datasets = etree.NewDocument()
		if d.datasets.ReadFromBytes(raw) != nil || d.datasets.Root() == nil {
			return nil, errors.New("could not read the XFA form's data")
		}
		data := findElement(d.datasets.Root(), "data")
		if data == nil {
			data = d.datasets.Root().CreateElement("xfa:data")
		}
		p = &parsed{template: p.template, tooDeep: p.tooDeep, data: data}
	}
	l, layoutErr := (&Form{parsed: p, pages: f.pages}).layout()
	if l == nil {
		return nil, layoutErr
	}
	d.collect(l, layoutErr == nil)
	return d, nil
}

// collect lists the laid-out fields that can be filled in; shown when the
// layout places them.
func (d *Data) collect(l *layout, shown bool) {
	groups := map[*etree.Element]*dataField{}
	place := func(b *box, r rect, on string) Widget {
		if !shown {
			return Widget{On: on}
		}
		return Widget{Page: b.page + 1, Rect: l.pdfRect(b.page, r), On: on}
	}
	add := func(f *dataField, b *box) {
		f.describe(b)
		if _, dup := d.byName[f.Name]; !dup {
			d.byName[f.Name] = f
			d.fields = append(d.fields, f)
		}
	}
	for _, b := range l.boxes {
		if b.master || b.hidden || b.printOnly || b.el.SelectAttrValue("name", "") == "" {
			continue
		}
		f := &dataField{Field: Field{Name: b.som}, bind: b.bind, raw: b.raw}
		if b.kind == "exclGroup" {
			f.Kind = KindRadio
			groups[b.el] = f
			add(f, b)
			continue
		}
		if b.kind != "field" {
			continue
		}
		ui, kind := uiOf(b.el)
		_, _, uiRect := parts(b)
		if g := groups[b.el.Parent()]; g != nil {
			if kind == "checkButton" {
				w := place(b, checkRect(b, ui, uiRect), onValue(b.el))
				g.Widgets = append(g.Widgets, w)
				if g.raw == "" && b.on {
					g.raw = w.On // the template's choice, without data
				}
				g.ReadOnly = g.ReadOnly || readOnly(b.el)
			}
			continue
		}
		switch kind {
		case "textEdit", "numericEdit", "dateTimeEdit":
			f.Kind = KindText
			f.Multiline = kind == "textEdit" && attr(ui, "multiLine", "0") == "1"
			f.MaxLen = max(attrInt(child(child(b.el, "value"), "text"), "maxChars", 0), 0)
			f.Widgets = []Widget{place(b, uiRect, "")}
		case "checkButton":
			f.Kind = KindCheckbox
			f.off = offValue(b.el)
			f.Widgets = []Widget{place(b, checkRect(b, ui, uiRect), onValue(b.el))}
		case "choiceList":
			switch attr(ui, "open", "userControl") {
			case "multiSelect":
				continue
			case "always":
				f.Kind = KindList
			default:
				f.Kind = KindCombo
				f.Editable = attr(ui, "textEntry", "0") == "1"
			}
			f.Options = choiceOptions(b.el)
			f.Widgets = []Widget{place(b, uiRect, "")}
		default:
			continue // signatures, buttons, images, barcodes, passwords
		}
		add(f, b)
	}
}

// describe reads what the field's (or group's) element says of it.
func (f *dataField) describe(b *box) {
	el := b.el
	font := fontOf(el, defaultFont)
	if c := captionOf(el, font, defaultPara); c != nil {
		f.Label = strings.TrimSpace(strings.ReplaceAll(text(c.paras), "\n", " "))
	}
	if f.Label == "" {
		f.Label = strings.TrimSpace(attrText(child(child(el, "assist"), "toolTip")))
	}
	if f.Label == "" {
		f.Label = el.SelectAttrValue("name", "")
	}
	f.FontSize = font.size
	switch paraOf(el, defaultPara).hAlign {
	case "center":
		f.Align = 1
	case "right":
		f.Align = 2
	}
	f.Required = attr(child(el, "validate"), "nullTest", "disabled") == "error"
	f.ReadOnly = readOnly(el) || b.bind == nil
}

// value is the field's Value, from the data's.
func (f *dataField) value() string {
	if f.Kind != KindCheckbox && f.Kind != KindRadio {
		return f.raw
	}
	if f.raw != "" && slices.ContainsFunc(f.Widgets, func(w Widget) bool { return w.On == f.raw }) {
		return f.raw
	}
	return Off
}

func (f *dataField) field() Field {
	out := f.Field
	out.Value = f.value()
	return out
}

// readOnly reports whether a field, or a container it is in, cannot be
// changed by the user.
func readOnly(el *etree.Element) bool {
	for ; el != nil; el = el.Parent() {
		switch el.SelectAttrValue("access", "open") {
		case "readOnly", "protected", "nonInteractive":
			return true
		}
	}
	return false
}

// offValue is a check button's value when unchecked: the second of its
// items (0 without items).
func offValue(field *etree.Element) string {
	items := child(field, "items")
	if items == nil {
		return "0"
	}
	if kids := items.ChildElements(); len(kids) > 1 {
		return strings.TrimSpace(kids[1].Text())
	}
	return ""
}

// choiceOptions are a choice list's items: the values saved and the text
// shown (two <items> lists, the saved one marked save="1"), else one list
// of both.
func choiceOptions(el *etree.Element) []Option {
	lists := children(el, "items")
	if len(lists) == 0 {
		return nil
	}
	shown, saved := lists[0], lists[0]
	if len(lists) > 1 {
		saved = lists[1]
		if attr(shown, "save", "0") == "1" {
			shown, saved = saved, shown
		}
	}
	labels := shown.ChildElements()
	var out []Option
	for i, c := range saved.ChildElements() {
		o := Option{Value: strings.TrimSpace(c.Text())}
		o.Label = o.Value
		if i < len(labels) {
			o.Label = strings.TrimSpace(labels[i].Text())
		}
		out = append(out, o)
	}
	return out
}

// Fields lists the fields, in the form's order.
func (d *Data) Fields() []Field {
	out := make([]Field, len(d.fields))
	for i, f := range d.fields {
		out[i] = f.field()
	}
	return out
}

// Field returns the named field.
func (d *Data) Field(name string) (Field, bool) {
	f, ok := d.byName[name]
	if !ok {
		return Field{}, false
	}
	return f.field(), true
}

// Find returns the name of the field an AcroForm field of a static form
// stands for: the same name, or the one left once the unnamed subforms
// Acrobat names (#subform[0]) are dropped; "" for none.
func (d *Data) Find(acroName string) string {
	if _, ok := d.byName[acroName]; ok {
		return acroName
	}
	parts := strings.Split(acroName, ".")
	parts = slices.DeleteFunc(parts, func(p string) bool { return strings.HasPrefix(p, "#") })
	if name := strings.Join(parts, "."); name != acroName {
		if _, ok := d.byName[name]; ok {
			return name
		}
	}
	return ""
}

// Set gives the named field a value (see Field.Value) in the data: text
// as the caller made it fit the field. A value the data holds already
// changes nothing.
func (d *Data) Set(name, value string) error {
	f, ok := d.byName[name]
	switch {
	case !ok:
		return fmt.Errorf("the form has no field “%s”", name)
	case f.ReadOnly:
		return fmt.Errorf("the field “%s” cannot be filled in", f.Label)
	}
	v := value
	switch f.Kind {
	case KindCheckbox, KindRadio:
		switch {
		case value == Off || value == "":
			v = f.off // "" for a group
		case !slices.ContainsFunc(f.Widgets, func(w Widget) bool { return w.On == value }):
			return fmt.Errorf("“%s” is not a state of “%s”", value, f.Label)
		}
	case KindCombo, KindList:
		if v != "" && !(f.Kind == KindCombo && f.Editable) && !slices.ContainsFunc(f.Options, func(o Option) bool { return o.Value == v }) {
			return fmt.Errorf("“%s” is not one of the options of “%s”", value, f.Label)
		}
	}
	if v == f.raw {
		return nil
	}
	n := f.bind.ensure()
	if n == nil {
		return fmt.Errorf("the field “%s” cannot be filled in", f.Label)
	}
	for _, c := range slices.Clone(n.Child) {
		n.RemoveChild(c)
	}
	n.RemoveAttr("xsi:nil")
	n.SetText(v)
	f.raw = v
	d.changed = true
	return nil
}

// Changed reports whether Set changed the data.
func (d *Data) Changed() bool { return d.changed }

// Bytes is the datasets packet with the data as Set left it (the form's
// data read to be changed).
func (d *Data) Bytes() ([]byte, error) { return d.datasets.WriteToBytes() }

// clearedState returns a form packet emptied of the state Acrobat saves
// in it (instances, presence, the values of exclusive groups) and of its
// checksum, or nil when raw holds none. Acrobat keeps the state only while
// the checksum matches the packets it was computed over; that checksum is
// not documented (it is no plain digest of the packets), so a fill cannot
// compute it again. An empty packet makes Acrobat build the state again
// from the template and the data filled in, as for a form never opened.
func clearedState(raw []byte) []byte {
	doc := etree.NewDocument()
	if doc.ReadFromBytes(raw) != nil {
		return nil
	}
	root := doc.Root()
	if root == nil || root.Tag != "form" || (len(root.ChildElements()) == 0 && root.SelectAttr("checksum") == nil) {
		return nil
	}
	out := etree.NewElement(root.FullTag())
	for _, a := range root.Attr {
		if a.Space == "xmlns" || (a.Space == "" && a.Key == "xmlns") {
			out.CreateAttr(a.FullKey(), a.Value)
		}
	}
	empty := etree.NewDocument()
	empty.SetRoot(out)
	b, err := empty.WriteToBytes()
	if err != nil {
		return nil
	}
	return b
}

// Write writes the data into update u (whose document is the form's): the
// datasets packet redefined in place, or one added to the /XFA array
// (added). The state Acrobat saved in the form packet for the data as it
// was goes (clearedState).
func (d *Data) Write(u *pdfwrite.Update) (added bool, err error) {
	b, err := d.Bytes()
	if err != nil {
		return false, err
	}
	body := pdfwrite.FlateStream("", b)
	root := u.Reader().Trailer().Key("Root")
	af := root.Key("AcroForm")
	packets := Streams(af.Key("XFA"))
	// The state Acrobat saved for the data as it was.
	for _, p := range packets {
		if p.Name == "form" && p.Stream.GetPtr().GetID() != 0 {
			if cleared := clearedState(ReadStream(p.Stream)); cleared != nil {
				u.Set(p.Stream.GetPtr(), pdfwrite.FlateStream("", cleared))
			}
		}
	}
	if d.Packet >= 0 && d.Packet < len(packets) {
		u.Set(packets[d.Packet].Stream.GetPtr(), body)
		return false, nil
	}
	ref := pdfwrite.Ref(u.Add(body))
	if len(packets) == 0 {
		return false, errors.New("the XFA form has no packets")
	}
	var items []string
	for _, p := range packets {
		items = append(items, pdfwrite.Text(p.Name)+" "+pdfwrite.Ref(p.Stream.GetPtr()))
	}
	// Before the postamble, as Acrobat orders them.
	at := slices.IndexFunc(packets, func(p Stream) bool { return p.Name == "postamble" })
	if at < 0 {
		at = len(items)
	}
	items = slices.Insert(items, at, pdfwrite.Text("datasets")+" "+ref)
	arr := "[" + strings.Join(items, " ") + "]"
	if x := af.Key("XFA"); pdfwrite.Indirect(x, af) {
		u.Set(x.GetPtr(), arr)
		return true, nil
	}
	return true, u.SetIn(root, "AcroForm", map[string]string{"XFA": arr})
}
