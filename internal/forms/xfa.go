package forms

import (
	"fmt"
	"maps"
	"slices"

	"github.com/Refulgo/esign-app/internal/pdfsig"
	"github.com/Refulgo/esign-app/internal/xfa"
)

// XFA forms keep their values in the form's data (the datasets packet),
// which Acrobat shows over anything else. A dynamic form's fields are its
// template's (internal/xfa), filled in through the data only: the viewer
// draws the form again from it. A static form's are its AcroForm fields,
// filled in as any other, their values also written into the data.

// ErrXFASigned refuses filling in a signed XFA form.
var ErrXFASigned = &Refusal{"This XFA form is signed: filling it in after a signature is not supported."}

// canFillXFA says why XFA form f may not be filled in, or nil.
func canFillXFA(f *xfa.Form, sigFields []pdfsig.Field) error {
	if signed, _ := pdfsig.Summary(sigFields); signed > 0 {
		return ErrXFASigned
	}
	if slices.ContainsFunc(f.Packets, func(p xfa.Packet) bool { return p.Name == "xdp" }) {
		return &Refusal{"This XFA form is stored as one XDP stream: filling it in is not supported."}
	}
	if !f.Dynamic {
		return nil
	}
	if f.Rendered() {
		return &Refusal{"This XFA form was drawn into its page already: filling it in is not supported."}
	}
	if p := f.Problem(); p != "" {
		return &Refusal{fmt.Sprintf("This XFA form cannot be filled in here (%s).", p)}
	}
	return nil
}

// fillData gives a dynamic form's fields the values, in its data.
func fillData(d *xfa.Data, values map[string]string) error {
	for _, name := range slices.Sorted(maps.Keys(values)) {
		v := values[name]
		if f, ok := d.Field(name); ok && f.Kind == KindText {
			var err error
			if v, err = fit(v, f.Multiline, f.MaxLen, f.Label); err != nil {
				return err
			}
		}
		if err := d.Set(name, v); err != nil {
			return err
		}
	}
	return nil
}

// listDynamic lists a dynamic XFA form's fields (none when it cannot be
// read or laid out).
func listDynamic(form *xfa.Form) []Field {
	out := []Field{}
	d, err := form.Data(false)
	if err != nil {
		return out
	}
	for _, f := range d.Fields() {
		field := Field{
			Name: f.Name, Label: f.Label, Kind: f.Kind, Value: f.Value, Options: []Option{},
			Multiline: f.Multiline, Editable: f.Editable, MaxLen: f.MaxLen,
			Required: f.Required, ReadOnly: f.ReadOnly, Align: f.Align, FontSize: f.FontSize,
		}
		for _, o := range f.Options {
			field.Options = append(field.Options, Option{Value: o.Value, Label: o.Label})
		}
		for _, w := range f.Widgets {
			field.Widgets = append(field.Widgets, Widget{Page: w.Page, Rect: w.Rect, On: w.On})
		}
		out = append(out, field)
	}
	return out
}

// markStatic makes a static XFA form's fields read-only where their values
// cannot be written into its data, and labels them as the form does when
// they have no label of their own.
func markStatic(form *xfa.Form, nodes []*node) {
	d, err := form.Data(false)
	if err != nil {
		for _, n := range nodes {
			n.ReadOnly = true
		}
		return
	}
	for _, n := range nodes {
		f, ok := d.Field(d.Find(n.Name))
		if !ok || f.ReadOnly {
			n.ReadOnly = true
		}
		if ok && n.dict.Key("TU").Text() == "" {
			n.Label = f.Label
		}
	}
}

// setStatic writes the value an AcroForm field of a static XFA form is
// given into the form's data.
func setStatic(d *xfa.Data, n *node, value string) error {
	name := d.Find(n.Name)
	if name == "" {
		return &Refusal{fmt.Sprintf("The field “%s” of this XFA form cannot be filled in.", n.Label)}
	}
	f, _ := d.Field(name)
	if value != "" && value != Off {
		switch n.Kind {
		case KindCheckbox:
			if len(f.Widgets) > 0 {
				value = f.Widgets[0].On
			}
		case KindRadio:
			// The button at the same place in the group.
			if i := slices.IndexFunc(n.Widgets, func(w Widget) bool { return w.On == value }); i >= 0 && i < len(f.Widgets) {
				value = f.Widgets[i].On
			}
		}
	}
	return d.Set(name, value)
}
