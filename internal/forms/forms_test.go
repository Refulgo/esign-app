package forms_test

import (
	"bytes"
	"context"
	"errors"
	"testing"

	"github.com/Refulgo/esign-app/internal/changes"
	"github.com/Refulgo/esign-app/internal/forms"
	"github.com/Refulgo/esign-app/internal/testutil"
	"github.com/Refulgo/esign-app/internal/trust"
	"github.com/Refulgo/esign-app/internal/validate"
	"github.com/digitorus/pdf"
)

func list(t *testing.T, doc []byte) map[string]forms.Field {
	t.Helper()
	l, err := forms.List(bytes.NewReader(doc), int64(len(doc)))
	if err != nil {
		t.Fatal(err)
	}
	m := map[string]forms.Field{}
	for _, f := range l {
		m[f.Name] = f
	}
	return m
}

func fill(t *testing.T, doc []byte, values map[string]string) []byte {
	t.Helper()
	tail, err := forms.Apply(bytes.NewReader(doc), int64(len(doc)), values)
	if err != nil {
		t.Fatal(err)
	}
	if tail == nil {
		t.Fatal("nothing written")
	}
	return append(bytes.Clone(doc), tail...)
}

func TestList(t *testing.T) {
	f := list(t, testutil.FormFieldsPDF())
	if len(f) != 9 {
		t.Fatalf("%d fields: %+v", len(f), f)
	}
	name := f["Name"]
	if name.Kind != forms.KindText || name.Label != "Your name" || name.FontSize != 12 || name.Widgets[0].Page != 1 || name.Widgets[0].Rect != [4]float64{72, 700, 300, 720} {
		t.Fatalf("Name %+v", name)
	}
	if !f["Notes"].Multiline || !f["Code"].Comb || f["Code"].MaxLen != 6 || !f["Fixed"].ReadOnly || f["Fixed"].Value != "Set" {
		t.Fatalf("text flags %+v %+v %+v", f["Notes"], f["Code"], f["Fixed"])
	}
	if a := f["Agree"]; a.Kind != forms.KindCheckbox || a.Value != forms.Off || a.Widgets[0].On != "Yes" {
		t.Fatalf("Agree %+v", a)
	}
	if c := f["Choice"]; c.Kind != forms.KindRadio || len(c.Widgets) != 2 || c.Widgets[0].On != "A" || c.Widgets[1].On != "B" || c.Widgets[1].Page != 1 {
		t.Fatalf("Choice %+v", c)
	}
	if c := f["Country"]; c.Kind != forms.KindCombo || len(c.Options) != 2 || c.Options[1] != (forms.Option{Value: "MD", Label: "Moldova"}) {
		t.Fatalf("Country %+v", c)
	}
	if s := f["Size"]; s.Kind != forms.KindList || len(s.Options) != 3 {
		t.Fatalf("Size %+v", s)
	}
}

func TestFill(t *testing.T) {
	doc := testutil.FormFieldsPDF()
	values := map[string]string{
		"Name": "Ștefan Pop", "Notes": "A long note that wraps over several lines of the box.\nAnd a second paragraph.",
		"Code": "RO1234", "Turned": "Sideways", "Agree": "Yes", "Choice": "B", "Country": "MD", "Size": "L",
	}
	filled := fill(t, doc, values)
	got := list(t, filled)
	for name, v := range values {
		if got[name].Value != v {
			t.Fatalf("%s = %q, want %q", name, got[name].Value, v)
		}
	}
	rdr, err := pdf.NewReader(bytes.NewReader(filled), int64(len(filled)))
	if err != nil {
		t.Fatal(err)
	}
	annots := rdr.Page(1).V.Key("Annots")
	states := map[string]string{}
	for i := 0; i < annots.Len(); i++ {
		a := annots.Index(i)
		if as := a.Key("AS"); !as.IsNull() {
			states[a.Key("Rect").String()] = as.Name()
		}
		if a.Key("T").Text() != "Fixed" && a.Key("AP").Key("N").IsNull() {
			t.Fatalf("widget %d has no appearance", i)
		}
	}
	if len(states) != 3 {
		t.Fatalf("states %v", states)
	}
	if v := rdr.Trailer().Key("Root").Key("AcroForm").Key("Fields").Index(5).Key("I"); v.Len() != 1 || v.Index(0).Int64() != 2 {
		t.Fatalf("list selection %v", v)
	}

	// The same values again change nothing; a single field changes once.
	if tail, err := forms.Apply(bytes.NewReader(filled), int64(len(filled)), values); err != nil || tail != nil {
		t.Fatalf("refill: %v, %d bytes", err, len(tail))
	}
	cleared := fill(t, filled, map[string]string{"Agree": forms.Off, "Name": ""})
	if g := list(t, cleared); g["Agree"].Value != forms.Off || g["Name"].Value != "" || g["Choice"].Value != "B" {
		t.Fatalf("cleared %+v", g)
	}

	// Refusals.
	for name, v := range map[string]string{"Fixed": "x", "Country": "France", "Choice": "C", "Missing": "x"} {
		if _, err := forms.Apply(bytes.NewReader(doc), int64(len(doc)), map[string]string{name: v}); err == nil {
			t.Fatalf("%s = %q accepted", name, v)
		}
	}
}

// A fill keeps an approval signature valid, with the changes allowed, and
// is refused where the signatures forbid it.
func TestSignedDocuments(t *testing.T) {
	p := testutil.NewPKI(t)
	st, err := trust.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	st.AddManual(p.Root)

	for _, certify := range []int{0, 2} {
		signed := p.Sign(t, testutil.FormFieldsPDF(), testutil.SignOptions{Invisible: true, Certify: certify})
		doc := fill(t, signed, map[string]string{"Name": "Ana", "Agree": "Yes", "Choice": "A", "Size": "M"})
		sigs, err := validate.Document(context.Background(), bytes.NewReader(doc), int64(len(doc)), st, validate.Options{}, nil, nil)
		if err != nil {
			t.Fatal(err)
		}
		s := sigs[0]
		if s.Status != validate.Valid || len(s.Changes) == 0 {
			t.Fatalf("P=%d: status %s, changes %+v", certify, s.Status, s.Changes)
		}
		for _, c := range s.Changes {
			if c.Kind != changes.FormFill || !c.Allowed {
				t.Fatalf("P=%d: change %+v", certify, c)
			}
		}
	}

	frozen := p.Sign(t, testutil.FormFieldsPDF(), testutil.SignOptions{Invisible: true, Certify: 1})
	_, err = forms.Apply(bytes.NewReader(frozen), int64(len(frozen)), map[string]string{"Name": "Ana"})
	var refusal *forms.Refusal
	if !errors.As(err, &refusal) {
		t.Fatalf("certified P=1: %v", err)
	}

}

func change(t *testing.T, doc []byte, d forms.Design) []byte {
	t.Helper()
	tail, err := forms.Change(bytes.NewReader(doc), int64(len(doc)), d)
	if err != nil {
		t.Fatal(err)
	}
	return append(bytes.Clone(doc), tail...)
}

func TestDesign(t *testing.T) {
	for _, base := range [][]byte{testutil.BlankPDF(), testutil.RotatedPDF(90), testutil.FormFieldsPDF()} {
		doc := change(t, base, forms.Design{Add: []forms.NewField{
			{Kind: forms.KindText, Name: "First", Page: 1, Rect: [4]float64{72, 300, 272, 320}, Required: true},
			{Kind: forms.KindText, Name: "Story", Page: 1, Rect: [4]float64{72, 200, 272, 280}, Multiline: true},
			{Kind: forms.KindCheckbox, Name: "Ok", Page: 1, Rect: [4]float64{72, 170, 86, 184}},
			{Kind: forms.KindRadio, Name: "Pick", Export: "Red", Page: 1, Rect: [4]float64{72, 140, 86, 154}},
			{Kind: forms.KindRadio, Name: "Pick", Export: "Blue", Page: 1, Rect: [4]float64{100, 140, 114, 154}},
			{Kind: forms.KindCombo, Name: "City", Options: []string{"Iași", "Cluj"}, Page: 1, Rect: [4]float64{300, 300, 420, 320}},
			{Kind: forms.KindList, Name: "Size2", Options: []string{"S", "M"}, Page: 1, Rect: [4]float64{300, 200, 420, 280}},
		}})
		f := list(t, doc)
		if !f["First"].Required || !f["Story"].Multiline || f["Ok"].Kind != forms.KindCheckbox || f["City"].Kind != forms.KindCombo || f["Size2"].Kind != forms.KindList {
			t.Fatalf("fields %+v", f)
		}
		if p := f["Pick"]; p.Kind != forms.KindRadio || len(p.Widgets) != 2 || p.Widgets[1].On != "Blue" {
			t.Fatalf("Pick %+v", p)
		}
		doc = fill(t, doc, map[string]string{"First": "Ana", "Story": "Once", "Ok": "Yes", "Pick": "Blue", "City": "Iași", "Size2": "M"})
		if g := list(t, doc); g["Pick"].Value != "Blue" || g["City"].Value != "Iași" {
			t.Fatalf("filled %+v", g)
		}
		// A later design adds a button to the group the document has now.
		doc = change(t, doc, forms.Design{Add: []forms.NewField{{Kind: forms.KindRadio, Name: "Pick", Export: "Green", Page: 1, Rect: [4]float64{128, 140, 142, 154}}}})
		if p := list(t, doc)["Pick"]; len(p.Widgets) != 3 || p.Widgets[2].On != "Green" || p.Value != "Blue" {
			t.Fatalf("joined Pick %+v", p)
		}
		if _, err := forms.Change(bytes.NewReader(doc), int64(len(doc)), forms.Design{Add: []forms.NewField{{Kind: forms.KindRadio, Name: "Pick", Export: "Red", Page: 1, Rect: [4]float64{150, 140, 164, 154}}}}); err == nil {
			t.Fatal("a second Red button accepted")
		}
		doc = fill(t, doc, map[string]string{"Pick": "Green"})
		if g := list(t, doc); g["Pick"].Value != "Green" {
			t.Fatalf("Pick %q", g["Pick"].Value)
		}
		doc = change(t, doc, forms.Design{Remove: []string{"Pick", "First"}})
		g := list(t, doc)
		if _, ok := g["Pick"]; ok {
			t.Fatal("Pick not removed")
		}
		if _, ok := g["First"]; ok {
			t.Fatal("First not removed")
		}
		if len(g) != len(f)-2 {
			t.Fatalf("%d fields left of %d", len(g), len(f))
		}
	}

	doc := testutil.FormFieldsPDF()
	for _, d := range []forms.Design{
		{Add: []forms.NewField{{Kind: forms.KindText, Name: "Name", Page: 1, Rect: [4]float64{0, 0, 50, 20}}}},
		{Add: []forms.NewField{{Kind: forms.KindText, Name: "a.b", Page: 1, Rect: [4]float64{0, 0, 50, 20}}}},
		{Add: []forms.NewField{{Kind: forms.KindText, Name: "New", Page: 2, Rect: [4]float64{0, 0, 50, 20}}}},
		{Remove: []string{"Missing"}},
	} {
		if _, err := forms.Change(bytes.NewReader(doc), int64(len(doc)), d); err == nil {
			t.Fatalf("%+v accepted", d)
		}
	}
	p := testutil.NewPKI(t)
	signed := p.Sign(t, doc, testutil.SignOptions{Invisible: true})
	if _, err := forms.Change(bytes.NewReader(signed), int64(len(signed)), forms.Design{Remove: []string{"Name"}}); !errors.Is(err, forms.ErrSignedDesign) {
		t.Fatalf("signed: %v", err)
	}
}
