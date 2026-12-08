package services

import (
	"bytes"
	"testing"

	"github.com/Refulgo/esign-app/internal/forms"
	"github.com/Refulgo/esign-app/internal/pdfsig"
	"github.com/Refulgo/esign-app/internal/testutil"
)

// Fills made one after the other become one update, and undoing them all
// returns the document to its file.
func TestFillMakesOneUpdate(t *testing.T) {
	e := newEnv(t)
	s := &FormService{Docs: e.reg, Documents: &DocumentService{Docs: e.reg, State: e.state, Validation: e.v}}
	m := e.open(t, testutil.FormFieldsPDF(), false)

	revisions := func() int {
		data, _, err := e.reg.BytesAt(m.ID)
		if err != nil {
			t.Fatal(err)
		}
		return len(pdfsig.Revisions(bytes.NewReader(data), int64(len(data)), 0))
	}
	value := func(name string) string {
		fs, err := s.Fields(m.ID)
		if err != nil {
			t.Fatal(err)
		}
		for _, f := range fs {
			if f.Name == name {
				return f.Value
			}
		}
		t.Fatalf("no field %s", name)
		return ""
	}

	before := revisions()
	for _, v := range []map[string]string{{"Name": "Ana"}, {"Agree": "Yes"}, {"Name": "Ana Pop"}} {
		if err := s.Fill(m.ID, v); err != nil {
			t.Fatal(err)
		}
	}
	if n := revisions(); n != before+1 {
		t.Fatalf("%d revisions after three fills, %d before", n, before)
	}
	if value("Name") != "Ana Pop" || value("Agree") != "Yes" {
		t.Fatalf("values %q %q", value("Name"), value("Agree"))
	}

	if err := s.Fill(m.ID, map[string]string{"Name": "", "Agree": forms.Off}); err != nil {
		t.Fatal(err)
	}
	if e.reg.Edit(m.ID) != nil {
		t.Fatal("undoing every fill left an unsaved state")
	}
}

// Fields added and filled in stay two updates; removing a field added
// since leaves no trace of it.
func TestChangeForm(t *testing.T) {
	e := newEnv(t)
	s := &FormService{Docs: e.reg, Documents: &DocumentService{Docs: e.reg, State: e.state, Validation: e.v}}
	m := e.open(t, testutil.BlankPDF(), false)
	field := func(name string) forms.NewField {
		return forms.NewField{Kind: forms.KindText, Name: name, Page: 1, Rect: [4]float64{72, 600, 272, 620}}
	}
	for _, step := range []func() error{
		func() error { return s.Change(m.ID, forms.Design{Add: []forms.NewField{field("A")}}) },
		func() error { return s.Fill(m.ID, map[string]string{"A": "one"}) },
		func() error { return s.Change(m.ID, forms.Design{Add: []forms.NewField{field("B")}}) },
		func() error { return s.Fill(m.ID, map[string]string{"B": "two"}) },
	} {
		if err := step(); err != nil {
			t.Fatal(err)
		}
	}
	data, _, _ := e.reg.BytesAt(m.ID)
	if n := len(pdfsig.Revisions(bytes.NewReader(data), int64(len(data)), 0)); n != 3 {
		t.Fatalf("%d revisions", n)
	}
	fs, _ := s.Fields(m.ID)
	if len(fs) != 2 || fs[0].Value != "one" || fs[1].Value != "two" {
		t.Fatalf("fields %+v", fs)
	}
	for _, name := range []string{"A", "B"} {
		if err := s.Change(m.ID, forms.Design{Remove: []string{name}}); err != nil {
			t.Fatal(err)
		}
	}
	if e.reg.Edit(m.ID) != nil {
		t.Fatal("removing the new fields left an unsaved state")
	}
}
