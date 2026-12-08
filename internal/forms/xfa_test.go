package forms_test

import (
	"bytes"
	"errors"
	"strings"
	"testing"

	"github.com/Refulgo/esign-app/internal/forms"
	"github.com/Refulgo/esign-app/internal/pdfsig"
	"github.com/Refulgo/esign-app/internal/testutil"
	"github.com/Refulgo/esign-app/internal/xfa"
	"github.com/digitorus/pdf"
)

func datasets(t *testing.T, doc []byte) string {
	t.Helper()
	rdr, err := pdf.NewReader(bytes.NewReader(doc), int64(len(doc)))
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range xfa.Streams(rdr.Trailer().Key("Root").Key("AcroForm").Key("XFA")) {
		if s.Name == "datasets" {
			return string(xfa.ReadStream(s.Stream))
		}
	}
	return ""
}

// A dynamic XFA form's fields are its template's, placed where the form
// draws them; filling them in writes the data, from which it is drawn.
func TestFillDynamicXFA(t *testing.T) {
	doc := testutil.XFAFormPDF()
	fs := list(t, doc)
	name, choice, number := fs["form1[0].body[0].User[0].NAME[0]"], fs["form1[0].body[0].User[0].CHOICE[0]"], fs["form1[0].body[0].CA[0].NUMBER[0]"]
	if name.Kind != forms.KindText || name.Value != "Ion Popescu" || !name.ReadOnly || name.Label != "Name:" {
		t.Errorf("NAME %+v", name)
	}
	if choice.Kind != forms.KindRadio || choice.Value != "1" || len(choice.Widgets) != 2 || choice.Widgets[1].On != "2" || choice.Widgets[0].Page != 1 {
		t.Errorf("CHOICE %+v", choice)
	}
	if number.Kind != forms.KindText || number.Value != "" || number.ReadOnly || len(number.Widgets) != 1 || number.Widgets[0].Page != 1 {
		t.Errorf("NUMBER %+v", number)
	}
	if len(fs) != 3 {
		t.Errorf("fields %v (signatures are not filled in)", fs)
	}
	// NUMBER's caption takes 80 mm of its 190 mm from 0.25 in.
	if r := number.Widgets[0].Rect; r[0] < 244 || r[0] > 246 || r[2] < 556 || r[2] > 557 {
		t.Errorf("NUMBER at %v", r)
	}

	filled := fill(t, doc, map[string]string{number.Name: "RO-123", choice.Name: "2"})
	data := datasets(t, filled)
	if !strings.Contains(data, "<CHOICE>2</CHOICE>") || !strings.Contains(data, "<NUMBER>RO-123</NUMBER>") || !strings.Contains(data, "<NAME>Ion Popescu</NAME>") {
		t.Errorf("datasets %s", data)
	}
	fs = list(t, filled)
	if fs[number.Name].Value != "RO-123" || fs[choice.Name].Value != "2" {
		t.Errorf("after filling: %+v %+v", fs[number.Name], fs[choice.Name])
	}
	// The form is drawn with the new values.
	_, drawn, err := xfa.DisplayCopy(bytes.NewReader(filled), int64(len(filled)))
	if err != nil || drawn == nil {
		t.Fatalf("display copy: %v", err)
	}
	if shown := testutil.PageText(t, append(bytes.Clone(filled), drawn...)); !strings.Contains(shown, "RO-123") {
		t.Errorf("the page shows %q", shown)
	}
	// Nothing changes: nothing written.
	if tail, err := forms.Apply(bytes.NewReader(filled), int64(len(filled)), map[string]string{number.Name: "RO-123"}); tail != nil || err != nil {
		t.Errorf("same value: %d bytes, %v", len(tail), err)
	}
	if _, err := forms.Apply(bytes.NewReader(doc), int64(len(doc)), map[string]string{name.Name: "Ana"}); err == nil {
		t.Error("a read-only field was filled in")
	}
	if _, err := forms.Apply(bytes.NewReader(doc), int64(len(doc)), map[string]string{choice.Name: "3"}); err == nil {
		t.Error("a state the group lacks was chosen")
	}
}

// Data the form lacks is created where the template binds it.
func TestFillXFACreatesData(t *testing.T) {
	doc := testutil.FillXFAData(t, testutil.XFAFormPDF(), `<xfa:datasets xmlns:xfa="http://www.xfa.org/schema/xfa-data/1.0/"><xfa:data><form1><body><User><NAME>Ana</NAME></User></body></form1></xfa:data></xfa:datasets>`)
	filled := fill(t, doc, map[string]string{"form1[0].body[0].CA[0].NUMBER[0]": "7"})
	if data := datasets(t, filled); !strings.Contains(data, "<CA><NUMBER>7</NUMBER></CA>") {
		t.Errorf("datasets %s", data)
	}
	if fs := list(t, filled); fs["form1[0].body[0].User[0].CHOICE[0]"].Value != forms.Off {
		t.Errorf("CHOICE %+v", fs["form1[0].body[0].User[0].CHOICE[0]"])
	}
}

// A signed XFA form is not filled in.
func TestFillSignedXFA(t *testing.T) {
	doc := testutil.XFAFormPDF()
	rdr, err := pdf.NewReader(bytes.NewReader(doc), int64(len(doc)))
	if err != nil {
		t.Fatal(err)
	}
	if err := forms.CanFill(rdr, nil); err != nil {
		t.Fatalf("unsigned: %v", err)
	}
	if err := forms.CanFill(rdr, []pdfsig.Field{{Name: "Signature1", Signed: true}}); !errors.Is(err, forms.ErrXFASigned) {
		t.Fatalf("signed: %v", err)
	}
}

// A static XFA form's AcroForm fields are filled in, their values also
// written into its data; one the data cannot hold is read-only.
func TestFillStaticXFA(t *testing.T) {
	doc := testutil.StaticXFAFormPDF()
	fs := list(t, doc)
	const nameF, agreeF, unboundF = "form1[0].#subform[0].Name[0]", "form1[0].#subform[0].Agree[0]", "form1[0].#subform[0].Unbound[0]"
	if fs[nameF].ReadOnly || fs[agreeF].ReadOnly || !fs[unboundF].ReadOnly {
		t.Fatalf("fields %+v", fs)
	}
	filled := fill(t, doc, map[string]string{nameF: "Maria", agreeF: "1"})
	if data := datasets(t, filled); !strings.Contains(data, "<Name>Maria</Name>") || !strings.Contains(data, "<Agree>1</Agree>") {
		t.Errorf("datasets %s", data)
	}
	if fs := list(t, filled); fs[nameF].Value != "Maria" || fs[agreeF].Value != "1" {
		t.Errorf("after filling: %+v", fs)
	}
	if _, err := forms.Apply(bytes.NewReader(doc), int64(len(doc)), map[string]string{unboundF: "x"}); err == nil {
		t.Error("a field without data was filled in")
	}
}

// A repeated section's instances are fields of their own, on the page the
// form flows them to, each filled into its own data record.
func TestFillXFAPages(t *testing.T) {
	doc := testutil.XFAPagesFormPDF(12)
	fs := list(t, doc)
	tenth := fs["form1[0].items[0].item[9].TEXT[0]"]
	if tenth.Value != "Item 10" || len(tenth.Widgets) != 1 || tenth.Widgets[0].Page != 2 || tenth.ReadOnly {
		t.Fatalf("item 10: %+v", tenth)
	}
	filled := fill(t, doc, map[string]string{tenth.Name: "Changed"})
	if data := datasets(t, filled); !strings.Contains(data, "<item><TEXT>Item 9</TEXT></item><item><TEXT>Changed</TEXT></item><item><TEXT>Item 11</TEXT></item>") {
		t.Errorf("datasets %s", data)
	}
	_, drawn, err := xfa.DisplayCopy(bytes.NewReader(filled), int64(len(filled)))
	if err != nil || drawn == nil {
		t.Fatalf("display copy: %v", err)
	}
	if text := testutil.PageTextOf(t, append(bytes.Clone(filled), drawn...), 2); !strings.Contains(text, "Changed") {
		t.Errorf("page 2 shows %q", text)
	}
}

// The state Acrobat saved in the form packet, and its checksum over the
// data as it was, go with a fill: Acrobat builds it again from the data.
func TestFillXFAClearsState(t *testing.T) {
	const state = `<form checksum="Sbh+MhZO0h1rwPZD8WKan9AFEbE=" xmlns="http://www.xfa.org/schema/xfa-form/2.8/"><subform name="form1"><instanceManager name="_body"/></subform></form>`
	doc := testutil.InsertXFAPacket(t, testutil.XFAFormPDF(), 3, "form", state)
	filled := fill(t, doc, map[string]string{"form1[0].body[0].CA[0].NUMBER[0]": "RO-1"})
	rdr, err := pdf.NewReader(bytes.NewReader(filled), int64(len(filled)))
	if err != nil {
		t.Fatal(err)
	}
	var form string
	for _, s := range xfa.Streams(rdr.Trailer().Key("Root").Key("AcroForm").Key("XFA")) {
		if s.Name == "form" {
			form = string(xfa.ReadStream(s.Stream))
		}
	}
	if form != `<form xmlns="http://www.xfa.org/schema/xfa-form/2.8/"/>` {
		t.Errorf("form packet %q", form)
	}
}
