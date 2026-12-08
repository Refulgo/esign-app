package sign_test

import (
	"bytes"
	"context"
	"errors"
	"math"
	"strings"
	"testing"

	"github.com/Refulgo/esign-app/internal/changes"
	"github.com/Refulgo/esign-app/internal/pdfsig"
	"github.com/Refulgo/esign-app/internal/revocation"
	"github.com/Refulgo/esign-app/internal/sign"
	"github.com/Refulgo/esign-app/internal/testutil"
	"github.com/Refulgo/esign-app/internal/validate"
	"github.com/Refulgo/esign-app/internal/xfa"
	"github.com/digitorus/pdf"
)

func readFields(t *testing.T, doc []byte) []pdfsig.Field {
	t.Helper()
	fields, err := pdfsig.Read(bytes.NewReader(doc), int64(len(doc)))
	if err != nil {
		t.Fatal(err)
	}
	return fields
}

func reader(t *testing.T, doc []byte) *pdf.Reader {
	t.Helper()
	rdr, err := pdf.NewReader(bytes.NewReader(doc), int64(len(doc)))
	if err != nil {
		t.Fatal(err)
	}
	return rdr
}

func pageText(rdr *pdf.Reader) string {
	var b strings.Builder
	for _, tx := range rdr.Page(1).Content().Text {
		b.WriteString(tx.S)
	}
	return b.String()
}

// An XFA form's signature fields are listed, empty, before anything is
// signed: the form lists none of them yet.
func TestXFAFieldsBeforeSigning(t *testing.T) {
	fields := readFields(t, testutil.XFAFormPDF())
	if len(fields) != 2 {
		t.Fatalf("%d fields", len(fields))
	}
	for i, want := range []struct{ name, label string }{{testutil.XFAUserField, "Semnătură utilizator"}, {testutil.XFACAField, "Semnătură Autoritate de Certificare"}} {
		f := fields[i]
		if f.Name != want.name || f.Label() != want.label || f.Signed || f.Listed() || f.Page != 1 || f.XFA == nil {
			t.Errorf("field %d: %s %q signed=%v listed=%v page %d", i, f.Name, f.Label(), f.Signed, f.Listed(), f.Page)
		}
	}
}

// Signing an XFA form's field writes what Acrobat writes: the form drawn
// as the page (no /NeedsRendering), the form's field tree with both
// signature fields, the XFA packets untouched.
func TestSignXFA(t *testing.T) {
	f := newFixture(t)
	doc := testutil.XFAFormPDF()
	before := xfa.Detect(readPDF(t, doc))
	signed, info := f.signWith(doc, func(r *sign.Request) { r.Field, r.Page = testutil.XFAUserField, 0 })
	if info.Field != testutil.XFAUserField {
		t.Fatalf("field %q", info.Field)
	}
	rdr := readPDF(t, signed)
	root := rdr.Trailer().Key("Root")
	if !root.Key("NeedsRendering").IsNull() || !root.Key("StructTreeRoot").IsNull() {
		t.Error("the catalog still asks viewers to render the form")
	}
	after := xfa.Detect(rdr)
	if after == nil || len(after.Packets) != len(before.Packets) {
		t.Fatal("the XFA form is gone")
	}
	for i := range before.Packets {
		if after.Packets[i] != before.Packets[i] {
			t.Errorf("packet %d changed: %v → %v", i, before.Packets[i], after.Packets[i])
		}
	}
	box := pdfsig.PageBox(rdr.Page(1).V)
	if math.Abs(box[2]-595.276) > 0.01 || math.Abs(box[3]-841.89) > 0.01 {
		t.Errorf("page box %v, want A4", box)
	}
	// (The text extractor drops spaces.)
	if text := pageText(rdr); !strings.Contains(text, "IonPopescu") || !strings.Contains(text, "CONFIRMATION") {
		t.Errorf("the page does not show the form: %q", text)
	}

	// The form's field tree, as Acrobat names it.
	top := root.Key("AcroForm").Key("Fields")
	if top.Len() != 1 || top.Index(0).Key("T").Text() != "form1[0]" {
		t.Fatalf("top-level fields: %d", top.Len())
	}
	fields := readFields(t, signed)
	if len(fields) != 2 {
		t.Fatalf("%d fields", len(fields))
	}
	user, ca := fields[0], fields[1]
	if user.Name != testutil.XFAUserField || !user.Signed || user.Page != 1 || user.XFA == nil {
		t.Errorf("user's field: %s signed=%v page %d", user.Name, user.Signed, user.Page)
	}
	if user.Widget.Key("TM").Text() != testutil.XFAUserField || user.Widget.Key("TU").Text() != "Semnătura digitală" || user.Widget.Key("F").Int64() != 132 {
		t.Errorf("user's widget: TM %q TU %q F %d", user.Widget.Key("TM").Text(), user.Widget.Key("TU").Text(), user.Widget.Key("F").Int64())
	}
	if ca.Name != testutil.XFACAField || ca.Signed || !ca.Listed() || ca.Page != 1 || ca.Widget.Key("F").Int64() != 4 {
		t.Errorf("authority's field: %s signed=%v listed=%v page %d", ca.Name, ca.Signed, ca.Listed(), ca.Page)
	}
	if user.Rect != before.SignatureFields()[0].Rect {
		t.Errorf("user's rect %v, want the form's %v", user.Rect, before.SignatureFields()[0].Rect)
	}

	sigs := f.validate(signed)
	if len(sigs) != 1 || sigs[0].Status != validate.Valid {
		t.Fatalf("signatures: %+v", sigs)
	}

	// The authority fills in its part and signs its field: the user's
	// signature allowed both.
	filled := testutil.FillXFAData(t, signed, testutil.XFADatasets("Ion Popescu", "2A 5C 77"))
	both, _ := f.signWith(filled, func(r *sign.Request) { r.Field, r.Page = testutil.XFACAField, 0 })
	sigs = f.validate(both)
	if len(sigs) != 2 {
		t.Fatalf("%d signatures", len(sigs))
	}
	for _, s := range sigs {
		if s.Status != validate.Valid {
			t.Errorf("%s: %s %+v", s.FieldName, s.Status, s.Changes)
		}
	}
	var kinds []string
	for _, c := range sigs[0].Changes {
		kinds = append(kinds, c.Kind)
	}
	if !strings.Contains(strings.Join(kinds, ","), changes.XFAData) {
		t.Errorf("the data change is not reported: %v", kinds)
	}
}

// Signing several documents puts the signature in the form's first empty
// signature field.
func TestSignXFAAuto(t *testing.T) {
	f := newFixture(t)
	_, info := f.signWith(testutil.XFAFormPDF(), func(r *sign.Request) {
		r.Page, r.Auto = 0, &sign.Placement{Corner: "bottom-right", Width: 200, Height: 60}
	})
	if info.Field != testutil.XFAUserField {
		t.Errorf("signed %q", info.Field)
	}
}

func TestSignXFARefusals(t *testing.T) {
	f := newFixture(t)
	doc := testutil.XFAFormPDF()
	for name, edit := range map[string]func(*sign.Request){
		"new field": func(r *sign.Request) {},
		"boxes": func(r *sign.Request) {
			r.Field, r.Page, r.Boxes = testutil.XFAUserField, 0, []sign.Box{{Page: 1, Rect: [4]float64{10, 10, 100, 50}}}
		},
		"initials": func(r *sign.Request) {
			r.Field, r.Page, r.Initials = testutil.XFAUserField, 0, &sign.Initials{Text: "IP"}
		},
		"certify": func(r *sign.Request) { r.Field, r.Page, r.Certify = testutil.XFAUserField, 0, 2 },
		"lock":    func(r *sign.Request) { r.Field, r.Page, r.Lock = testutil.XFAUserField, 0, true },
	} {
		req := sign.Request{Identity: f.identity(), Page: 1, Rect: [4]float64{72, 500, 292, 560}}
		edit(&req)
		_, _, err := sign.Sign(context.Background(), bytes.NewReader(doc), int64(len(doc)), req)
		var refusal *sign.Refusal
		if !errors.As(err, &refusal) {
			t.Errorf("%s: %v, want a refusal", name, err)
		}
	}
	_, _, err := sign.PrepareFields(bytes.NewReader(doc), int64(len(doc)), []sign.Box{{Page: 1, Rect: [4]float64{10, 10, 100, 50}}})
	var refusal *sign.Refusal
	if !errors.As(err, &refusal) {
		t.Errorf("boxes alone: %v, want a refusal", err)
	}
	if f.signer.n.Load() != 0 {
		t.Errorf("%d signing operations", f.signer.n.Load())
	}
}

// After a signature, the form's design must not change; written again
// with the same meaning (another tool's formatting), it has not changed.
func TestXFADesignChanges(t *testing.T) {
	f := newFixture(t)
	signed, _ := f.signWith(testutil.XFAFormPDF(), func(r *sign.Request) { r.Field, r.Page = testutil.XFAUserField, 0 })

	reformatted := strings.ReplaceAll(strings.ReplaceAll(testutil.XFATemplate, "\n", ""), "<?formServer defaultPDFRenderFormat acrobat9.1dynamic?>", "<?formServer defaultPDFRenderFormat acrobat9.1dynamic?>\n  ")
	sigs := f.validate(testutil.EditXFATemplate(t, signed, reformatted))
	if s := sigs[0]; s.Status != validate.Valid || len(s.Changes) != 0 {
		t.Errorf("reformatted template: %s %+v", s.Status, s.Changes)
	}

	changed := strings.Replace(testutil.XFATemplate, "Name:", "Surname:", 1)
	sigs = f.validate(testutil.EditXFATemplate(t, signed, changed))
	if s := sigs[0]; s.Status == validate.Valid || len(s.Changes) == 0 || s.Changes[0].Kind != changes.XFADesign {
		t.Errorf("changed template: %s %+v", s.Status, s.Changes)
	}
}

// An XFA form takes its validation data inside the signature, as a lock
// does, without being locked: Acrobat reports any later update of a signed
// XFA form as a change after signing. Nothing may be added afterwards.
func TestSignXFALTV(t *testing.T) {
	f := newFixture(t)
	id, responder := f.ltvSigner()
	doc := testutil.XFAFormPDF()
	req := sign.Request{Identity: id, Field: testutil.XFAUserField}
	tail, dss, _, ev, err := sign.SignLTV(context.Background(), f.store, &revocation.Fetcher{}, bytes.NewReader(doc), int64(len(doc)), req, func(string) {})
	if err != nil {
		t.Fatal(err)
	}
	if dss != nil || len(ev.Missing) != 0 || len(ev.OCSPs) != 1 {
		t.Fatalf("DSS %d bytes, missing %v, %d OCSP", len(dss), ev.Missing, len(ev.OCSPs))
	}
	signed := append(bytes.Clone(doc), tail...)
	responder.Close() // validated offline
	s := f.validate(signed)[0]
	if s.Status != validate.Valid || !s.LTV || len(s.Changes) != 0 {
		t.Fatalf("status %s, LTV %v, changes %+v", s.Status, s.LTV, s.Changes)
	}
	if r := s.Chain[len(s.Chain)-1].Revocation; r == nil || r.Evidence.Source != revocation.SourceCMS {
		t.Fatalf("leaf revocation: %+v", r)
	}
	// Not locked: the next signer can still fill in and sign.
	filled := testutil.FillXFAData(t, signed, testutil.XFADatasets("Ion Popescu", "2A 5C 77"))
	both, _ := f.signWith(filled, func(r *sign.Request) { r.Field, r.Page = testutil.XFACAField, 0 })
	for _, s := range f.validate(both) {
		if s.Status != validate.Valid {
			t.Errorf("%s: %s", s.FieldName, s.Status)
		}
	}
	// A DSS added afterwards shows as a change after signing, as in Acrobat.
	fields := readFields(t, signed)
	later, err := sign.AppendDSS(bytes.NewReader(signed), int64(len(signed)), sign.VRIEntry{Contents: []byte(fields[0].Value.Key("Contents").RawString()), Evidence: ev})
	if err != nil {
		t.Fatal(err)
	}
	if s := f.validate(append(bytes.Clone(signed), later...))[0]; s.Status == validate.Valid {
		t.Errorf("DSS after an XFA signature: %s %+v", s.Status, s.Changes)
	}
	// Validation data added afterwards is refused.
	if _, _, err := sign.AddValidationData(context.Background(), f.store, &revocation.Fetcher{}, bytes.NewReader(signed), int64(len(signed))); !errors.Is(err, sign.ErrXFAUpdate) {
		t.Errorf("validation data after signing: %v", err)
	}
}

// A form that cannot be drawn is not signed: its page shows only the
// placeholder, so the signer has not seen it.
func TestSignXFAUnsupported(t *testing.T) {
	f := newFixture(t)
	doc := testutil.XFAFormPDFWith(strings.Replace(testutil.XFATemplate, `<subform h="284.3mm" name="body"`, `<subform h="284.3mm" layout="table" name="body"`, 1), "")
	_, _, err := sign.Sign(context.Background(), bytes.NewReader(doc), int64(len(doc)), sign.Request{Identity: f.identity(), Field: testutil.XFAUserField})
	var refusal *sign.Refusal
	if !errors.As(err, &refusal) || f.signer.n.Load() != 0 {
		t.Fatalf("%v (%d signing operations), want a refusal", err, f.signer.n.Load())
	}
}

// A form whose config, not its template, says it is dynamic stays one
// once signed (signing drops /NeedsRendering): nothing may follow.
func TestXFADynamicByConfig(t *testing.T) {
	f := newFixture(t)
	template := strings.Replace(testutil.XFATemplate, "<?formServer defaultPDFRenderFormat acrobat9.1dynamic?>", "", 1)
	signed, _ := f.signWith(testutil.XFAFormPDFWith(template, testutil.XFADynamicConfig), func(r *sign.Request) { r.Field, r.Page = testutil.XFAUserField, 0 })
	if fields := readFields(t, signed); len(fields) != 2 || fields[0].XFA == nil {
		t.Fatalf("fields after signing: %+v", fields)
	}
	if _, _, err := sign.AddValidationData(context.Background(), f.store, &revocation.Fetcher{}, bytes.NewReader(signed), int64(len(signed))); !errors.Is(err, sign.ErrXFAUpdate) {
		t.Fatalf("validation data after signing: %v", err)
	}
}

// The /XFA array is read in order: packets added, repeated or reordered
// change the design, and a data packet holds only data.
func TestXFAPacketChanges(t *testing.T) {
	f := newFixture(t)
	signed, _ := f.signWith(testutil.XFAFormPDF(), func(r *sign.Request) { r.Field, r.Page = testutil.XFAUserField, 0 })
	changed := strings.Replace(testutil.XFATemplate, "Name:", "Surname:", 1)
	for name, tc := range map[string]struct {
		doc  []byte
		kind string
	}{
		"template repeated":      {testutil.InsertXFAPacket(t, signed, 1, "template", changed), changes.XFADesign},
		"template in preamble":   {testutil.ReplaceXFAPacket(t, signed, "preamble", `<xdp:xdp xmlns:xdp="http://ns.adobe.com/xdp/">`+changed), changes.XFADesign},
		"template in datasets":   {testutil.ReplaceXFAPacket(t, signed, "datasets", testutil.XFADatasets("Ion Popescu", "")+changed), changes.XFADesign},
		"preamble written again": {testutil.ReplaceXFAPacket(t, signed, "preamble", "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<xdp:xdp xmlns:xdp=\"http://ns.adobe.com/xdp/\" uuid=\"1\">"), changes.XFAData},
	} {
		s := f.validate(tc.doc)[0]
		if len(s.Changes) != 1 || s.Changes[0].Kind != tc.kind || (tc.kind == changes.XFADesign) == (s.Status == validate.Valid) {
			t.Errorf("%s: %s %+v", name, s.Status, s.Changes)
		}
	}
}

// A form flowing over several pages is drawn on as many: its placeholder
// page becomes the first, the others join the page tree, and a signature
// field on a page the form adds is signed there.
func TestSignXFAPages(t *testing.T) {
	f := newFixture(t)
	doc := testutil.XFAPagesFormPDF(12)
	fields := readFields(t, doc)
	if len(fields) != 1 || fields[0].Page != 3 {
		t.Fatalf("fields before signing: %+v", fields)
	}
	signed, _ := f.signWith(doc, func(r *sign.Request) { r.Field, r.Page = testutil.XFAPagesSignField, 0 })
	rdr := readPDF(t, signed)
	if n := rdr.NumPage(); n != 3 || rdr.Trailer().Key("Root").Key("Pages").Key("Count").Int64() != 3 {
		t.Fatalf("%d pages", n)
	}
	fields = readFields(t, signed)
	if len(fields) != 1 || !fields[0].Signed || fields[0].Page != 3 {
		t.Fatalf("fields after signing: %+v", fields)
	}
	if annots := rdr.Page(3).V.Key("Annots"); annots.Len() != 1 || annots.Index(0).GetPtr() != fields[0].Widget.GetPtr() {
		t.Errorf("page 3 annotations: %v", annots)
	}
	if p := rdr.Page(3).V.Key("Parent"); p.GetPtr() != rdr.Trailer().Key("Root").Key("Pages").GetPtr() {
		t.Error("page 3 is not in the page tree")
	}
	if sigs := f.validate(signed); len(sigs) != 1 || sigs[0].Status != validate.Valid {
		t.Fatalf("signatures %+v", sigs)
	}
}
