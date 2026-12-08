package sign_test

import (
	"bytes"
	"context"
	"errors"
	"io"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/Refulgo/esign-app/internal/pdfsig"
	"github.com/Refulgo/esign-app/internal/pdfwrite"
	"github.com/Refulgo/esign-app/internal/revocation"
	"github.com/Refulgo/esign-app/internal/sign"
	"github.com/Refulgo/esign-app/internal/testutil"
	"github.com/Refulgo/esign-app/internal/validate"
	"github.com/digitorus/pdf"
)

func fieldsByName(t *testing.T, doc []byte) map[string]pdfsig.Field {
	t.Helper()
	fields, err := pdfsig.Read(bytes.NewReader(doc), int64(len(doc)))
	if err != nil {
		t.Fatal(err)
	}
	out := map[string]pdfsig.Field{}
	for _, f := range fields {
		out[f.Name] = f
	}
	return out
}

func prepare(t *testing.T, doc []byte, boxes ...sign.Box) []byte {
	t.Helper()
	tail, _, err := sign.PrepareFields(bytes.NewReader(doc), int64(len(doc)), boxes)
	if err != nil {
		t.Fatal(err)
	}
	return append(bytes.Clone(doc), tail...)
}

// The fields filled in when a signer signs are locked for the next ones,
// who can still fill in the others, sign their boxes and add validation
// data.
func TestLockFilledFields(t *testing.T) {
	f := newFixture(t)
	doc := testutil.FillField(t, testutil.FormFieldsPDF(), "Name", "Ana")
	signed, _ := f.signWith(doc, func(r *sign.Request) {
		r.LockFields = []string{"Name"}
		r.Boxes = []sign.Box{{Page: 1, Rect: [4]float64{320, 100, 540, 160}, Name: "Next"}}
	})
	if l := fieldsByName(t, signed)["Signature1"].Lock; l == nil || l.Action != "Include" || !slices.Equal(l.Fields, []string{"Name"}) || l.P != 0 {
		t.Fatalf("lock: %+v", l)
	}
	if s := f.validate(signed); s[0].Status != validate.Valid {
		t.Fatalf("signed: %s", s[0].Status)
	}
	if s := f.validate(testutil.FillField(t, signed, "Name", "Other")); s[0].Status != validate.Invalid {
		t.Fatalf("locked field changed: %s", s[0].Status)
	}
	notes := testutil.FillField(t, signed, "Notes", "Fine")
	if s := f.validate(notes); s[0].Status != validate.Valid {
		t.Fatalf("other field filled: %s", s[0].Status)
	}
	next, _ := f.sign(notes, "Next", nil)
	withDSS := testutil.AddDSS(t, next, [][]byte{{1}}, nil, nil)
	if s := f.validate(withDSS); s[0].Status != validate.Valid || s[1].Status != validate.Valid {
		t.Fatalf("next signer: %s, %s", s[0].Status, s[1].Status)
	}
}

// A box's lock is written on its empty field, and signing it writes the
// same lock as the signature's, with the fields its signer filled in.
func TestBoxLock(t *testing.T) {
	f := newFixture(t)
	doc := prepare(t, testutil.FormFieldsPDF(),
		sign.Box{Page: 1, Rect: [4]float64{72, 100, 292, 160}, Name: "A", Lock: &sign.BoxLock{Action: sign.LockInclude, Fields: []string{"Name"}}},
		sign.Box{Page: 1, Rect: [4]float64{320, 100, 540, 160}, Name: "B", Lock: &sign.BoxLock{Action: sign.LockOthers}},
	)
	fields := fieldsByName(t, doc)
	if l := fields["A"].FieldLock; l == nil || l.Action != "Include" || !slices.Equal(l.Fields, []string{"Name"}) {
		t.Fatalf("A's lock: %+v", l)
	}
	if l := fields["B"].FieldLock; l == nil || l.Action != "Exclude" || !slices.Equal(l.Fields, []string{"A"}) {
		t.Fatalf("B's lock: %+v", l)
	}

	a, _ := f.signWith(doc, func(r *sign.Request) { r.Field, r.LockFields = "A", []string{"Notes"} })
	if l := fieldsByName(t, a)["A"].Lock; l == nil || l.Action != "Include" || !slices.Equal(l.Fields, []string{"Name", "Notes"}) {
		t.Fatalf("A's signature lock: %+v", l)
	}
	if s := f.validate(testutil.FillField(t, a, "Notes", "x")); s[0].Status != validate.Invalid {
		t.Fatalf("A's locked field: %s", s[0].Status)
	}
	// B can still sign: other signature fields are not locked by it.
	b, _ := f.sign(testutil.FillField(t, a, "Code", "123"), "B", nil)
	if l := fieldsByName(t, b)["B"].Lock; l == nil || l.Action != "Exclude" || !slices.Equal(l.Fields, []string{"A"}) {
		t.Fatalf("B's signature lock: %+v", l)
	}
	s := f.validate(b)
	if s[0].Status != validate.Valid || s[1].Status != validate.Valid {
		t.Fatalf("both signed: %s, %s", s[0].Status, s[1].Status)
	}
	if s := f.validate(testutil.FillField(t, b, "Country", "Romania")); s[1].Status != validate.Invalid {
		t.Fatalf("B's lock: %s", s[1].Status)
	}

	var refusal *sign.Refusal
	if _, _, err := sign.PrepareFields(bytes.NewReader(doc), int64(len(doc)), []sign.Box{{Page: 1, Rect: [4]float64{72, 300, 292, 360}, Lock: &sign.BoxLock{Action: sign.LockInclude}}}); !errors.As(err, &refusal) {
		t.Fatalf("an empty lock: %v", err)
	}
}

// Initials boxes prepared for another signer are empty widgets of their
// field, filled with the signer's initials when they sign it.
func TestBoxInitials(t *testing.T) {
	f := newFixture(t)
	drawn := pdfsig.PageRect{Page: 3, Rect: [4]float64{100, 100, 172, 136}}
	doc := prepare(t, testutil.PagesPDF(false, 0, 90, 0),
		sign.Box{Page: 1, Rect: [4]float64{72, 100, 292, 160}, Name: "A", Initials: &sign.BoxInitials{Corner: "bottom-right", Boxes: []pdfsig.PageRect{drawn}}},
		sign.Box{Page: 1, Rect: [4]float64{320, 100, 540, 160}, Name: "B", Initials: &sign.BoxInitials{Corner: "bottom-right"}},
	)
	fields := fieldsByName(t, doc)
	a, b := fields["A"], fields["B"]
	if a.Signed || len(a.Extra) != 2 || a.Extra[0].Page != 2 || a.Extra[1] != drawn {
		t.Fatalf("A's initials: %+v", a.Extra)
	}
	// Beside A's where A's are in the corner (page 2), in it elsewhere.
	if len(b.Extra) != 2 || b.Extra[0].Page != 2 || b.Extra[0].Rect == a.Extra[0].Rect || b.Extra[1] != (pdfsig.PageRect{Page: 3, Rect: [4]float64{487, 36, 559, 72}}) {
		t.Fatalf("B's initials: %+v", b.Extra)
	}
	for _, p := range a.Prepared {
		w := p.Dict
		if w.Key("F").Int64() != 4 || !strings.Contains(stream(t, w), "(Initials)") {
			t.Fatalf("empty initials box: %v", w)
		}
	}

	// Signing A fills them, without new initials on their pages.
	signed, _ := f.signWith(doc, func(r *sign.Request) { r.Field, r.Initials = "A", &sign.Initials{} })
	a = fieldsByName(t, signed)["A"]
	if len(a.Extra) != 2 {
		t.Fatalf("A's initials after signing: %+v", a.Extra)
	}
	for _, p := range a.Prepared {
		w := p.Dict
		if w.Key("F").Int64() != 132 || !strings.Contains(stream(t, w), "(T.S.)") {
			t.Fatalf("filled initials: %v", w)
		}
	}
	s := f.validate(signed)
	if s[0].Status != validate.Valid || len(s[0].Initials) != 2 {
		t.Fatalf("A: %s %+v %+v", s[0].Status, s[0].Initials, s[0].Changes)
	}

	// B, signed without asking for initials, still gets them.
	both, _ := f.sign(signed, "B", nil)
	for _, p := range fieldsByName(t, both)["B"].Prepared {
		w := p.Dict
		if !strings.Contains(stream(t, w), "(T.S.)") {
			t.Fatal("B's initials not filled")
		}
	}
	if s := f.validate(both); s[0].Status != validate.Valid || s[1].Status != validate.Valid {
		t.Fatalf("both: %s %s", s[0].Status, s[1].Status)
	}
}

// stream is the content of a widget's appearance.
func stream(t *testing.T, w pdf.Value) string {
	t.Helper()
	rc := w.Key("AP").Key("N").Reader()
	defer rc.Close()
	b, err := io.ReadAll(rc)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// Initials boxes prepared for another signer are a field of their own, not
// widgets of the box (which Acrobat would draw the signature in); signing
// the box in Refulgo eSign fills them and locks them.
func TestBoxInitialsField(t *testing.T) {
	f := newFixture(t)
	doc := prepare(t, testutil.PagesPDF(false, 0, 0), sign.Box{Page: 1, Rect: [4]float64{72, 100, 292, 160}, Name: "A", Initials: &sign.BoxInitials{Corner: "bottom-right"}})
	a := fieldsByName(t, doc)["A"]
	if !a.Dict.Key("Kids").IsNull() || a.Initials != "A initials" || len(a.Prepared) != 1 {
		t.Fatalf("box: kids %v, initials %q, prepared %+v", a.Dict.Key("Kids"), a.Initials, a.Prepared)
	}
	signed, _ := f.sign(doc, "A", nil)
	a = fieldsByName(t, signed)["A"]
	if a.Lock == nil || !a.Lock.Locks("A initials") || len(a.Extra) != 1 {
		t.Fatalf("signed box: lock %+v, initials %+v", a.Lock, a.Extra)
	}
	if s := f.validate(signed); s[0].Status != validate.Valid {
		t.Fatalf("signed: %s %+v", s[0].Status, s[0].Changes)
	}
}

// Corner initials added later move beside the initials already in the
// corner, whoever placed them.
func TestCornerInitialsAcrossSignatures(t *testing.T) {
	f := newFixture(t)
	first, _ := f.signWith(testutil.PagesPDF(false, 0, 0), func(r *sign.Request) {
		r.Initials = &sign.Initials{}
		r.Boxes = []sign.Box{{Page: 1, Rect: [4]float64{72, 300, 292, 360}, Name: "B"}}
	})
	second, _ := f.signWith(first, func(r *sign.Request) {
		r.Field = "B"
		r.Boxes = []sign.Box{{Page: 1, Rect: [4]float64{320, 300, 540, 360}, Name: "C", Initials: &sign.BoxInitials{Corner: "bottom-right"}}}
	})
	fields := fieldsByName(t, second)
	own, theirs := fields["Signature1"].Extra, fields["C"].Prepared
	if len(own) != 1 || len(theirs) != 1 || own[0].Page != 2 || theirs[0].Page != 2 {
		t.Fatalf("initials: %+v, %+v", own, theirs)
	}
	if o, c := own[0].Rect, theirs[0].Rect; c[0] < o[2] && o[0] < c[2] {
		t.Fatalf("over each other: %v and %v", o, c)
	}
}

// Boxes added after a box locking every field but the signature fields
// are excepted from its lock, so their signers can still sign.
func TestLockOthersExceptsLaterBoxes(t *testing.T) {
	f := newFixture(t)
	doc := prepare(t, testutil.FormFieldsPDF(), sign.Box{Page: 1, Rect: [4]float64{72, 100, 292, 160}, Name: "B", Lock: &sign.BoxLock{Action: sign.LockOthers}})
	doc = prepare(t, doc, sign.Box{Page: 1, Rect: [4]float64{320, 100, 540, 160}, Name: "C"})
	if l := fieldsByName(t, doc)["B"].FieldLock; l == nil || l.Action != "Exclude" || !slices.Contains(l.Fields, "C") {
		t.Fatalf("B's lock: %+v", l)
	}
	// Signing B and adding D with it: D is excepted from B's lock too.
	b, _ := f.signWith(doc, func(r *sign.Request) {
		r.Field = "B"
		r.Boxes = []sign.Box{{Page: 1, Rect: [4]float64{72, 300, 292, 360}, Name: "D"}}
	})
	if l := fieldsByName(t, b)["B"].Lock; l == nil || !slices.Contains(l.Fields, "C") || !slices.Contains(l.Fields, "D") {
		t.Fatalf("B's signature lock: %+v", l)
	}
	c, _ := f.sign(b, "C", nil)
	d, _ := f.sign(c, "D", nil)
	for _, s := range f.validate(d) {
		if s.Status != validate.Valid {
			t.Fatalf("%s: %s %+v", s.FieldName, s.Status, s.Changes)
		}
	}
}

// A box added after a signature, on a document with a box locking all
// other fields, leaves that signature valid: B's lock is rewritten as a
// new object, a change to an empty signature field.
func TestLockOthersBoxAfterSignature(t *testing.T) {
	f := newFixture(t)
	signed, _ := f.signWith(testutil.FormFieldsPDF(), func(r *sign.Request) {
		r.Boxes = []sign.Box{{Page: 1, Rect: [4]float64{72, 100, 292, 160}, Name: "B", Lock: &sign.BoxLock{Action: sign.LockOthers}}}
	})
	doc := prepare(t, signed, sign.Box{Page: 1, Rect: [4]float64{320, 100, 540, 160}, Name: "C"})
	if l := fieldsByName(t, doc)["B"].FieldLock; l == nil || !slices.Contains(l.Fields, "C") {
		t.Fatalf("B's lock: %+v", l)
	}
	if s := f.validate(doc)[0]; s.Status != validate.Valid {
		t.Fatalf("%s after a box: %s %+v", s.FieldName, s.Status, s.Changes)
	}
	// Written the other way, B's lock object redefined in place: a change
	// to an empty signature field too.
	inPlace := appendUpdate(t, signed, func(u *pdfwrite.Update) {
		lk := fieldsByName(t, signed)["B"].Dict.Key("Lock")
		if lk.GetPtr().GetID() == 0 {
			t.Fatal("B's lock is not an object of its own")
		}
		u.Set(lk.GetPtr(), "<< /Type /SigFieldLock /Action /Exclude /Fields [(Signature1) (B) (C)] >>")
	})
	if s := f.validate(inPlace)[0]; s.Status != validate.Valid {
		t.Fatalf("%s after B's lock rewritten: %s %+v", s.FieldName, s.Status, s.Changes)
	}
}

// Signing several documents into an empty field whose own lock allows no
// later change puts the validation data in the signature.
func TestAutoPreparedFinalLock(t *testing.T) {
	f := newFixture(t)
	doc := prepare(t, testutil.BlankPDF(), sign.Box{Page: 1, Rect: [4]float64{72, 100, 292, 160}, Name: "Final"})
	doc = appendUpdate(t, doc, func(u *pdfwrite.Update) {
		fd := fieldsByName(t, doc)["Final"].Dict
		body, err := pdfwrite.SerializeWith(fd, map[string]string{"Lock": "<< /Type /SigFieldLock /Action /All /P 1 >>"})
		if err != nil {
			t.Fatal(err)
		}
		u.Set(fd.GetPtr(), body)
	})
	id, _ := f.ltvSigner()
	req := sign.Request{Identity: id, Auto: &sign.Placement{EmptyField: true}}
	tail, dss, _, ev, err := sign.SignLTV(context.Background(), f.store, &revocation.Fetcher{}, bytes.NewReader(doc), int64(len(doc)), req, func(string) {})
	if err != nil || dss != nil || len(ev.OCSPs) != 1 {
		t.Fatalf("err %v, DSS %d bytes, %d OCSP", err, len(dss), len(ev.OCSPs))
	}
	signed := append(bytes.Clone(doc), tail...)
	if l := fieldsByName(t, signed)["Final"].Lock; l == nil || l.P != 1 {
		t.Fatalf("lock: %+v", l)
	}
}

// The fields a signature locks are marked read-only with it, so viewers
// refuse editing them; on a certified document allowing form filling too.
func TestLockedFieldsReadOnly(t *testing.T) {
	f := newFixture(t)
	doc := prepare(t, testutil.FormFieldsPDF(), sign.Box{Page: 1, Rect: [4]float64{320, 100, 540, 160}, Name: "B"})
	certified := f.p.Sign(t, doc, testutil.SignOptions{Certify: 2, Invisible: true})
	filled := testutil.FillField(t, certified, "Name", "Ana")
	signed, _ := f.signWith(filled, func(r *sign.Request) { r.Field, r.Page, r.LockFields = "B", 0, []string{"Name"} })
	rdr := readPDF(t, signed)
	all := rdr.Trailer().Key("Root").Key("AcroForm").Key("Fields")
	for i := 0; i < all.Len(); i++ {
		fd := all.Index(i)
		ro := fd.Key("Ff").Int64()&1 != 0
		switch fd.Key("T").Text() {
		case "Name":
			if !ro {
				t.Fatal("Name not read-only")
			}
		case "Notes":
			if ro {
				t.Fatal("Notes read-only")
			}
		}
	}
	for _, s := range f.validate(signed) {
		if s.Status != validate.Valid {
			t.Fatalf("%s: %s %+v", s.FieldName, s.Status, s.Changes)
		}
	}
}

// Acrobat writes fields again without entries set to their default (/Ff
// 0, /Q 0): adding or dropping one changes nothing, even in a locked
// field.
func TestDefaultEntryDroppedIsNoChange(t *testing.T) {
	f := newFixture(t)
	doc := testutil.FillField(t, testutil.FormFieldsPDF(), "Name", "Ana")
	signed, _ := f.signWith(doc, func(r *sign.Request) { r.LockFields = []string{"Name"} })
	again := appendUpdate(t, signed, func(u *pdfwrite.Update) {
		all := u.Reader().Trailer().Key("Root").Key("AcroForm").Key("Fields")
		for i := 0; i < all.Len(); i++ {
			if fd := all.Index(i); fd.Key("T").Text() == "Name" {
				// Written again with an entry at its default: the same field.
				body, err := pdfwrite.SerializeWith(fd, map[string]string{"Q": "0"})
				if err != nil {
					t.Fatal(err)
				}
				u.Set(fd.GetPtr(), body)
			}
		}
	})
	if s := f.validate(again)[0]; s.Status != validate.Valid {
		t.Fatalf("%s %+v", s.Status, s.Changes)
	}
}

// Acrobat's "Lock document" marks every field read-only, signed ones
// included, as it signs: only a viewer setting, which changes no value.
func TestReadOnlyFlagIsNoChange(t *testing.T) {
	f := newFixture(t)
	doc := testutil.FillField(t, testutil.FormFieldsPDF(), "Name", "Ana")
	signed, _ := f.signWith(doc, func(r *sign.Request) { r.LockFields = []string{"Name"} })
	again := appendUpdate(t, signed, func(u *pdfwrite.Update) {
		all := u.Reader().Trailer().Key("Root").Key("AcroForm").Key("Fields")
		for i := 0; i < all.Len(); i++ {
			fd := all.Index(i)
			body, err := pdfwrite.SerializeWith(fd, map[string]string{"Ff": strconv.FormatInt(fd.Key("Ff").Int64()|1, 10)})
			if err != nil {
				t.Fatal(err)
			}
			u.Set(fd.GetPtr(), body)
		}
	})
	if s := f.validate(again)[0]; s.Status != validate.Valid {
		t.Fatalf("%s %+v", s.Status, s.Changes)
	}
}
