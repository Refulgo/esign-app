package sign_test

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"strings"
	"testing"
	"time"

	"github.com/Refulgo/esign-app/internal/pdfsig"
	"github.com/Refulgo/esign-app/internal/pdfwrite"
	"github.com/Refulgo/esign-app/internal/sign"
	"github.com/Refulgo/esign-app/internal/testutil"
	"github.com/Refulgo/esign-app/internal/validate"
	"github.com/digitorus/pdf"
)

func TestInitials(t *testing.T) {
	f := newFixture(t)
	doc := testutil.PagesPDF(false, 0, 90, 0)
	signed, info := f.signWith(doc, func(r *sign.Request) { r.Initials = &sign.Initials{} })

	sigs := f.validate(signed)
	if len(sigs) != 1 || sigs[0].Status != validate.Valid {
		t.Fatalf("%d signatures: %+v", len(sigs), sigs)
	}
	s := sigs[0]
	want := []pdfsig.PageRect{
		{Page: 2, Rect: [4]float64{523, 734, 559, 806}}, // turned: the reader's bottom-right
		{Page: 3, Rect: [4]float64{487, 36, 559, 72}},
	}
	if s.Page == nil || *s.Page != 1 || len(s.Initials) != 2 || s.Initials[0] != want[0] || s.Initials[1] != want[1] {
		t.Fatalf("signature on page %v, initials %+v", s.Page, s.Initials)
	}

	// The signature field has its one widget (Acrobat redraws every widget
	// of a signature field with the signature); the initials are a locked
	// push button field of their own, upright on the turned page.
	fields, _ := pdfsig.Read(bytes.NewReader(signed), int64(len(signed)))
	sig := fields[0]
	if sig.Name != info.Field || !sig.Dict.Key("Kids").IsNull() || sig.Initials != "Signature1 initials" {
		t.Fatalf("field %q, initials %q, kids %v", sig.Name, sig.Initials, sig.Dict.Key("Kids"))
	}
	if sig.Lock == nil || !sig.Lock.Locks(sig.Initials) {
		t.Fatalf("lock %+v", sig.Lock)
	}
	pdfr := readPDF(t, signed)
	var initials pdf.Value
	for all, i := pdfr.Trailer().Key("Root").Key("AcroForm").Key("Fields"), 0; i < all.Len(); i++ {
		if all.Index(i).Key("T").Text() == sig.Initials {
			initials = all.Index(i)
		}
	}
	kids := initials.Key("Kids")
	if initials.Key("FT").Name() != "Btn" || initials.Key("Ff").Int64()&(1|1<<16) != 1|1<<16 || initials.Key(pdfsig.InitialsKey).Text() != sig.Name ||
		kids.Len() != 2 || kids.Index(0).Key("MK").Key("R").Int64() != 90 || kids.Index(1).Key("F").Int64() != 132 {
		t.Fatalf("initials field: %v", initials)
	}
	rc := kids.Index(1).Key("AP").Key("N").Reader()
	ap, _ := io.ReadAll(rc)
	rc.Close()
	if !strings.Contains(string(ap), "(T.S.)") {
		t.Fatalf("initials appearance: %s", ap)
	}

	// Moving initials after signing changes a field the signature locks.
	moved := appendUpdate(t, signed, func(u *pdfwrite.Update) {
		k := kids.Index(1)
		body, err := pdfwrite.SerializeWith(k, map[string]string{"Rect": "[100 100 200 200]"})
		if err != nil {
			t.Fatal(err)
		}
		u.Set(k.GetPtr(), body)
	})
	if s := f.validate(moved)[0]; s.Status != validate.Invalid || len(s.Changes) == 0 {
		t.Fatalf("moved initials: %s %+v", s.Status, s.Changes)
	}
}

// Signing an existing field with initials: the field stays as it is, the
// initials get a field of their own. A certification allows no new field,
// so initials are refused on a certified document.
func TestInitialsExistingField(t *testing.T) {
	f := newFixture(t)
	doc := testutil.PagesPDF(true, 0, 0, 0)
	signed, _ := f.signWith(doc, func(r *sign.Request) {
		r.Field, r.Page = "Approval", 0
		r.Initials = &sign.Initials{Text: "AB", Corner: "top-left"}
	})
	s := f.validate(signed)[0]
	if s.Status != validate.Valid || s.FieldName != "Approval" || s.Page == nil || *s.Page != 3 || s.Rect != [4]float64{300, 100, 520, 160} || len(s.Initials) != 2 ||
		s.Initials[0].Page != 1 || s.Initials[0].Rect != [4]float64{36, 770, 108, 806} {
		t.Fatalf("%s: signature %+v on %v, initials %+v", s.Status, s.Rect, s.Page, s.Initials)
	}

	certified := f.p.Sign(t, doc, testutil.SignOptions{Certify: 2, Invisible: true})
	_, _, err := sign.Sign(context.Background(), bytes.NewReader(certified), int64(len(certified)), sign.Request{
		Identity: f.identity(), Field: "Approval", Initials: &sign.Initials{Text: "AB"},
	})
	var refusal *sign.Refusal
	if !errors.As(err, &refusal) {
		t.Fatalf("initials on a certified document: %v", err)
	}
}

func readPDF(t *testing.T, doc []byte) *pdf.Reader {
	t.Helper()
	r, err := pdf.NewReader(bytes.NewReader(doc), int64(len(doc)))
	if err != nil {
		t.Fatal(err)
	}
	return r
}

// appendUpdate appends an incremental update edit makes.
func appendUpdate(t *testing.T, doc []byte, edit func(*pdfwrite.Update)) []byte {
	t.Helper()
	u, err := pdfwrite.NewUpdate(bytes.NewReader(doc), int64(len(doc)))
	if err != nil {
		t.Fatal(err)
	}
	edit(u)
	tail, err := u.Bytes()
	if err != nil {
		t.Fatal(err)
	}
	return append(bytes.Clone(doc), tail...)
}

// A box drawn by hand puts that page's initials there, the signature's page
// included; the other pages keep the corner.
func TestInitialsDrawnBoxes(t *testing.T) {
	f := newFixture(t)
	doc := testutil.PagesPDF(false, 0, 0, 0, 0)
	signed, _ := f.signWith(doc, func(r *sign.Request) {
		r.Page = 3
		r.Initials = &sign.Initials{Boxes: []pdfsig.PageRect{
			{Page: 2, Rect: [4]float64{300, 400, 200, 350}}, // any corner order
			{Page: 3, Rect: [4]float64{50, 50, 100, 80}},
		}}
	})
	s := f.validate(signed)[0]
	want := []pdfsig.PageRect{
		{Page: 1, Rect: [4]float64{487, 36, 559, 72}},
		{Page: 2, Rect: [4]float64{200, 350, 300, 400}},
		{Page: 3, Rect: [4]float64{50, 50, 100, 80}},
		{Page: 4, Rect: [4]float64{487, 36, 559, 72}},
	}
	if s.Status != validate.Valid || *s.Page != 3 || len(s.Initials) != len(want) {
		t.Fatalf("%s on page %v, initials %+v", s.Status, s.Page, s.Initials)
	}
	for i := range want {
		if s.Initials[i] != want[i] {
			t.Fatalf("initials %+v, want %+v", s.Initials, want)
		}
	}
}

// Initials that would come out blank are refused rather than signed empty.
func TestInitialsBlank(t *testing.T) {
	f := newFixture(t)
	leaf := f.p.Leaf(t, "1234", time.Now().Add(-time.Hour), time.Now().Add(time.Hour))
	doc := testutil.PagesPDF(false, 0, 0)
	_, _, err := sign.Sign(context.Background(), bytes.NewReader(doc), int64(len(doc)), sign.Request{
		Identity: sign.Identity{Cert: leaf, Signer: f.p.Key(leaf)}, Page: 1, Rect: [4]float64{72, 500, 292, 560}, Initials: &sign.Initials{},
	})
	var refusal *sign.Refusal
	if !errors.As(err, &refusal) || !strings.Contains(refusal.Reason, "initials") {
		t.Fatalf("blank initials: %v", err)
	}
}

// Initials fields added after a signature, or that its lock does not
// cover, are not shown as the signer's.
func TestInitialsAddedLater(t *testing.T) {
	f := newFixture(t)
	signed, info := f.signWith(testutil.PagesPDF(false, 0, 0), func(*sign.Request) {})
	forged := appendUpdate(t, signed, func(u *pdfwrite.Update) {
		page := u.Reader().Page(2).V
		w := u.Add(fmt.Sprintf("<< /Type /Annot /Subtype /Widget /FT /Btn /Ff 65537 /T (fake) /%s (%s) /Rect [500 36 560 72] /P %s /F 4 >>",
			pdfsig.InitialsKey, info.Field, pdfwrite.Ref(page.GetPtr())))
		if err := u.EditAnnots(page, nil, pdfwrite.Ref(w)); err != nil {
			t.Fatal(err)
		}
		af := u.Reader().Trailer().Key("Root").Key("AcroForm")
		arr, err := u.AppendTo(af, "Fields", pdfwrite.Ref(w))
		if err != nil {
			t.Fatal(err)
		}
		if arr != "" {
			if err := u.SetWith(af, map[string]string{"Fields": arr}); err != nil {
				t.Fatal(err)
			}
		}
	})
	s := f.validate(forged)[0]
	if len(s.Initials) != 0 {
		t.Fatalf("forged initials shown: %s %+v", s.Status, s.Initials)
	}
}

// Corner initials go beside a box for another signer drawn in the same
// corner in the same update, not under it.
func TestInitialsBesideNewBox(t *testing.T) {
	f := newFixture(t)
	signed, _ := f.signWith(testutil.PagesPDF(false, 0, 0), func(r *sign.Request) {
		r.Initials = &sign.Initials{}
		r.Boxes = []sign.Box{{Page: 2, Rect: [4]float64{480, 30, 570, 80}, Name: "Other"}}
	})
	s := f.validate(signed)[0]
	if s.Status != validate.Valid || len(s.Initials) != 1 || s.Initials[0].Page != 2 || s.Initials[0].Rect[2] > 480 {
		t.Fatalf("%s, initials %+v", s.Status, s.Initials)
	}
}
