package testutil

import (
	"bytes"
	"fmt"
	"testing"

	"github.com/Refulgo/esign-app/internal/pdfwrite"
	"github.com/digitorus/pdf"
)

// Later revisions for testing what changed after signing. Each appends one
// incremental update to doc.

func update(t testing.TB, doc []byte, edit func(u *pdfwrite.Update)) []byte {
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

// with serializes dictionary v with some entries replaced.
func with(t testing.TB, v pdf.Value, replace map[string]string) string {
	t.Helper()
	s, err := pdfwrite.SerializeWith(v, replace)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

// EditPageContent replaces page 1's content.
func EditPageContent(t testing.TB, doc []byte) []byte {
	return update(t, doc, func(u *pdfwrite.Update) {
		page := u.Reader().Page(1).V
		c := u.Add(pdfwrite.Stream("", []byte("BT /F1 18 Tf 72 760 Td (Changed after signing) Tj ET")))
		u.Set(page.GetPtr(), with(t, page, map[string]string{"Contents": pdfwrite.Ref(c)}))
	})
}

// AddAnnotation adds a comment to page 1.
func AddAnnotation(t testing.TB, doc []byte) []byte {
	return update(t, doc, func(u *pdfwrite.Update) {
		page := u.Reader().Page(1).V
		a := u.Add("<< /Type /Annot /Subtype /Text /Rect [400 400 420 420] /Contents (A comment) >>")
		annots := "["
		old := page.Key("Annots")
		for i := 0; i < old.Len(); i++ {
			annots += pdfwrite.Ref(old.Index(i).GetPtr()) + " "
		}
		annots += pdfwrite.Ref(a) + "]"
		u.Set(page.GetPtr(), with(t, page, map[string]string{"Annots": annots}))
	})
}

// AddTextField creates a new text field "Added" on page 1 (listed in the
// page's /Annots and the form's /Fields).
func AddTextField(t testing.TB, doc []byte) []byte {
	return update(t, doc, func(u *pdfwrite.Update) {
		page := u.Reader().Page(1).V
		w := pdfwrite.Ref(u.Add(fmt.Sprintf("<< /Type /Annot /Subtype /Widget /FT /Tx /T (Added) /Rect [72 600 300 620] /P %s /F 4 >>", pdfwrite.Ref(page.GetPtr()))))
		annots, err := u.AppendTo(page, "Annots", w)
		if err != nil {
			t.Fatal(err)
		}
		if annots != "" {
			u.Set(page.GetPtr(), with(t, page, map[string]string{"Annots": annots}))
		}
		root := u.Reader().Trailer().Key("Root")
		fields, err := u.AppendTo(root.Key("AcroForm"), "Fields", w)
		if err != nil {
			t.Fatal(err)
		}
		if err := u.SetIn(root, "AcroForm", map[string]string{"Fields": fields}); err != nil {
			t.Fatal(err)
		}
	})
}

// FillField sets the value of the form field named name.
func FillField(t testing.TB, doc []byte, name, value string) []byte {
	return update(t, doc, func(u *pdfwrite.Update) {
		f := findField(u.Reader(), name)
		if f.IsNull() {
			t.Fatalf("field %q not found", name)
		}
		u.Set(f.GetPtr(), with(t, f, map[string]string{"V": pdfwrite.Text(value)}))
	})
}

// RewriteSigDict redefines the first signature's dictionary with another
// /Reason, leaving the signed bytes alone.
func RewriteSigDict(t testing.TB, doc []byte) []byte {
	return update(t, doc, func(u *pdfwrite.Update) {
		fields := u.Reader().Trailer().Key("Root").Key("AcroForm").Key("Fields")
		for i := 0; i < fields.Len(); i++ {
			if v := fields.Index(i).Key("V"); v.Key("Type").Name() == "Sig" {
				u.Set(v.GetPtr(), with(t, v, map[string]string{"Reason": pdfwrite.Text("Changed")}))
				return
			}
		}
		t.Fatal("no signature found")
	})
}

// AddDSS adds a document security store with the given validation data.
func AddDSS(t testing.TB, doc []byte, ocsps, crls, certs [][]byte) []byte {
	return update(t, doc, func(u *pdfwrite.Update) {
		arr := func(items [][]byte) string {
			s := "["
			for _, b := range items {
				s += pdfwrite.Ref(u.Add(pdfwrite.Stream("", b))) + " "
			}
			return s + "]"
		}
		dss := u.Add("<< /OCSPs " + arr(ocsps) + " /CRLs " + arr(crls) + " /Certs " + arr(certs) + " >>")
		root := u.Reader().Trailer().Key("Root")
		u.Set(root.GetPtr(), with(t, root, map[string]string{"DSS": pdfwrite.Ref(dss)}))
	})
}

func findField(rdr *pdf.Reader, name string) pdf.Value {
	fields := rdr.Trailer().Key("Root").Key("AcroForm").Key("Fields")
	for i := 0; i < fields.Len(); i++ {
		if f := fields.Index(i); f.Key("T").Text() == name {
			return f
		}
	}
	return pdf.Value{}
}

// RelabelContentAsMetadata rewrites page 1's existing content stream and
// points the catalog's /Metadata at it, as if it were document metadata.
func RelabelContentAsMetadata(t testing.TB, doc []byte) []byte {
	return update(t, doc, func(u *pdfwrite.Update) {
		c := u.Reader().Page(1).V.Key("Contents")
		if c.GetPtr().GetID() == 0 {
			t.Fatal("page content is not an indirect object")
		}
		u.Set(c.GetPtr(), pdfwrite.Stream("/Type /Metadata /Subtype /XML", []byte("BT /F1 18 Tf 72 760 Td (Changed after signing) Tj ET")))
		root := u.Reader().Trailer().Key("Root")
		u.Set(root.GetPtr(), with(t, root, map[string]string{"Metadata": pdfwrite.Ref(c.GetPtr())}))
	})
}

// FreePageContent appends an update whose only effect is to mark page 1's
// content stream free in its cross-reference table.
func FreePageContent(t testing.TB, doc []byte) []byte {
	return update(t, doc, func(u *pdfwrite.Update) {
		u.Free(u.Reader().Page(1).V.Key("Contents").GetPtr())
	})
}

// HiddenSection appends a page edit and then a DSS in a second update whose
// /Prev reaches the first, with no %%EOF between them: one revision with
// two cross-reference sections.
func HiddenSection(t testing.TB, doc []byte) []byte {
	edited := EditPageContent(t, doc)
	both := AddDSS(t, edited, [][]byte{{1, 2, 3}}, nil, nil)
	// Hide the first update's end marker without moving any offset.
	i := bytes.LastIndex(both[:len(edited)], []byte("%%EOF"))
	if i < len(doc) {
		t.Fatal("no end marker in the first update")
	}
	copy(both[i:], "%%EOX")
	return both
}

// EditSignatureWidget enlarges the first signed field's widget, the way an
// attacker would make its appearance cover the page.
func EditSignatureWidget(t testing.TB, doc []byte) []byte {
	return update(t, doc, func(u *pdfwrite.Update) {
		fields := u.Reader().Trailer().Key("Root").Key("AcroForm").Key("Fields")
		for i := 0; i < fields.Len(); i++ {
			if f := fields.Index(i); f.Key("V").Key("Type").Name() == "Sig" && f.Key("Rect").Len() == 4 {
				u.Set(f.GetPtr(), with(t, f, map[string]string{"Rect": "[0 0 612 792]"}))
				return
			}
		}
		t.Fatal("no signed widget found")
	})
}

// IndirectAnnots moves page 1's /Annots into an object of its own (an
// empty array when it has none), the way some producers write it.
func IndirectAnnots(t testing.TB, doc []byte) []byte {
	return update(t, doc, func(u *pdfwrite.Update) {
		page := u.Reader().Page(1).V
		arr := "["
		old := page.Key("Annots")
		for i := 0; i < old.Len(); i++ {
			arr += pdfwrite.Ref(old.Index(i).GetPtr()) + " "
		}
		a := u.Add(arr + "]")
		u.Set(page.GetPtr(), with(t, page, map[string]string{"Annots": pdfwrite.Ref(a)}))
	})
}

// AppendAnnotation adds a comment to page 1 through pdfwrite's AppendTo,
// which rewrites an indirect /Annots array in place.
func AppendAnnotation(t testing.TB, doc []byte) []byte {
	return update(t, doc, func(u *pdfwrite.Update) {
		page := u.Reader().Page(1).V
		a := pdfwrite.Ref(u.Add("<< /Type /Annot /Subtype /Text /Rect [400 400 420 420] /Contents (A comment) >>"))
		annots, err := u.AppendTo(page, "Annots", a)
		if err != nil {
			t.Fatal(err)
		}
		if annots != "" {
			u.Set(page.GetPtr(), with(t, page, map[string]string{"Annots": annots}))
		}
	})
}

// RemoveAnnotations empties page 1's /Annots array where it is stored.
func RemoveAnnotations(t testing.TB, doc []byte) []byte {
	return update(t, doc, func(u *pdfwrite.Update) {
		page := u.Reader().Page(1).V
		if annots := page.Key("Annots"); pdfwrite.Indirect(annots, page) {
			u.Set(annots.GetPtr(), "[]")
		} else {
			u.Set(page.GetPtr(), with(t, page, map[string]string{"Annots": "[]"}))
		}
	})
}

// AddInlineAnnotation adds a text box written inside page 1's /Annots
// array, with no object of its own.
func AddInlineAnnotation(t testing.TB, doc []byte) []byte {
	return update(t, doc, func(u *pdfwrite.Update) {
		page := u.Reader().Page(1).V
		if err := u.EditAnnots(page, nil, "<< /Type /Annot /Subtype /FreeText /Rect [72 700 400 760] /Contents (Covering text) /DA (/Helv 24 Tf 0 g) >>"); err != nil {
			t.Fatal(err)
		}
	})
}
