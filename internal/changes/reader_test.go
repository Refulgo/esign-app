package changes

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"testing"

	"github.com/Refulgo/esign-app/internal/pdfwrite"
	"github.com/digitorus/pdf"
)

// Later revisions that the reader resolves otherwise than other PDF apps,
// or that change objects of the signed revision without rewriting them.

var certifiedNoChanges = Policy{MDP: 1}

// danglingDoc is a one-page document whose object 3 (the page) refers to
// object 99, which it does not define, in /Contents; extra objects follow
// from 6.
func danglingDoc(catalog string, extra ...string) []byte {
	return buildDoc(append([]string{
		"<< /Type /Catalog /Pages 2 0 R " + catalog + " >>",
		"<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
		"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 595 842] /Resources << /Font << /F1 5 0 R >> >> /Contents [4 0 R 99 0 R] >>",
		contentStream(pageText),
		"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>",
	}, extra...)...)
}

// An update defining an object at or above the trailer's /Size: the
// reader leaves it out, other apps draw it.
func TestObjectBeyondSize(t *testing.T) {
	doc := danglingDoc("")
	later := appendUpdate(t, doc, func(u *pdfwrite.Update) {
		u.Set(pdf.NewPtr(99, 0), contentStream("BT /F1 18 Tf 72 700 Td (Added text) Tj ET"))
	}, nil)
	if !bytes.Contains(later[len(doc):], []byte("/Size 6")) {
		t.Fatalf("the update raised /Size: %s", later[len(doc):])
	}
	expectAfter(t, "beyond /Size", later, len(doc), certifiedNoChanges, Forbidden, Other)
}

// A classic update section whose /XRefStm names a cross-reference stream:
// the reader ignores it, other apps take the objects it lists.
func TestHiddenCrossReferenceStream(t *testing.T) {
	doc := danglingDoc("")
	evil := contentStream("BT /F1 18 Tf 72 700 Td (Hidden text) Tj ET")

	// hybrid appends an update holding a new body for object 4 listed only
	// by a cross-reference stream at stmAt (or, when inside, one the update
	// writes).
	hybrid := func(stmAt int) []byte {
		var b bytes.Buffer
		b.Write(doc)
		bodyAt := b.Len()
		fmt.Fprintf(&b, "4 0 obj\n%s\nendobj\n", evil)
		if stmAt < 0 {
			stmAt = b.Len()
			row := []byte{1, 0, 0, 0, 0, 0}
			binary.BigEndian.PutUint32(row[1:5], uint32(bodyAt))
			fmt.Fprintf(&b, "7 0 obj\n<< /Type /XRef /W [1 4 1] /Index [4 1] /Size 8 /Length %d >>\nstream\n%s\nendstream\nendobj\n", len(row), row)
		}
		xref := b.Len()
		fmt.Fprintf(&b, "xref\n0 1\n0000000000 65535 f \ntrailer\n<< /Size 8 /Root 1 0 R /Prev %d /XRefStm %d >>\nstartxref\n%d\n%%%%EOF\n", startxref(t, doc), stmAt, xref)
		return b.Bytes()
	}
	expectAfter(t, "stream in the update", hybrid(-1), len(doc), certifiedNoChanges, Forbidden, Other)
	// The key as other parsers read it: escaped, or after a comment.
	for _, spelling := range []string{"/XRefSt#6d ", "/XRefStm %comment\n", "/XRef#53tm\n"} {
		b := hybrid(-1)
		i := bytes.LastIndex(b, []byte("/XRefStm "))
		spelled := append(bytes.Clone(b[:i]), append([]byte(spelling), b[i+len("/XRefStm "):]...)...)
		// startxref stays right: the section starts before the trailer.
		expectAfter(t, "spelled "+spelling, spelled, len(doc), certifiedNoChanges, Forbidden, Other)
	}
	expectAfter(t, "stream in the signed bytes", hybrid(10), len(doc), certifiedNoChanges, Forbidden, Other)
}

// The audit's documents: a cross-reference stream hidden in the signed
// bytes, listing another body for the page's content, named by a later
// update's /XRefStm in forms some parsers read and others do not.
func TestXRefStmValueForms(t *testing.T) {
	var b bytes.Buffer
	b.WriteString("%PDF-1.7\n")
	objs := []string{
		"<< /Type /Catalog /Pages 2 0 R >>",
		"<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
		"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 595 842] /Resources << /Font << /F1 5 0 R >> >> /Contents 4 0 R >>",
		contentStream(pageText),
		"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>",
	}
	offs := make([]int, 7)
	for k, o := range objs {
		offs[k+1] = b.Len()
		fmt.Fprintf(&b, "%d 0 obj\n%s\nendobj\n", k+1, o)
	}
	evilAt := b.Len()
	fmt.Fprintf(&b, "4 0 obj\n%s\nendobj\n", contentStream("BT /F1 18 Tf 72 760 Td (Hidden text) Tj ET"))
	stm := b.Len()
	offs[6] = stm
	row := []byte{1, 0, 0, 0, 0, 0}
	binary.BigEndian.PutUint32(row[1:5], uint32(evilAt))
	fmt.Fprintf(&b, "6 0 obj\n<< /Type /XRef /Size 7 /W [1 4 1] /Index [4 1] /Root 1 0 R /Length %d >>\nstream\n%s\nendstream\nendobj\n", len(row), row)
	xref := b.Len()
	b.WriteString("xref\n0 7\n0000000000 65535 f \n")
	for k := 1; k <= 6; k++ {
		fmt.Fprintf(&b, "%010d 00000 n \n", offs[k])
	}
	fmt.Fprintf(&b, "trailer\n<< /Size 7 /Root 1 0 R >>\nstartxref\n%d\n%%%%EOF\n", xref)
	signed := b.Bytes()

	// update appends a section listing objects (a "N 1" subsection and
	// its body, or none) with a comment decoy or not before the trailer.
	update := func(body, entries, decoy, trailer string) []byte {
		d := append(bytes.Clone(signed), '\n')
		sub := "0 1\n0000000000 65535 f \n"
		if body != "" {
			sub = fmt.Sprintf("99 1\n%010d 00000 n \n", len(d))
			d = append(d, body...)
		}
		x := len(d)
		return fmt.Appendf(d, "xref\n%s%strailer\n<< /Size 100 /Root 1 0 R /Prev %d %s >>\nstartxref\n%d\n%%%%EOF\n", sub, decoy, xref, trailer, x)
	}
	// two appends two sections: one giving object 4 (the page's content)
	// another body, one empty; tail names them (empty first).
	two := func(tail string) []byte {
		d := append(bytes.Clone(signed), '\n')
		evil := len(d)
		d = fmt.Appendf(d, "4 0 obj\n%s\nendobj\n", contentStream("BT /F1 18 Tf 72 760 Td (Second section) Tj ET"))
		a := len(d)
		d = fmt.Appendf(d, "xref\n4 1\n%010d 00000 n \ntrailer\n<< /Size 7 /Root 1 0 R /Prev %d >>\n", evil, xref)
		b := len(d)
		d = fmt.Appendf(d, "xref\n0 1\n0000000000 65535 f \ntrailer\n<< /Size 7 /Root 1 0 R /Prev %d >>\n", xref)
		return fmt.Appendf(d, tail, b, a)
	}
	for _, tc := range []struct{ name, doc string }{
		{"plain", string(update("", "", "", fmt.Sprintf("/XRefStm %d", stm)))},
		{"real", string(update("", "", "", fmt.Sprintf("/XRefStm %d.0", stm)))},
		{"real, no decimals", string(update("", "", "", fmt.Sprintf("/XRefStm %d.", stm)))},
		{"reference", string(update(fmt.Sprintf("99 0 obj\n%d\nendobj\n", stm), "", "", "/XRefStm 99 0 R"))},
		{"decoy trailer in a comment", string(update("", "", "%trailer <</XRefStm 0>>\n", fmt.Sprintf("/XRefStm %d", stm)))},
		// A decoy startxref before the entry: in the table's comments, a
		// string, a name, a comment inside the trailer.
		{"startxref in a comment", string(update("", "", "%startxref\n", fmt.Sprintf("/XRefStm %d", stm)))},
		{"startxref in a string", string(update("", "", "", fmt.Sprintf("/X (startxref) /XRefStm %d", stm)))},
		{"startxref as a name", string(update("", "", "", fmt.Sprintf("/startxref 1 /XRefStm %d", stm)))},
		{"startxref in the trailer's comment", string(update("", "", "", fmt.Sprintf("%%startxref\n/XRefStm %d", stm)))},
		// A %%EOF decoy splitting the update in two revisions.
		{"%%EOF in a comment", string(update("", "", "%%EOF\n", fmt.Sprintf("/XRefStm %d", stm)))},
		{"%%EOF in a string", string(update("", "", "", fmt.Sprintf("/X (%%%%EOF) /XRefStm %d", stm)))},
		// Two startxref pointers: the reader takes the one on its own line
		// (an empty section), other apps the last one (a section giving the
		// page another content, in the update itself).
		{"second startxref between", string(two("startxref\n%d\n%%startxref %d\n%%%%EOF\n"))},
		{"second startxref on the %%EOF line", string(two("startxref\n%d\n%%%%EOF startxref %d\n"))},
		{"second startxref after %%EOF", string(two("startxref\n%d\n%%%%EOF\n%%startxref %d\n"))},
	} {
		expectAfter(t, tc.name, []byte(tc.doc), len(signed), certifiedNoChanges, Forbidden, Other)
	}
	expectAfter(t, "no /XRefStm", update("", "", "", ""), len(signed), certifiedNoChanges, None, "")
	expectAfter(t, "one startxref", two("startxref\n%[2]d\n%%%%EOF\n"), len(signed), certifiedNoChanges, Forbidden, PageContent)
}

// An update defining only an object the signed revision referred to
// without defining it, outside page content: what refers to it changed.
func TestDanglingReferenceElsewhere(t *testing.T) {
	appearance := "<< /Type /XObject /Subtype /Form /BBox [0 0 100 20] /Length 16 >>\nstream\n0 0 100 20 re f\nendstream"
	for _, tc := range []struct {
		name, catalog string
		extra         []string
		kind          string
	}{
		{"stamp appearance", "", []string{
			"<< /Type /Annot /Subtype /Stamp /Rect [72 600 172 620] /P 3 0 R /AP << /N 98 0 R >> >>",
		}, Annotation},
		{"widget appearance", "/AcroForm << /Fields [6 0 R] >>", []string{
			"<< /Type /Annot /Subtype /Widget /FT /Tx /T (Name) /Rect [72 600 172 620] /P 3 0 R /AP << /N 98 0 R >> >>",
		}, FormFill},
		{"open action", "/OpenAction 98 0 R", nil, Catalog},
		{"optional content", "/OCProperties 98 0 R", nil, Catalog},
	} {
		doc := danglingDoc(tc.catalog, tc.extra...)
		if len(tc.extra) > 0 {
			// The annotation on the page.
			doc = appendUpdate(t, doc, func(u *pdfwrite.Update) {
				pg, _ := u.Reader().GetObject(3)
				u.Set(pg.GetPtr(), serializeWith(t, pg, map[string]string{"Annots": "[6 0 R]"}))
			}, nil)
		}
		body := appearance
		if tc.kind == Catalog {
			body = "<< /S /JavaScript /JS (app.alert\\(1\\)) >>"
		}
		later := appendUpdate(t, doc, func(u *pdfwrite.Update) {
			u.Set(pdf.NewPtr(98, 0), body)
		}, func(_ *pdfwrite.Update, b []byte) []byte {
			// /Size covers object 98: the reader resolves it.
			return bytes.Replace(b, fmt.Appendf(nil, "/Size %d", 6+len(tc.extra)), []byte("/Size 100"), 1)
		})
		expectAfter(t, tc.name, later, len(doc), certifiedNoChanges, Forbidden, tc.kind)
	}
}

// An object of the signed revision listed in its DSS and used elsewhere
// is what it is elsewhere: changing it is not adding validation data.
func TestDSSListsOtherObject(t *testing.T) {
	for _, tc := range []struct {
		name, catalog, extra, body string
	}{
		{"stamp appearance", "/DSS << /Certs [7 0 R] >>",
			"<< /Type /Annot /Subtype /Stamp /Rect [72 600 172 620] /P 3 0 R /AP << /N 7 0 R >> >>",
			"<< /Type /XObject /Subtype /Form /BBox [0 0 100 20] /Length 16 >>\nstream\n0 0 100 20 re f\nendstream"},
		{"open action", "/DSS << /Certs [7 0 R] >> /OpenAction 7 0 R", "<< >>",
			"<< /S /JavaScript /JS (app.alert\\(1\\)) >>"},
	} {
		doc := buildDoc(
			"<< /Type /Catalog /Pages 2 0 R "+tc.catalog+" >>",
			"<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
			"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 595 842] /Resources << /Font << /F1 5 0 R >> >> /Contents 4 0 R /Annots [6 0 R] >>",
			contentStream(pageText),
			"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>",
			tc.extra,
			"<< /Type /XObject /Subtype /Form /BBox [0 0 100 20] /Length 0 >>\nstream\n\nendstream",
		)
		later := appendUpdate(t, doc, func(u *pdfwrite.Update) {
			u.Set(pdf.NewPtr(7, 0), tc.body)
		}, nil)
		expectAfter(t, tc.name, later, len(doc), Policy{}, Disallowed, Other)
	}
	// Listed in the DSS only: validation data.
	doc := buildDoc(
		"<< /Type /Catalog /Pages 2 0 R /DSS << /Certs [6 0 R] >> >>",
		"<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
		"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 595 842] /Resources << /Font << /F1 5 0 R >> >> /Contents 4 0 R >>",
		contentStream(pageText),
		"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>",
		"<< /Length 1 >>\nstream\nA\nendstream",
	)
	later := appendUpdate(t, doc, func(u *pdfwrite.Update) {
		u.Set(pdf.NewPtr(6, 0), "<< /Length 1 >>\nstream\nB\nendstream")
	}, nil)
	expectAfter(t, "certificate", later, len(doc), Policy{}, Allowed, DSS)
}

// Form settings that change how the fields are drawn, in the form
// rewritten in place or in a new one; moving a field or giving it an
// action is not filling it in.
func TestFormSettings(t *testing.T) {
	doc := buildDoc(
		"<< /Type /Catalog /Pages 2 0 R /AcroForm 7 0 R >>",
		"<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
		"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 595 842] /Resources << /Font << /F1 5 0 R >> >> /Contents 4 0 R /Annots [6 0 R] >>",
		contentStream(pageText),
		"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>",
		"<< /Type /Annot /Subtype /Widget /FT /Tx /T (Name) /V (Ann) /Rect [72 600 172 620] /P 3 0 R >>",
		"<< /Fields [6 0 R] >>",
	)
	set := func(oid uint32, repl map[string]string) []byte {
		return appendUpdate(t, doc, func(u *pdfwrite.Update) {
			v, _ := u.Reader().GetObject(oid)
			u.Set(v.GetPtr(), serializeWith(t, v, repl))
		}, nil)
	}
	expectAfter(t, "in place", set(7, map[string]string{"NeedAppearances": "true"}), len(doc), certifiedNoChanges, Forbidden, FormFill)
	newForm := appendUpdate(t, doc, func(u *pdfwrite.Update) {
		af := u.Add("<< /Fields [6 0 R] /NeedAppearances true >>")
		root := u.Reader().Trailer().Key("Root")
		u.Set(root.GetPtr(), serializeWith(t, root, map[string]string{"AcroForm": pdfwrite.Ref(af)}))
	}, nil)
	expectAfter(t, "new form", newForm, len(doc), certifiedNoChanges, Forbidden, FormFill)
	expectAfter(t, "signing flags", set(7, map[string]string{"SigFlags": "3"}), len(doc), certifiedNoChanges, None, "")

	// The form's resources and default appearance: names added are for
	// new fields; changed ones change how fields are drawn.
	drDoc := buildDoc(
		"<< /Type /Catalog /Pages 2 0 R /AcroForm << /Fields [] /DA (/Helv 0 Tf 0 g) /DR << /Font 6 0 R >> >> >>",
		"<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
		"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 595 842] /Resources << /Font << /F1 5 0 R >> >> /Contents 4 0 R >>",
		contentStream(pageText),
		"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>",
		"<< /Helv 5 0 R >>",
	)
	setIn := func(oid uint32, repl map[string]string) []byte {
		return appendUpdate(t, drDoc, func(u *pdfwrite.Update) {
			v, _ := u.Reader().GetObject(oid)
			u.Set(v.GetPtr(), serializeWith(t, v, repl))
		}, nil)
	}
	courier := func(u *pdfwrite.Update) string {
		return pdfwrite.Ref(u.Add("<< /Type /Font /Subtype /Type1 /BaseFont /Courier >>"))
	}
	for _, tc := range []struct {
		name    string
		doc     []byte
		verdict string
	}{
		{"font added", setIn(6, map[string]string{"ZaDb": "5 0 R"}), None},
		{"font replaced", appendUpdate(t, drDoc, func(u *pdfwrite.Update) {
			v, _ := u.Reader().GetObject(6)
			u.Set(v.GetPtr(), serializeWith(t, v, map[string]string{"Helv": courier(u)}))
		}, nil), Forbidden},
		{"font removed", setIn(6, map[string]string{"Helv": ""}), Forbidden},
		{"default appearance changed", appendUpdate(t, drDoc, func(u *pdfwrite.Update) {
			root := u.Reader().Trailer().Key("Root")
			u.Set(root.GetPtr(), serializeWith(t, root, map[string]string{
				"AcroForm": "<< /Fields [] /DA (/Helv 24 Tf 1 0 0 rg) /DR << /Font 6 0 R >> >>"}))
		}, nil), Forbidden},
		{"resources replaced", appendUpdate(t, drDoc, func(u *pdfwrite.Update) {
			root := u.Reader().Trailer().Key("Root")
			u.Set(root.GetPtr(), serializeWith(t, root, map[string]string{
				"AcroForm": "<< /Fields [] /DA (/Helv 0 Tf 0 g) /DR << /Font << /Helv " + courier(u) + " >> >> >>"}))
		}, nil), Forbidden},
	} {
		expectAfter(t, tc.name, tc.doc, len(drDoc), certifiedNoChanges, tc.verdict, "")
	}

	moved := set(6, map[string]string{"Rect": "[300 600 400 620]"})
	expectAfter(t, "field moved, fill allowed", moved, len(doc), Policy{MDP: 2}, Forbidden, FormField)
	hiddenDoc := buildDoc(
		"<< /Type /Catalog /Pages 2 0 R /AcroForm << /Fields [6 0 R] >> >>",
		"<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
		"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 595 842] /Resources << /Font << /F1 5 0 R >> >> /Contents 4 0 R /Annots [6 0 R] >>",
		contentStream(pageText),
		"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>",
		"<< /Type /Annot /Subtype /Widget /FT /Tx /T (Cover) /F 2 /Rect [0 0 595 842] /P 3 0 R >>",
	)
	shown := appendUpdate(t, hiddenDoc, func(u *pdfwrite.Update) {
		v, _ := u.Reader().GetObject(6)
		u.Set(v.GetPtr(), serializeWith(t, v, map[string]string{"F": "4"}))
	}, nil)
	expectAfter(t, "hidden field shown, fill allowed", shown, len(hiddenDoc), Policy{MDP: 2}, Forbidden, FormField)
	expectAfter(t, "field filled, fill allowed", set(6, map[string]string{"V": "(Bob)"}), len(doc), Policy{MDP: 2}, Allowed, FormFill)
}

// What writers change with the annotations they add, besides the
// annotations: the structure tree (tags), named appearances, the page's
// tab order; and boxes written again at single precision.
func TestAnnotationCompanions(t *testing.T) {
	doc := buildDoc(
		"<< /Type /Catalog /Pages 2 0 R /StructTreeRoot 6 0 R >>",
		"<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
		"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 595.00001 842] /Resources << /Font << /F1 5 0 R >> >> /Contents 4 0 R >>",
		contentStream(pageText),
		"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>",
		"<< /Type /StructTreeRoot /K 7 0 R >>",
		"<< /Type /StructElem /S /Document /P 6 0 R /K [] >>",
	)
	edit := func(oid uint32, repl map[string]string) []byte {
		return appendUpdate(t, doc, func(u *pdfwrite.Update) {
			v, _ := u.Reader().GetObject(oid)
			u.Set(v.GetPtr(), serializeWith(t, v, repl))
		}, nil)
	}
	for _, tc := range []struct {
		name          string
		doc           []byte
		verdict, kind string
	}{
		{"box rounded", edit(3, map[string]string{"MediaBox": "[0 0 595 842]"}), None, ""},
		{"tab order", edit(3, map[string]string{"Tabs": "/S"}), Allowed, Annotation},
		{"tags", edit(7, map[string]string{"K": "[<< /Type /OBJR /Obj 3 0 R >>]"}), Allowed, Annotation},
		{"named appearances", edit(1, map[string]string{"Names": "<< /AP << /Names [(icon) 4 0 R] >> >>"}), Allowed, Annotation},
		{"named scripts", edit(1, map[string]string{"Names": "<< /JavaScript << /Names [] >> >>"}), Disallowed, Catalog},
		{"box changed", edit(3, map[string]string{"MediaBox": "[0 0 600 842]"}), Disallowed, PageContent},
	} {
		expectAfter(t, tc.name, tc.doc, len(doc), Policy{}, tc.verdict, tc.kind)
	}
}
