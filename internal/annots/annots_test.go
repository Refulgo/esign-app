package annots_test

import (
	"bytes"
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/Refulgo/esign-app/internal/annots"
	"github.com/Refulgo/esign-app/internal/changes"
	"github.com/Refulgo/esign-app/internal/pdfwrite"
	"github.com/Refulgo/esign-app/internal/testutil"
	"github.com/Refulgo/esign-app/internal/trust"
	"github.com/Refulgo/esign-app/internal/validate"
	"github.com/digitorus/pdf"
)

func apply(t *testing.T, doc []byte, d annots.Draft) []byte {
	t.Helper()
	tail, err := annots.Apply(bytes.NewReader(doc), int64(len(doc)), d, "Ana Pop", time.Now())
	if err != nil {
		t.Fatal(err)
	}
	return append(bytes.Clone(doc), tail...)
}

func list(t *testing.T, doc []byte) []annots.Annot {
	t.Helper()
	l, err := annots.List(bytes.NewReader(doc), int64(len(doc)))
	if err != nil {
		t.Fatal(err)
	}
	return l
}

var yellow = [3]float64{1, 0.85, 0.2}

func newOnes() []annots.New {
	return []annots.New{
		{Kind: annots.KindHighlight, Page: 1, Color: yellow, Quads: [][8]float64{{72, 780, 300, 780, 72, 755, 300, 755}}},
		{Kind: annots.KindNote, Page: 1, Color: yellow, At: [2]float64{400, 700}, Contents: "Check this, ș"},
		{Kind: annots.KindInk, Page: 1, Color: [3]float64{0, 0, 1}, Width: 2, Strokes: [][][2]float64{{{100, 100}, {120, 130}, {150, 110}}}},
	}
}

func TestRoundTrip(t *testing.T) {
	doc := apply(t, testutil.BlankPDF(), annots.Draft{Add: newOnes()})
	got := list(t, doc)
	if len(got) != 3 || got[0].Subtype != "Highlight" || got[1].Subtype != "Text" || got[2].Subtype != "Ink" {
		t.Fatalf("listed %+v", got)
	}
	note := got[1]
	if note.Contents != "Check this, ș" || note.Author != "Ana Pop" || note.Modified == nil || !note.Editable || !note.Restyle || note.Rect != [4]float64{400, 680, 420, 700} {
		t.Fatalf("note %+v", note)
	}

	// Edit the note's text and the ink's colour, delete the highlight.
	text, blue := "Done", [3]float64{0, 0, 1}
	doc = apply(t, doc, annots.Draft{
		Edit:   []annots.Edit{{ID: note.ID, Contents: &text}, {ID: got[2].ID, Color: &blue}},
		Delete: []string{got[0].ID},
	})
	got = list(t, doc)
	if len(got) != 2 || got[0].Contents != "Done" || got[1].Color[2] != 1 {
		t.Fatalf("after edits %+v", got)
	}
	// Deleting the note takes its popup with it.
	doc = apply(t, doc, annots.Draft{Delete: []string{got[0].ID}})
	rdr := readPDF(t, doc)
	if n := rdr.Page(1).V.Key("Annots").Len(); n != 1 {
		t.Fatalf("%d annotations left on the page", n)
	}

	// Unknown and non-markup annotations are refused.
	if _, err := annots.Apply(bytes.NewReader(doc), int64(len(doc)), annots.Draft{Delete: []string{"999 0"}}, "", time.Now()); err == nil {
		t.Fatal("deleted an unknown annotation")
	}
}

// The update keeps an approval signature valid, with the changes allowed,
// and is refused where the signatures forbid annotations.
func TestSignedDocuments(t *testing.T) {
	p := testutil.NewPKI(t)
	st, err := trust.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	st.AddManual(p.Root)

	for _, base := range [][]byte{testutil.BlankPDF(), testutil.IndirectAnnots(t, testutil.AddAnnotation(t, testutil.BlankPDF()))} {
		signed := p.Sign(t, base, testutil.SignOptions{Invisible: true})
		doc := apply(t, signed, annots.Draft{Add: newOnes()})
		existing := list(t, doc)
		text := "Edited"
		doc = apply(t, doc, annots.Draft{Edit: []annots.Edit{{ID: existing[0].ID, Contents: &text}}, Delete: []string{existing[len(existing)-1].ID}})
		sigs, err := validate.Document(context.Background(), bytes.NewReader(doc), int64(len(doc)), st, validate.Options{}, nil, nil)
		if err != nil {
			t.Fatal(err)
		}
		s := sigs[0]
		if s.Status != validate.Valid || len(s.Changes) == 0 {
			t.Fatalf("status %s, changes %+v", s.Status, s.Changes)
		}
		for _, c := range s.Changes {
			if c.Kind != changes.Annotation || !c.Allowed {
				t.Fatalf("change %+v", c)
			}
		}
	}

	certified := p.Sign(t, testutil.BlankPDF(), testutil.SignOptions{Certify: 2, Invisible: true})
	_, err = annots.Apply(bytes.NewReader(certified), int64(len(certified)), annots.Draft{Add: newOnes()}, "", time.Now())
	var refusal *annots.Refusal
	if !errors.As(err, &refusal) {
		t.Fatalf("certified P=2: %v", err)
	}
	comments := p.Sign(t, testutil.BlankPDF(), testutil.SignOptions{Certify: 3, Invisible: true})
	if _, err := annots.Apply(bytes.NewReader(comments), int64(len(comments)), annots.Draft{Add: newOnes()}, "", time.Now()); err != nil {
		t.Fatalf("certified P=3: %v", err)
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

// addRaw appends annotation dictionaries (bodies, "%P" standing for page
// 1's reference) to page 1.
func addRaw(t *testing.T, doc []byte, bodies ...string) []byte {
	t.Helper()
	u, err := pdfwrite.NewUpdate(bytes.NewReader(doc), int64(len(doc)))
	if err != nil {
		t.Fatal(err)
	}
	pg := u.Reader().Page(1).V
	var refs []string
	for _, b := range bodies {
		refs = append(refs, pdfwrite.Ref(u.Add(strings.ReplaceAll(b, "%P", pdfwrite.Ref(pg.GetPtr())))))
	}
	if err := u.EditAnnots(pg, nil, refs...); err != nil {
		t.Fatal(err)
	}
	tail, err := u.Bytes()
	if err != nil {
		t.Fatal(err)
	}
	return append(bytes.Clone(doc), tail...)
}

// Text edits drop rich text; text boxes keep theirs; replies go with the
// comment they answer.
func TestEditsAndReplies(t *testing.T) {
	doc := addRaw(t, testutil.BlankPDF(),
		"<< /Type /Annot /Subtype /Text /P %P /Rect [100 100 120 120] /Contents (Question) /RC (<body>Question</body>) >>",
		"<< /Type /Annot /Subtype /FreeText /P %P /Rect [200 200 300 230] /Contents (Box) /DA (/Helv 12 Tf 0 g) >>",
	)
	l := list(t, doc)
	question, box := l[0], l[1]
	if !question.TextEditable || box.TextEditable || !box.Editable {
		t.Fatalf("text editable: %v, box %v", question.TextEditable, box.TextEditable)
	}
	reply := addRaw(t, doc, "<< /Type /Annot /Subtype /Text /P %P /Rect [100 100 120 120] /Contents (Answer) /IRT "+question.ID+" R >>")
	if l := list(t, reply); len(l) != 3 || l[2].ReplyTo != question.ID {
		t.Fatalf("reply %+v", l)
	}

	text := "Edited"
	edited := apply(t, reply, annots.Draft{Edit: []annots.Edit{{ID: question.ID, Contents: &text}}})
	a := readPDF(t, edited).Page(1).V.Key("Annots").Index(0)
	if a.Key("Contents").Text() != "Edited" || !a.Key("RC").IsNull() {
		t.Fatalf("contents %q, RC %v", a.Key("Contents").Text(), a.Key("RC"))
	}
	if _, err := annots.Apply(bytes.NewReader(reply), int64(len(reply)), annots.Draft{Edit: []annots.Edit{{ID: box.ID, Contents: &text}}}, "", time.Now()); err == nil {
		t.Fatal("a text box's text was changed without redrawing it")
	}

	// Deleting the question deletes its answer; an edit of the answer is
	// then moot.
	gone := apply(t, reply, annots.Draft{Delete: []string{question.ID}, Edit: []annots.Edit{{ID: list(t, reply)[2].ID, Contents: &text}}})
	if l := list(t, gone); len(l) != 1 || l[0].ID != box.ID {
		t.Fatalf("left %+v", l)
	}
}
