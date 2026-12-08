package changes

import (
	"bytes"
	"testing"

	"github.com/Refulgo/esign-app/internal/pdfsig"
	"github.com/Refulgo/esign-app/internal/testutil"
)

// classify reports the changes after the first signature, with the policy
// its own /Reference sets.
func classify(t *testing.T, doc []byte) Report {
	t.Helper()
	fields, err := pdfsig.Read(bytes.NewReader(doc), int64(len(doc)))
	if err != nil {
		t.Fatal(err)
	}
	var first *pdfsig.Field
	for i := range fields {
		if fields[i].Signed {
			first = &fields[i]
			break
		}
	}
	if first == nil {
		t.Fatal("no signature")
	}
	p := Policy{MDP: first.MDP}
	if first.Lock != nil {
		p.Locks = append(p.Locks, first.Lock)
	}
	rep, err := Classify(bytes.NewReader(doc), int64(len(doc)), first.End, p)
	if err != nil {
		t.Fatal(err)
	}
	return rep
}

func kinds(r Report) []string {
	var out []string
	for _, c := range r.Changes {
		out = append(out, c.Kind)
	}
	return out
}

func expect(t *testing.T, name string, doc []byte, verdict string, kind string) {
	t.Helper()
	r := classify(t, doc)
	if r.Verdict != verdict {
		t.Errorf("%s: verdict %s, want %s (%v)", name, r.Verdict, verdict, r.Changes)
	}
	found := kind == ""
	for _, c := range r.Changes {
		found = found || c.Kind == kind
	}
	if !found {
		t.Errorf("%s: no %s change in %v", name, kind, kinds(r))
	}
}

func TestApprovalSignature(t *testing.T) {
	p := testutil.NewPKI(t)
	signed := p.Sign(t, testutil.BlankFormPDF(), testutil.SignOptions{})

	expect(t, "untouched", signed, None, "")
	expect(t, "page edit", testutil.EditPageContent(t, signed), Disallowed, PageContent)
	expect(t, "comment", testutil.AddAnnotation(t, signed), Allowed, Annotation)
	expect(t, "form fill", testutil.FillField(t, signed, "Name", "Ana"), Allowed, FormFill)
	expect(t, "second signature", p.Sign(t, signed, testutil.SignOptions{Rect: [4]float64{300, 600, 500, 660}}), Allowed, Signature)
	expect(t, "new form field", testutil.AddTextField(t, signed), Allowed, FormField)
	expect(t, "rewritten signature", testutil.RewriteSigDict(t, signed), Forbidden, SignatureRewritten)
	expect(t, "validation data", testutil.AddDSS(t, signed, [][]byte{{1, 2, 3}}, nil, nil), Allowed, DSS)
}

// Later revisions shaped to pass as allowed changes.
func TestDisguisedChanges(t *testing.T) {
	p := testutil.NewPKI(t)
	signed := p.Sign(t, testutil.BlankFormPDF(), testutil.SignOptions{})

	expect(t, "content relabelled as metadata", testutil.RelabelContentAsMetadata(t, signed), Disallowed, PageContent)
	expect(t, "content freed", testutil.FreePageContent(t, signed), Disallowed, PageContent)
	expect(t, "edit hidden behind a DSS update", testutil.HiddenSection(t, signed), Disallowed, PageContent)
	expect(t, "signature widget moved", testutil.EditSignatureWidget(t, signed), Disallowed, SignedFieldChanged)

	certified := p.Sign(t, testutil.BlankFormPDF(), testutil.SignOptions{Certify: 2, Invisible: true})
	expect(t, "certified, content relabelled", testutil.RelabelContentAsMetadata(t, certified), Forbidden, PageContent)
}

func TestCertificationSignature(t *testing.T) {
	p := testutil.NewPKI(t)
	for _, tc := range []struct {
		mdp                   int
		fill, comment, second string // second: also validation data, as Acrobat judges it
	}{
		{1, Forbidden, Forbidden, Forbidden},
		{2, Allowed, Forbidden, Allowed},
		{3, Allowed, Allowed, Allowed},
	} {
		signed := p.Sign(t, testutil.BlankFormPDF(), testutil.SignOptions{Certify: tc.mdp, Invisible: true})
		expect(t, "fill", testutil.FillField(t, signed, "Name", "Ana"), tc.fill, FormFill)
		expect(t, "comment", testutil.AddAnnotation(t, signed), tc.comment, Annotation)
		expect(t, "second signature", p.Sign(t, signed, testutil.SignOptions{Rect: [4]float64{300, 600, 500, 660}}), tc.second, Signature)
		expect(t, "page edit", testutil.EditPageContent(t, signed), Forbidden, PageContent)
		// Filling and signing fields is allowed, creating them is not.
		expect(t, "new form field", testutil.AddTextField(t, signed), Forbidden, FormField)
		expect(t, "validation data", testutil.AddDSS(t, signed, [][]byte{{1}}, nil, nil), tc.second, DSS)
		expect(t, "inline annotation", testutil.AddInlineAnnotation(t, signed), tc.comment, Annotation)
		expect(t, "inline annotation, indirect array", testutil.AddInlineAnnotation(t, p.Sign(t, testutil.IndirectAnnots(t, testutil.BlankFormPDF()), testutil.SignOptions{Certify: tc.mdp, Invisible: true})), tc.comment, Annotation)
	}
}

func TestLocks(t *testing.T) {
	l := &pdfsig.Lock{Action: "Include", Fields: []string{"Name"}}
	if !l.Locks("Name") || l.Locks("Other") {
		t.Fatal("Include")
	}
	l.Action = "Exclude"
	if l.Locks("Name") || !l.Locks("Other") {
		t.Fatal("Exclude")
	}
	p := Policy{Locks: []*pdfsig.Lock{{Action: "All"}}}
	if allowed(FormFill, "Name", p) || !forbidden(Change{Kind: FormFill, Field: "Name"}, p) {
		t.Fatal("locked fill allowed")
	}
}

// A page whose /Annots is an object of its own: rewriting that array in
// place is judged by the entries it gains and loses.
func TestIndirectAnnots(t *testing.T) {
	p := testutil.NewPKI(t)
	base := testutil.IndirectAnnots(t, testutil.BlankFormPDF())

	signed := p.Sign(t, base, testutil.SignOptions{Invisible: true})
	commented := testutil.AppendAnnotation(t, signed)
	expect(t, "approval, comment", commented, Allowed, Annotation)

	certified := p.Sign(t, base, testutil.SignOptions{Certify: 2, Invisible: true})
	expect(t, "P=2, comment", testutil.AppendAnnotation(t, certified), Forbidden, Annotation)
	expect(t, "P=3, comment", testutil.AppendAnnotation(t, p.Sign(t, base, testutil.SignOptions{Certify: 3, Invisible: true})), Allowed, Annotation)

	// Removing it again, from the array in place.
	again := p.Sign(t, commented, testutil.SignOptions{Rect: [4]float64{300, 600, 500, 660}})
	r := classify(t, testutil.RemoveAnnotations(t, again))
	removed := false
	for _, c := range r.Changes {
		removed = removed || c.Kind == Annotation && c.Label == "Comment removed"
	}
	if !removed {
		t.Errorf("removal not reported: %v", r.Changes)
	}
}

// After a signature on a dynamic XFA form, its data may be filled in and
// its signature fields readied and signed, but fields filled in outside
// the data are a change Acrobat reports.
func TestXFAPolicy(t *testing.T) {
	p := Policy{XFA: true}
	for kind, want := range map[string]bool{
		XFAData:             true,
		SignatureAppearance: true,
		Signature:           true,
		FormFill:            false,
		Annotation:          false,
		DSS:                 false,
	} {
		if got := p.Allows(kind, "form1[0].f[0]"); got != want {
			t.Errorf("%s: allowed %v, want %v", kind, got, want)
		}
	}
	if !(Policy{}).Allows(FormFill, "f") {
		t.Error("filling in without an XFA signature")
	}
}
