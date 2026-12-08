package changes

import (
	"bytes"
	"fmt"
	"maps"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/Refulgo/esign-app/internal/pdfwrite"
	"github.com/Refulgo/esign-app/internal/testutil"
	"github.com/digitorus/pdf"
)

// Later revisions that change what the document shows without rewriting
// any object of the signed revision's roles.

// appendUpdate appends one incremental update to doc; tail, when set,
// edits the update's bytes (its trailer) before they are appended.
func appendUpdate(t *testing.T, doc []byte, edit func(u *pdfwrite.Update), tail func(u *pdfwrite.Update, b []byte) []byte) []byte {
	t.Helper()
	u, err := pdfwrite.NewUpdate(bytes.NewReader(doc), int64(len(doc)))
	if err != nil {
		t.Fatal(err)
	}
	edit(u)
	b, err := u.Bytes()
	if err != nil {
		t.Fatal(err)
	}
	if tail != nil {
		b = tail(u, b)
	}
	return append(bytes.Clone(doc), b...)
}

func serializeWith(t *testing.T, v pdf.Value, repl map[string]string) string {
	t.Helper()
	s, err := pdfwrite.SerializeWith(v, repl)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

// buildDoc writes a document of the objects, numbered from 1 (the catalog).
func buildDoc(objects ...string) []byte {
	var d pdfwrite.Document
	for _, o := range objects {
		d.Add(o)
	}
	return d.Bytes(1, "")
}

// after classifies the changes after the revision ending at end.
func after(t *testing.T, doc []byte, end int, p Policy) Report {
	t.Helper()
	rep, err := Classify(bytes.NewReader(doc), int64(len(doc)), int64(end), p)
	if err != nil {
		t.Fatal(err)
	}
	return rep
}

func expectAfter(t *testing.T, name string, doc []byte, end int, p Policy, verdict, kind string) {
	t.Helper()
	r := after(t, doc, end, p)
	if r.Verdict != verdict {
		t.Errorf("%s: verdict %s, want %s (%v)", name, r.Verdict, verdict, r.Changes)
	}
	if kind != "" && !slices.ContainsFunc(r.Changes, func(c Change) bool { return c.Kind == kind }) {
		t.Errorf("%s: no %s change in %v", name, kind, kinds(r))
	}
}

const pageText = "BT /F1 18 Tf 72 760 Td (Signed text) Tj ET"

func contentStream(s string) string {
	return fmt.Sprintf("<< /Length %d >>\nstream\n%s\nendstream", len(s), s)
}

// A page tree node's attributes are inherited by its pages.
func TestInheritedPageAttributes(t *testing.T) {
	p := testutil.NewPKI(t)
	signed := p.Sign(t, testutil.BlankFormPDF(), testutil.SignOptions{})

	for _, tc := range []struct {
		name string
		repl func(u *pdfwrite.Update) map[string]string
	}{
		{"cropped and rotated", func(*pdfwrite.Update) map[string]string {
			return map[string]string{"CropBox": "[0 0 10 10]", "Rotate": "180"}
		}},
		{"inherited font", func(u *pdfwrite.Update) map[string]string {
			f := u.Add("<< /Type /Font /Subtype /Type1 /BaseFont /Courier >>")
			return map[string]string{"Resources": "<< /Font << /F9 " + pdfwrite.Ref(f) + " >> >>"}
		}},
	} {
		doc := appendUpdate(t, signed, func(u *pdfwrite.Update) {
			node := u.Reader().Trailer().Key("Root").Key("Pages")
			u.Set(node.GetPtr(), serializeWith(t, node, tc.repl(u)))
		}, nil)
		expect(t, tc.name, doc, Disallowed, PageContent)
	}
}

// A trailer naming a new catalog, which shows the page twice and runs an
// action on opening.
func TestCatalogReplaced(t *testing.T) {
	p := testutil.NewPKI(t)
	signed := p.Sign(t, testutil.BlankFormPDF(), testutil.SignOptions{})

	doc := appendUpdate(t, signed, func(u *pdfwrite.Update) {
		root := u.Reader().Trailer().Key("Root")
		page := pdfwrite.Ref(u.Reader().Page(1).V.GetPtr())
		pages := u.Add(fmt.Sprintf("<< /Type /Pages /Kids [%s %s] /Count 2 >>", page, page))
		u.Add(serializeWith(t, root, map[string]string{"Pages": pdfwrite.Ref(pages), "OpenAction": "[" + page + " /Fit]"}))
	}, func(u *pdfwrite.Update, b []byte) []byte {
		// The catalog is the last object added.
		var last int
		for _, m := range regexp.MustCompile(`(?m)^(\d+) 0 obj`).FindAllSubmatch(b, -1) {
			last, _ = strconv.Atoi(string(m[1]))
		}
		return bytes.Replace(b, []byte("/Root "+pdfwrite.Ref(u.Root())), []byte(fmt.Sprintf("/Root %d 0 R", last)), 1)
	})
	r := classify(t, doc)
	if r.Verdict != Disallowed || !slices.Contains(kinds(r), Catalog) || !slices.Contains(kinds(r), Pages) {
		t.Errorf("verdict %s, changes %v", r.Verdict, r.Changes)
	}
}

// classicEntries reads the in-use entries of every classic cross-reference
// section of doc, the newest winning: object → "offset generation".
func classicEntries(t *testing.T, doc []byte) map[int]string {
	t.Helper()
	out := map[int]string{}
	for _, m := range regexp.MustCompile(`(?s)\nxref\s(.*?)trailer`).FindAllSubmatch(doc, -1) {
		f := strings.Fields(string(m[1]))
		for i := 0; i+1 < len(f); {
			first, _ := strconv.Atoi(f[i])
			n, _ := strconv.Atoi(f[i+1])
			i += 2
			for k := 0; k < n && i+2 < len(f); k, i = k+1, i+3 {
				if f[i+2] == "n" {
					out[first+k] = f[i] + " " + f[i+1]
				}
			}
		}
	}
	if len(out) == 0 {
		t.Fatal("no classic cross-reference sections")
	}
	return out
}

func startxref(t *testing.T, doc []byte) int {
	t.Helper()
	m := regexp.MustCompile(`startxref\s+(\d+)\s+%%EOF\s*$`).FindSubmatch(doc)
	if m == nil {
		t.Fatal("no startxref")
	}
	n, _ := strconv.Atoi(string(m[1]))
	return n
}

// An update listing every object of the signed revision again but the
// page content, whose /Prev skips back to the revision before the one the
// content was changed in: the content shown is the older one.
func TestRevertedRevision(t *testing.T) {
	p := testutil.NewPKI(t)
	base := testutil.BlankFormPDF()
	baseStart := startxref(t, base)
	content := pdfwrite.Ref(mustReader(t, base).Page(1).V.Key("Contents").GetPtr())
	second := appendUpdate(t, base, func(u *pdfwrite.Update) {
		u.Set(u.Reader().Page(1).V.Key("Contents").GetPtr(), contentStream("BT /F1 18 Tf 72 760 Td (Second version) Tj ET"))
	}, nil)
	signed := p.Sign(t, second, testutil.SignOptions{})
	root := pdfwrite.Ref(mustReader(t, signed).Trailer().Key("Root").GetPtr())

	section := func(prev int) []byte {
		entries := classicEntries(t, signed)
		var b bytes.Buffer
		b.WriteString("xref\n0 1\n0000000000 65535 f \n")
		size := 0
		for _, oid := range slices.Sorted(maps.Keys(entries)) {
			size = max(size, oid+1)
			if fmt.Sprintf("%d 0 R", oid) == content {
				continue
			}
			f := strings.Fields(entries[oid])
			off, _ := strconv.Atoi(f[0])
			gen, _ := strconv.Atoi(f[1])
			fmt.Fprintf(&b, "%d 1\n%010d %05d n \n", oid, off, gen)
		}
		xref := len(signed) + 1
		return fmt.Appendf(append(bytes.Clone(signed), '\n'), "%strailer\n<< /Size %d /Root %s /Prev %d >>\nstartxref\n%d\n%%%%EOF\n", b.String(), size, root, prev, xref)
	}

	reverted := section(baseStart)
	if got := string(mustReader(t, reverted).Page(1).V.Key("Contents").Data()); !strings.Contains(got, "Refulgo eSign test document") {
		t.Fatalf("the update does not revert the content: %q", got)
	}
	expect(t, "reverted", reverted, Disallowed, PageContent)
	// The same section, chained to the signed revision: nothing changes.
	expect(t, "chained", section(startxref(t, signed)), None, "")
}

func mustReader(t *testing.T, doc []byte) *pdf.Reader {
	t.Helper()
	r, err := pdf.NewReader(bytes.NewReader(doc), int64(len(doc)))
	if err != nil {
		t.Fatal(err)
	}
	return r
}

// A page referring to an object the signed revision does not define: a
// later update defining it changes what the page shows.
func TestDanglingReference(t *testing.T) {
	for _, tc := range []struct {
		name, contents, resources, added string
	}{
		{"content stream", "[4 0 R 6 0 R]", "<< /Font << /F1 5 0 R >> >>", contentStream("0 0 595 842 re f")},
		{"form XObject", "4 0 R", "<< /Font << /F1 5 0 R >> /XObject << /X1 6 0 R >> >>",
			"<< /Type /XObject /Subtype /Form /BBox [0 0 595 842] /Length 16 >>\nstream\n0 0 595 842 re f\nendstream"},
		{"font", "4 0 R", "<< /Font << /F1 5 0 R /F2 6 0 R >> >>", "<< /Type /Font /Subtype /Type1 /BaseFont /Courier >>"},
	} {
		doc := buildDoc(
			"<< /Type /Catalog /Pages 2 0 R >>",
			"<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
			"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 595 842] /Resources "+tc.resources+" /Contents "+tc.contents+" >>",
			contentStream(pageText),
			"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>",
		)
		later := appendUpdate(t, doc, func(u *pdfwrite.Update) {
			if n := u.Add(tc.added); n.GetID() != 6 {
				t.Fatalf("added object %d", n.GetID())
			}
		}, nil)
		expectAfter(t, tc.name, later, len(doc), Policy{}, Disallowed, PageContent)
		expectAfter(t, tc.name+", certified", later, len(doc), Policy{MDP: 2}, Forbidden, PageContent)
	}
}

// An object a page draws, listed as validation data too, is still what
// the page draws.
func TestDSSListsPageFont(t *testing.T) {
	doc := buildDoc(
		"<< /Type /Catalog /Pages 2 0 R /DSS << /Certs [5 0 R] >> >>",
		"<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
		"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 595 842] /Resources << /Font << /F1 5 0 R >> >> /Contents 4 0 R >>",
		contentStream(pageText),
		"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>",
	)
	later := appendUpdate(t, doc, func(u *pdfwrite.Update) {
		u.Set(pdf.NewPtr(5, 0), "<< /Type /Font /Subtype /Type1 /BaseFont /Courier >>")
	}, nil)
	expectAfter(t, "font listed as validation data", later, len(doc), Policy{}, Disallowed, PageContent)
}

// /Ff 0 and /Q 0 repeat the default only when nothing is inherited: a
// kid's 0 overriding its parent's (or the form's) value is a change when
// dropped. The read-only flag and a dropped default are not.
func TestInheritedFieldEntries(t *testing.T) {
	doc := buildDoc(
		"<< /Type /Catalog /Pages 2 0 R /AcroForm << /Fields [6 0 R 8 0 R 9 0 R] /Q 1 >> >>",
		"<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
		"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 595 842] /Resources << /Font << /F1 5 0 R >> >> /Contents 4 0 R /Annots [7 0 R 8 0 R 9 0 R] >>",
		contentStream(pageText),
		"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>",
		"<< /FT /Tx /T (Parent) /Ff 4096 /Kids [7 0 R] >>",
		"<< /Type /Annot /Subtype /Widget /Parent 6 0 R /Ff 0 /Rect [72 700 300 720] /P 3 0 R >>",
		"<< /Type /Annot /Subtype /Widget /FT /Tx /T (Aligned) /Q 0 /Rect [72 650 300 670] /P 3 0 R >>",
		"<< /Type /Annot /Subtype /Widget /FT /Tx /T (Plain) /Ff 0 /Rect [72 600 300 620] /P 3 0 R >>",
	)
	edit := func(oid uint32, repl map[string]string) []byte {
		return appendUpdate(t, doc, func(u *pdfwrite.Update) {
			v, err := u.Reader().GetObject(oid)
			if err != nil {
				t.Fatal(err)
			}
			u.Set(v.GetPtr(), serializeWith(t, v, repl))
		}, nil)
	}
	locked := Policy{MDP: 1}
	for _, tc := range []struct {
		name    string
		oid     uint32
		repl    map[string]string
		verdict string
	}{
		{"kid's /Ff 0 dropped", 7, map[string]string{"Ff": ""}, Forbidden},
		{"kid's /Ff 0 set to the parent's", 7, map[string]string{"Ff": "4096"}, Forbidden},
		{"field's /Q 0 dropped", 8, map[string]string{"Q": ""}, Forbidden},
		{"field's /Ff 0 dropped", 9, map[string]string{"Ff": ""}, None},
		{"field made read-only", 9, map[string]string{"Ff": "1"}, None},
		{"kid made read-only", 7, map[string]string{"Ff": "1"}, None},
		{"parent made read-only", 6, map[string]string{"Ff": "4097"}, None},
	} {
		expectAfter(t, tc.name, edit(tc.oid, tc.repl), len(doc), locked, tc.verdict, "")
	}
}
