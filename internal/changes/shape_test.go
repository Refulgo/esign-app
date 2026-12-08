package changes

import (
	"bytes"
	"fmt"
	"strings"
	"testing"

	"github.com/Refulgo/esign-app/internal/pdfwrite"
	"github.com/Refulgo/esign-app/internal/testutil"
)

// shapeOf runs shapeProblem on what follows base in doc.
func shapeOf(t *testing.T, base, doc []byte) string {
	t.Helper()
	r := bytes.NewReader(doc)
	full, err := open(r, int64(len(doc)))
	if err != nil {
		return "unreadable: " + err.Error()
	}
	return shapeProblem(r, int64(len(doc)), int64(len(base)), int64(startxref(t, base)), full)
}

// The shape writers produce is accepted; anything else is not, whatever it
// would make one parser or the other read.
func TestShape(t *testing.T) {
	base := danglingDoc("")
	update := appendUpdate(t, base, func(u *pdfwrite.Update) {
		u.Add(contentStream("BT /F1 18 Tf 72 700 Td (Added) Tj ET"))
		pg, _ := u.Reader().GetObject(3)
		u.Set(pg.GetPtr(), serializeWith(t, pg, map[string]string{"Rotate": "90"}))
	}, nil)
	tail := string(update[len(base):])
	edit := func(old, new string) []byte {
		t.Helper()
		if !strings.Contains(tail, old) {
			t.Fatalf("%q not in the update", old)
		}
		return append(bytes.Clone(base), strings.Replace(tail, old, new, 1)...)
	}
	if p := shapeOf(t, base, update); p != "" {
		t.Fatalf("a writer's update: %s", p)
	}
	if p := shapeOf(t, base, base); p != "" {
		t.Fatalf("nothing after the signed revision: %s", p)
	}
	length := fmt.Sprintf("/Length %d", len("BT /F1 18 Tf 72 700 Td (Added) Tj ET"))
	for _, tc := range []struct {
		name string
		doc  []byte
		ok   bool
	}{
		{"a writer's comment before startxref", edit("startxref", "%iText-Core-8.0.5\nstartxref"), true},
		{"a comment naming a structure", edit("startxref", "%startxref 1\nstartxref"), false},
		{"a comment naming %%EOF", edit("trailer", "%%EOF\ntrailer"), false},
		{"a stream longer than its /Length", edit(length, fmt.Sprintf("/Length %d", len("BT /F1 18 Tf 72 700 Td (Added) Tj ET")-3)), false},
		{"an unknown trailer entry", edit("trailer\n<<", "trailer\n<< /Foo 1"), false},
		{"/Prev elsewhere", edit("/Prev ", "/Prev 1"), false},
		{"bytes after %%EOF", append(bytes.Clone(update), "junk\n"...), false},
		{"an object after the last %%EOF", append(bytes.Clone(update), "9 0 obj\n1\nendobj\n"...), false},
		{"a second revision", append(bytes.Clone(update), update[len(base):]...), false},
	} {
		if p := shapeOf(t, base, tc.doc); (p == "") != tc.ok {
			t.Errorf("%s: problem %q", tc.name, p)
		}
	}
}

// An update written as a cross-reference stream (its entries decoded here,
// the reader resolving only streams it lists), over a document whose own
// section is one.
func TestShapeXrefStream(t *testing.T) {
	base := testutil.BlankXrefStreamPDF()
	update := appendUpdate(t, base, func(u *pdfwrite.Update) {
		u.Add(contentStream("BT /F1 18 Tf 72 700 Td (Added) Tj ET"))
	}, nil)
	if !bytes.Contains(update[len(base):], []byte("/Type /XRef")) {
		t.Fatal("the update is not a cross-reference stream")
	}
	if p := shapeOf(t, base, update); p != "" {
		t.Fatalf("a writer's update: %s", p)
	}
	// An entry pointing elsewhere than at its object.
	i := bytes.LastIndex(update, []byte(" 0 obj\n<< /Type /XRef"))
	j := bytes.Index(update[i:], []byte("stream\n")) + i + len("stream\n")
	bad := bytes.Clone(update)
	bad[j+5]++ // the first entry's offset, last byte (/W [1 8 2])
	if p := shapeOf(t, base, bad); !strings.Contains(p, "does not point at it") {
		t.Fatalf("an entry pointing elsewhere: %q", p)
	}
}

// An update whose page is redefined in an object stream: accepted when the
// cross-reference entry names the member that holds it, refused when the
// stream lists the page twice (the reader takes the first member, other
// apps the one the entry names) or the entry names another member.
func TestShapeObjectStream(t *testing.T) {
	base := testutil.BlankXrefStreamPDF()
	page := func(contents int) string {
		return fmt.Sprintf("<< /Type /Page /Parent 2 0 R /MediaBox [0 0 595 842] /Resources << /Font << /F1 5 0 R >> >> /Contents %d 0 R >>", contents)
	}
	// update writes content 7, object stream 8 holding members (object 3
	// each) and cross-reference stream 9, whose entry puts object 3 at
	// index idx of stream 8.
	update := func(members []string, idx int) []byte {
		var b bytes.Buffer
		b.Write(base)
		at := map[int]int{}
		at[7] = b.Len()
		fmt.Fprintf(&b, "7 0 obj\n%s\nendobj\n", contentStream("BT /F1 18 Tf 72 700 Td (Other text) Tj ET"))
		var head, body strings.Builder
		for _, m := range members {
			fmt.Fprintf(&head, "3 %d ", body.Len())
			body.WriteString(m + "\n")
		}
		data := head.String() + body.String()
		at[8] = b.Len()
		fmt.Fprintf(&b, "8 0 obj\n<< /Type /ObjStm /N %d /First %d /Length %d >>\nstream\n%s\nendstream\nendobj\n", len(members), head.Len(), len(data), data)
		at[9] = b.Len()
		row := func(typ byte, f2, f3 int) []byte {
			return []byte{typ, byte(f2 >> 24), byte(f2 >> 16), byte(f2 >> 8), byte(f2), byte(f3 >> 8), byte(f3)}
		}
		var rows []byte
		rows = append(rows, row(2, 8, idx)...)
		for _, n := range []int{7, 8, 9} {
			rows = append(rows, row(1, at[n], 0)...)
		}
		fmt.Fprintf(&b, "9 0 obj\n<< /Type /XRef /Size 10 /W [1 4 2] /Index [3 1 7 3] /Root 1 0 R /Prev %d /Length %d >>\nstream\n", startxref(t, base), len(rows))
		b.Write(rows)
		fmt.Fprintf(&b, "\nendstream\nendobj\nstartxref\n%d\n%%%%EOF\n", at[9])
		return b.Bytes()
	}
	one := update([]string{page(7)}, 0)
	if p := shapeOf(t, base, one); p != "" {
		t.Fatalf("a page in an object stream: %s", p)
	}
	expectAfter(t, "a page in an object stream", one, len(base), certifiedNoChanges, Forbidden, PageContent)
	for _, tc := range []struct {
		name string
		doc  []byte
		want string
	}{
		{"the page twice", update([]string{page(4), page(7)}, 1), "listed twice"},
		{"another member", update([]string{page(7)}, 1), "does not point at it"},
	} {
		if p := shapeOf(t, base, tc.doc); !strings.Contains(p, tc.want) {
			t.Errorf("%s: problem %q", tc.name, p)
		}
		expectAfter(t, tc.name, tc.doc, len(base), certifiedNoChanges, Forbidden, Other)
	}
}
