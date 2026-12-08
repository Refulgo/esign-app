package changes_test

import (
	"bytes"
	"fmt"
	"os"
	"regexp"
	"strconv"
	"testing"

	"github.com/Refulgo/esign-app/internal/changes"
	"github.com/Refulgo/esign-app/internal/pdfsig"
	"github.com/Refulgo/esign-app/internal/testutil"
)

const inlDir = "/tmp/refulgo-audit/pass11"

func iStrm(s string) string {
	return fmt.Sprintf("<< /Length %d >>\nstream\n%s\nendstream", len(s), s)
}

func iLastStartxref(d []byte) int64 {
	m := regexp.MustCompile(`startxref\s+(\d+)`).FindAllSubmatch(d, -1)
	n, _ := strconv.ParseInt(string(m[len(m)-1][1]), 10, 64)
	return n
}

func iBase() []byte {
	var b bytes.Buffer
	b.WriteString("%PDF-1.7\n")
	objs := []string{
		"<< /Type /Catalog /Pages 2 0 R >>",
		"<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
		"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 595 842] /Resources << /Font << /F1 5 0 R >> >> /Contents 4 0 R >>",
		iStrm("BT /F1 18 Tf 72 760 Td (What the signer saw) Tj ET"),
		"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>",
	}
	off := make([]int, 7)
	for i, o := range objs {
		off[i+1] = b.Len()
		fmt.Fprintf(&b, "%d 0 obj\n%s\nendobj\n", i+1, o)
	}
	x := b.Len()
	var rows []byte
	push := func(t, f2, f3 int) {
		rows = append(rows, byte(t), byte(f2>>16), byte(f2>>8), byte(f2), byte(f3>>8), byte(f3))
	}
	push(0, 0, 65535)
	for i := 1; i <= 5; i++ {
		push(1, off[i], 0)
	}
	push(1, x, 0)
	fmt.Fprintf(&b, "6 0 obj\n<< /Type /XRef /Size 7 /W [1 3 2] /Root 1 0 R /Length %d >>\nstream\n", len(rows))
	b.Write(rows)
	b.WriteString("\nendstream\nendobj\n")
	fmt.Fprintf(&b, "startxref\n%d\n%%%%EOF\n", x)
	return b.Bytes()
}

// iObjStm packs one member (object num) whose raw dict body is given verbatim,
// so the member's inline values are exactly these bytes.
func iObjStm(num int, body string) string {
	hdr := fmt.Sprintf("%d 0 ", num)
	data := hdr + body + " "
	return fmt.Sprintf("<< /Type /ObjStm /N 1 /First %d /Length %d >>\nstream\n%s\nendstream", len(hdr), len(data), data)
}

// iUpdate appends one xref-stream revision carrying the evil content object C,
// the object stream OS (member = object 3, body given), and a type-2 xref
// entry placing object 3 in OS at index 0.
func iUpdate(base []byte, body string) []byte {
	C, OS, X := 60, 61, 62
	d := append(bytes.Clone(base), '\n')
	prev := iLastStartxref(base)
	off := map[int]int{}
	write := func(n int, s string) {
		off[n] = len(d)
		d = append(d, fmt.Sprintf("%d 0 obj\n%s\nendobj\n", n, s)...)
	}
	write(C, iStrm("BT /F1 18 Tf 72 760 Td (EVIL inline) Tj ET"))
	write(OS, iObjStm(3, body))
	xoff := len(d)
	var raw []byte
	push := func(t, f2, f3 int) {
		raw = append(raw, byte(t), byte(f2>>16), byte(f2>>8), byte(f2), byte(f3>>8), byte(f3))
	}
	// entries in /Index order: C, OS, 3, X
	push(1, off[C], 0)
	push(1, off[OS], 0)
	push(2, OS, 0) // object 3, member index 0 of OS
	push(1, xoff, 0)
	index := fmt.Sprintf("%d 1 %d 1 3 1 %d 1", C, OS, X)
	dict := fmt.Sprintf("<< /Type /XRef /Size 63 /W [1 3 2] /Index [%s] /Root 10 0 R /Prev %d /Length %d >>", index, prev, len(raw))
	d = append(d, fmt.Sprintf("%d 0 obj\n%s\nstream\n", X, dict)...)
	d = append(d, raw...)
	d = append(d, "\nendstream\nendobj\n"...)
	d = append(d, fmt.Sprintf("startxref\n%d\n%%%%EOF\n", xoff)...)
	return d
}

func iRun(t *testing.T, name, body string) {
	os.MkdirAll(inlDir, 0o755)
	pki := testutil.NewPKI(t)
	signed := pki.Sign(t, iBase(), testutil.SignOptions{Certify: 1, Invisible: true})
	doc := iUpdate(signed, body)
	os.WriteFile(inlDir+"/"+name, doc, 0o644)
	fields, _ := pdfsig.Read(bytes.NewReader(doc), int64(len(doc)))
	var end int64
	for _, fl := range fields {
		if fl.Signed {
			end = fl.End
		}
	}
	rep, err := changes.Classify(bytes.NewReader(doc), int64(len(doc)), end, changes.Policy{MDP: 1})
	if err != nil {
		t.Logf("%-30s CLASSIFY-ERR %v", name, err)
		return
	}
	l := ""
	for _, c := range rep.Changes {
		l += " | " + c.Label
	}
	t.Logf("%-30s verdict=%s%s", name, rep.Verdict, l)
}

// page body with the given raw /Contents clause(s). benign content = obj 4,
// evil = obj 60.
const iPagePrefix = "<< /Type /Page /Parent 2 0 R /MediaBox [0 0 595 842] /Resources << /Font << /F1 5 0 R >> >> "

func TestInline(t *testing.T) {
	cases := []struct{ name, body string }{
		// A: plain /Contents benign, then a #-encoded duplicate key (#65='e')
		// evil and last. A parser that decodes # in names sees /Contents twice.
		{"name-hex-dup-evillast.pdf", iPagePrefix + "/Contents 4 0 R /Cont#65nts 60 0 R >>"},
		// A2: #-encoded evil first, plain benign last.
		{"name-hex-dup-benignlast.pdf", iPagePrefix + "/Cont#65nts 60 0 R /Contents 4 0 R >>"},
		// B: a single fully #-encoded key pointing at evil, no plain /Contents.
		{"name-hex-only.pdf", iPagePrefix + "/#43#6f#6e#74#65#6e#74#73 60 0 R >>"},
		// C: number-format reference tricks for the evil object.
		{"num-leadingzero.pdf", iPagePrefix + "/Contents 0060 0 R >>"},
		{"num-gen-leadingzero.pdf", iPagePrefix + "/Contents 60 00 R >>"},
		// D: a comment interrupting the reference tokens.
		{"ref-with-comment.pdf", iPagePrefix + "/Contents 60 %x\n0 R >>"},
		// E: string-escape decoy key alongside a benign /Contents (inert check).
		{"string-escape-decoy.pdf", iPagePrefix + "/Contents 4 0 R /Note (a\\051b\\134c) >>"},
	}
	for _, c := range cases {
		iRun(t, c.name, c.body)
	}
}

// TestInlineEdge probes #-codes most likely to split a parser: NUL and
// delimiter bytes in the duplicate /Contents key, benign plain first and the
// encoded evil key last. A bypass would be validator=none with PDF.js evil.
func TestInlineEdge(t *testing.T) {
	codes := []struct{ name, hex string }{
		{"nul", "#00"},
		{"tab", "#09"},
		{"space", "#20"},
		{"hash", "#23"},
		{"slash", "#2f"},
		{"paren", "#28"},
		{"lt", "#3c"},
	}
	for _, c := range codes {
		// evil last, encoded trailing code appended to a full "Contents".
		body := iPagePrefix + "/Contents 4 0 R /Contents" + c.hex + " 60 0 R >>"
		iRun(t, "edge-"+c.name+".pdf", body)
	}
}
