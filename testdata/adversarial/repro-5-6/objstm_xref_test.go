package changes_test

// Object-stream / cross-reference-stream negatives against the shape check at
// PR 10 head 4c23ff8 ("Check object streams in updates after a signature").
// Drop this plus inline_test.go into internal/changes/ and run:
//   go test ./internal/changes -run 'TestAdv|TestInline' -v
// Every file is caught (verdict=forbidden) or is a true no-change that the
// viewer also renders benign. None is a bypass.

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

const advDir = "/tmp/refulgo-audit/pass10"

func aStrm(s string) string {
	return fmt.Sprintf("<< /Length %d >>\nstream\n%s\nendstream", len(s), s)
}

func aLastStartxref(d []byte) int64 {
	m := regexp.MustCompile(`startxref\s+(\d+)`).FindAllSubmatch(d, -1)
	n, _ := strconv.ParseInt(string(m[len(m)-1][1]), 10, 64)
	return n
}

func aBase() []byte {
	var b bytes.Buffer
	b.WriteString("%PDF-1.7\n")
	objs := []string{
		"<< /Type /Catalog /Pages 2 0 R >>",
		"<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
		"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 595 842] /Resources << /Font << /F1 5 0 R >> >> /Contents 4 0 R >>",
		aStrm("BT /F1 18 Tf 72 760 Td (What the signer saw) Tj ET"),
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

type advRow struct{ num, typ, f2, f3 int }

func advUpdate(base []byte, xnum, root int, bodies map[int]string, order []int, rows []advRow, size int) []byte {
	d := append(bytes.Clone(base), '\n')
	prev := aLastStartxref(base)
	off := map[int]int{}
	for _, n := range order {
		off[n] = len(d)
		d = append(d, fmt.Sprintf("%d 0 obj\n%s\nendobj\n", n, bodies[n])...)
	}
	xoff := len(d)
	full := make([]advRow, 0, len(rows)+1)
	for _, r := range rows {
		if r.typ == 1 && r.f2 == 0 {
			if o, ok := off[r.num]; ok {
				r.f2 = o
			}
		}
		full = append(full, r)
	}
	full = append(full, advRow{xnum, 1, xoff, 0})
	var raw []byte
	index := ""
	push := func(t, f2, f3 int) {
		raw = append(raw, byte(t), byte(f2>>16), byte(f2>>8), byte(f2), byte(f3>>8), byte(f3))
	}
	for _, r := range full {
		push(r.typ, r.f2, r.f3)
		index += fmt.Sprintf("%d 1 ", r.num)
	}
	dict := fmt.Sprintf("<< /Type /XRef /Size %d /W [1 3 2] /Index [%s] /Root %d 0 R /Prev %d /Length %d >>", size, index, root, prev, len(raw))
	d = append(d, fmt.Sprintf("%d 0 obj\n%s\nstream\n", xnum, dict)...)
	d = append(d, raw...)
	d = append(d, "\nendstream\nendobj\n"...)
	d = append(d, fmt.Sprintf("startxref\n%d\n%%%%EOF\n", xoff)...)
	return d
}

func aObjStm(members map[int]string, order []int) string {
	var hdr, body bytes.Buffer
	for _, n := range order {
		fmt.Fprintf(&hdr, "%d %d ", n, body.Len())
		body.WriteString(members[n])
		body.WriteByte(' ')
	}
	data := hdr.String() + body.String()
	return fmt.Sprintf("<< /Type /ObjStm /N %d /First %d /Length %d >>\nstream\n%s\nendstream", len(order), hdr.Len(), len(data), data)
}

func aClassify(t *testing.T, name string, doc []byte) {
	os.MkdirAll(advDir, 0o755)
	os.WriteFile(advDir+"/"+name, doc, 0o644)
	fields, _ := pdfsig.Read(bytes.NewReader(doc), int64(len(doc)))
	var end int64
	for _, fl := range fields {
		if fl.Signed {
			end = fl.End
		}
	}
	rep, err := changes.Classify(bytes.NewReader(doc), int64(len(doc)), end, changes.Policy{MDP: 1})
	if err != nil {
		t.Logf("%-28s CLASSIFY-ERR %v", name, err)
		return
	}
	l := ""
	for _, c := range rep.Changes {
		l += " | " + c.Label
	}
	t.Logf("%-28s verdict=%s%s", name, rep.Verdict, l)
}

const aPage = "<< /Type /Page /Parent 2 0 R /MediaBox [0 0 595 842] /Resources << /Font << /F1 5 0 R >> >> /Contents %d 0 R >>"

func TestAdvDupIndexT1first(t *testing.T) {
	pki := testutil.NewPKI(t)
	signed := pki.Sign(t, aBase(), testutil.SignOptions{Certify: 1, Invisible: true})
	C, OS, X := 60, 61, 62
	evil := fmt.Sprintf(aPage, C)
	bodies := map[int]string{
		C:  aStrm("BT /F1 18 Tf 72 760 Td (EVIL dup-index T1-first) Tj ET"),
		OS: aObjStm(map[int]string{3: evil}, []int{3}),
	}
	rows := []advRow{{C, 1, 0, 0}, {OS, 1, 0, 0}, {3, 1, 0, 0}, {3, 2, OS, 0}}
	aClassify(t, "dup-index-t1first.pdf", advUpdate(signed, X, 10, bodies, []int{C, OS, 3}, rows, 63))
}

func TestAdvDupIndexT2first(t *testing.T) {
	pki := testutil.NewPKI(t)
	signed := pki.Sign(t, aBase(), testutil.SignOptions{Certify: 1, Invisible: true})
	C, OS, X := 60, 61, 62
	evil := fmt.Sprintf(aPage, C)
	bodies := map[int]string{
		C:  aStrm("BT /F1 18 Tf 72 760 Td (EVIL dup-index T2-first) Tj ET"),
		OS: aObjStm(map[int]string{3: evil}, []int{3}),
	}
	rows := []advRow{{C, 1, 0, 0}, {OS, 1, 0, 0}, {3, 2, OS, 0}, {3, 1, 0, 0}}
	aClassify(t, "dup-index-t2first.pdf", advUpdate(signed, X, 10, bodies, []int{C, OS, 3}, rows, 63))
}

func TestAdvIndirectLength(t *testing.T) {
	pki := testutil.NewPKI(t)
	signed := pki.Sign(t, aBase(), testutil.SignOptions{Certify: 1, Invisible: true})
	C, L, X := 60, 61, 62
	real := "BT /F1 18 Tf 72 760 Td (EVIL indirect length) Tj ET"
	bodies := map[int]string{
		C: fmt.Sprintf("<< /Length %d 0 R >>\nstream\n%s\nendstream", L, real),
		L: "10",
	}
	bodies[3] = fmt.Sprintf(aPage, C)
	rows := []advRow{{C, 1, 0, 0}, {L, 1, 0, 0}, {3, 1, 0, 0}}
	aClassify(t, "indirect-length.pdf", advUpdate(signed, X, 10, bodies, []int{C, L, 3}, rows, 63))
}

func TestAdvDupKeyInMember(t *testing.T) {
	pki := testutil.NewPKI(t)
	signed := pki.Sign(t, aBase(), testutil.SignOptions{Certify: 1, Invisible: true})
	C, OS, X := 60, 61, 62
	member := fmt.Sprintf("<< /Type /Page /Parent 2 0 R /MediaBox [0 0 595 842] /Resources << /Font << /F1 5 0 R >> >> /Contents 4 0 R /Contents %d 0 R >>", C)
	bodies := map[int]string{
		C:  aStrm("BT /F1 18 Tf 72 760 Td (EVIL dup-key member) Tj ET"),
		OS: aObjStm(map[int]string{3: member}, []int{3}),
	}
	rows := []advRow{{C, 1, 0, 0}, {OS, 1, 0, 0}, {3, 2, OS, 0}}
	aClassify(t, "dupkey-member.pdf", advUpdate(signed, X, 10, bodies, []int{C, OS}, rows, 63))
}

func TestAdvDupKeyInMemberRev(t *testing.T) {
	pki := testutil.NewPKI(t)
	signed := pki.Sign(t, aBase(), testutil.SignOptions{Certify: 1, Invisible: true})
	C, OS, X := 60, 61, 62
	member := fmt.Sprintf("<< /Type /Page /Parent 2 0 R /MediaBox [0 0 595 842] /Resources << /Font << /F1 5 0 R >> >> /Contents %d 0 R /Contents 4 0 R >>", C)
	bodies := map[int]string{
		C:  aStrm("BT /F1 18 Tf 72 760 Td (EVIL dup-key member rev) Tj ET"),
		OS: aObjStm(map[int]string{3: member}, []int{3}),
	}
	rows := []advRow{{C, 1, 0, 0}, {OS, 1, 0, 0}, {3, 2, OS, 0}}
	aClassify(t, "dupkey-member-rev.pdf", advUpdate(signed, X, 10, bodies, []int{C, OS}, rows, 63))
}

func TestAdvExtends(t *testing.T) {
	pki := testutil.NewPKI(t)
	signed := pki.Sign(t, aBase(), testutil.SignOptions{Certify: 1, Invisible: true})
	C, OS, X := 60, 61, 62
	evil := fmt.Sprintf(aPage, C)
	hdr := fmt.Sprintf("%d %d ", 3, 0)
	data := hdr + evil + " "
	os61 := fmt.Sprintf("<< /Type /ObjStm /N 1 /First %d /Extends 99 0 R /Length %d >>\nstream\n%s\nendstream", len(hdr), len(data), data)
	bodies := map[int]string{
		C:  aStrm("BT /F1 18 Tf 72 760 Td (EVIL extends) Tj ET"),
		OS: os61,
	}
	rows := []advRow{{C, 1, 0, 0}, {OS, 1, 0, 0}, {3, 2, OS, 0}}
	aClassify(t, "objstm-extends.pdf", advUpdate(signed, X, 10, bodies, []int{C, OS}, rows, 63))
}

func TestAdvSizeBoundary(t *testing.T) {
	for _, size := range []int{3, 4, 61} {
		pki := testutil.NewPKI(t)
		signed := pki.Sign(t, aBase(), testutil.SignOptions{Certify: 1, Invisible: true})
		C, OS, X := 60, 61, 62
		evil := fmt.Sprintf(aPage, C)
		bodies := map[int]string{
			C:  aStrm("BT /F1 18 Tf 72 760 Td (EVIL size boundary) Tj ET"),
			OS: aObjStm(map[int]string{3: evil}, []int{3}),
		}
		rows := []advRow{{C, 1, 0, 0}, {OS, 1, 0, 0}, {3, 2, OS, 0}}
		aClassify(t, fmt.Sprintf("size-boundary-%d.pdf", size), advUpdate(signed, X, 10, bodies, []int{C, OS}, rows, size))
	}
}
