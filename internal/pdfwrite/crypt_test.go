package pdfwrite

import (
	"bytes"
	"testing"

	"github.com/Refulgo/esign-app/internal/pdfcrypt"
	"github.com/digitorus/pdf"
)

func TestUpdateEncrypted(t *testing.T) {
	h, err := pdfcrypt.New("pw", "owner", pdfcrypt.Perms{})
	if err != nil {
		t.Fatal(err)
	}
	var d Document
	cat := d.Reserve()
	pages := d.Add("<< /Type /Pages /Kids [] /Count 0 >>")
	d.Set(cat, "<< /Type /Catalog /Pages "+ObjRef(pages)+" >>")
	info := d.Add("<< /Title (Before) >>")
	orig, err := d.Encrypted(cat, " /Info "+ObjRef(info)+" /ID [<00112233> <00112233>]", h)
	if err != nil {
		t.Fatal(err)
	}
	pw := func() string { return "pw" }
	open := func(b []byte) *pdf.Reader {
		t.Helper()
		once := false
		rdr, err := pdf.NewReaderEncrypted(bytes.NewReader(b), int64(len(b)), func() string {
			if once {
				return ""
			}
			once = true
			return pw()
		})
		if err != nil {
			t.Fatal(err)
		}
		return rdr
	}
	rdr := open(orig)
	hh, err := pdfcrypt.Open(rdr, "pw")
	if err != nil {
		t.Fatal(err)
	}
	u, err := NewUpdateWith(bytes.NewReader(orig), int64(len(orig)), rdr, hh)
	if err != nil {
		t.Fatal(err)
	}
	u.Set(rdr.Trailer().Key("Info").GetPtr(), "<< /Title (After) /Subject "+Text("Ștampilă")+" >>")
	tail, err := u.Bytes()
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(tail, []byte("After")) || !bytes.Contains(tail, []byte("/Encrypt")) {
		t.Fatalf("tail:\n%s", tail)
	}
	got := open(append(append([]byte{}, orig...), tail...))
	if s := got.Trailer().Key("Info").Key("Title").Text(); s != "After" {
		t.Fatalf("title %q", s)
	}
	if s := got.Trailer().Key("Info").Key("Subject").Text(); s != "Ștampilă" {
		t.Fatalf("subject %q", s)
	}
	// Plain NewUpdate still refuses it.
	if _, err := NewUpdate(bytes.NewReader(orig), int64(len(orig))); err == nil {
		t.Fatal("NewUpdate accepted an encrypted document")
	}
}
