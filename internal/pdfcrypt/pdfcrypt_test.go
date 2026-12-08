package pdfcrypt_test

import (
	"bytes"
	"encoding/hex"
	"errors"
	"io"
	"strconv"
	"strings"
	"testing"

	"github.com/Refulgo/esign-app/internal/pdfcrypt"
	"github.com/Refulgo/esign-app/internal/pdfwrite"
	"github.com/digitorus/pdf"
)

const content = "BT /F1 24 Tf 72 720 Td (Hello \\(world\\)) Tj ET"

// sample writes a one-page document encrypted with h, its title in a
// literal string with a letter outside ASCII, an XMP stream and a
// Flate-compressed content stream.
func sample(t *testing.T, h *pdfcrypt.Handler, id0 []byte) []byte {
	t.Helper()
	var d pdfwrite.Document
	cat := d.Reserve()
	pages := d.Reserve()
	font := d.Add("<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>")
	cont := d.Add(pdfwrite.FlateStream("", []byte(content)))
	page := d.Add("<< /Type /Page /Parent " + pdfwrite.ObjRef(pages) + " /MediaBox [0 0 612 792] /Resources << /Font << /F1 " + pdfwrite.ObjRef(font) + " >> >> /Contents " + pdfwrite.ObjRef(cont) + " >>")
	d.Set(pages, "<< /Type /Pages /Kids ["+pdfwrite.ObjRef(page)+"] /Count 1 >>")
	meta := d.Add(pdfwrite.Stream("/Type /Metadata /Subtype /XML", []byte("<x:xmpmeta/>")))
	d.Set(cat, "<< /Type /Catalog /Pages "+pdfwrite.ObjRef(pages)+" /Metadata "+pdfwrite.ObjRef(meta)+" >>")
	info := d.Add("<< /Title (Caf\\351 <Menu>) /Author <4a6f> >>")
	if id0 == nil {
		id0 = []byte("0123456789abcdef")
	}
	id := "<" + hex.EncodeToString(id0) + ">"
	trailer := " /Info " + pdfwrite.ObjRef(info) + " /ID [" + id + " " + id + "]"
	if h == nil {
		return d.Bytes(cat, trailer)
	}
	b, err := d.Encrypted(cat, trailer, h)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func open(t *testing.T, b []byte, pw string) (*pdf.Reader, error) {
	t.Helper()
	tried := false
	return pdf.NewReaderEncrypted(bytes.NewReader(b), int64(len(b)), func() string {
		if tried {
			return ""
		}
		tried = true
		return pw
	})
}

// check reads the sample back through digitorus/pdf, which decrypts it on
// its own.
func check(t *testing.T, rdr *pdf.Reader) {
	t.Helper()
	if got := rdr.Trailer().Key("Info").Key("Title").Text(); got != "Café <Menu>" {
		t.Errorf("title %q", got)
	}
	if got := rdr.Trailer().Key("Info").Key("Author").RawString(); got != "Jo" {
		t.Errorf("author %q", got)
	}
	rc := rdr.Page(1).V.Key("Contents").Reader()
	data, err := io.ReadAll(rc)
	if err != nil || string(data) != content {
		t.Errorf("content %q, %v", data, err)
	}
}

func TestNewAES256(t *testing.T) {
	perms := pdfcrypt.Perms{Print: pdfcrypt.PrintLow, Copy: true}
	h, err := pdfcrypt.New("open sesame", "the owner", perms)
	if err != nil {
		t.Fatal(err)
	}
	b := sample(t, h, nil)
	if bytes.Contains(b, []byte("Hello")) || bytes.Contains(b, []byte("Caf")) {
		t.Fatal("plain text in the encrypted file")
	}
	if _, err := pdf.NewReader(bytes.NewReader(b), int64(len(b))); err == nil {
		t.Fatal("opened without its password")
	}
	for _, c := range []struct {
		pw    string
		owner bool
	}{{"open sesame", false}, {"the owner", true}} {
		rdr, err := open(t, b, c.pw)
		if err != nil {
			t.Fatalf("%q: %v", c.pw, err)
		}
		check(t, rdr)
		got, err := pdfcrypt.Open(rdr, c.pw)
		if err != nil {
			t.Fatalf("Open %q: %v", c.pw, err)
		}
		if got.Owner != c.owner || !got.OpenPassword || got.Method() != "AES-256" || got.Perms != perms {
			t.Errorf("%q: owner %v, open %v, %s, %+v", c.pw, got.Owner, got.OpenPassword, got.Method(), got.Perms)
		}
		// The same protection again (pages organized): the same passwords open it.
		again := sample(t, got, nil)
		if rdr2, err := open(t, again, "open sesame"); err != nil {
			t.Fatalf("reused: %v", err)
		} else {
			check(t, rdr2)
		}
	}
	rdr, _ := open(t, b, "open sesame")
	if _, err := pdfcrypt.Open(rdr, "wrong"); !errors.Is(err, pdfcrypt.ErrPassword) {
		t.Fatalf("wrong password: %v", err)
	}
}

func TestNoOpenPassword(t *testing.T) {
	h, err := pdfcrypt.New("", "owner", pdfcrypt.Perms{Print: pdfcrypt.PrintHigh})
	if err != nil {
		t.Fatal(err)
	}
	b := sample(t, h, nil)
	rdr, err := pdf.NewReader(bytes.NewReader(b), int64(len(b)))
	if err != nil {
		t.Fatal(err)
	}
	check(t, rdr)
	got, err := pdfcrypt.Open(rdr, "")
	if err != nil || got.Owner || got.OpenPassword || got.Perms.Assemble || got.Perms.Print != pdfcrypt.PrintHigh {
		t.Fatalf("%+v, %v", got, err)
	}
	if got, err := pdfcrypt.Open(rdr, "owner"); err != nil || !got.Owner {
		t.Fatalf("owner: %+v, %v", got, err)
	}
}

func TestLegacy(t *testing.T) {
	id0 := []byte("fedcba9876543210")
	p := pdfcrypt.Perms{Print: pdfcrypt.PrintHigh}.P()
	for _, c := range []struct {
		name   string
		R, len int
		aes    bool
		method string
	}{
		{"RC4-40", 2, 5, false, "RC4 40-bit"},
		{"RC4-128", 3, 16, false, "RC4 128-bit"},
		{"V4 RC4", 4, 16, false, "RC4 128-bit"},
		{"AES-128", 4, 16, true, "AES-128"},
	} {
		t.Run(c.name, func(t *testing.T) {
			b := sample(t, pdfcrypt.NewLegacy("user", "owner", p, c.R, c.len, c.aes, id0), id0)
			for _, pw := range []string{"user", "owner"} {
				rdr, err := open(t, b, pw)
				if err != nil {
					t.Fatalf("%s: %v", pw, err)
				}
				check(t, rdr)
				h, err := pdfcrypt.Open(rdr, pw)
				if err != nil {
					t.Fatalf("Open %s: %v", pw, err)
				}
				if h.Owner != (pw == "owner") || !h.OpenPassword || h.Method() != c.method || !bytes.Equal(h.ID0(), id0) {
					t.Errorf("%s: owner %v open %v %s", pw, h.Owner, h.OpenPassword, h.Method())
				}
				// Data written again with the document's own key decrypts.
				enc := h.Encrypt(7, 0, []byte("stream data"))
				if dec, err := h.Decrypt(7, 0, enc); err != nil || string(dec) != "stream data" {
					t.Errorf("round trip %q %v", dec, err)
				}
				// And the document written again with it still opens.
				if rdr2, err := open(t, sample(t, h, id0), "user"); err != nil {
					t.Errorf("reused: %v", err)
				} else {
					check(t, rdr2)
				}
			}
		})
	}
}

func TestPerms(t *testing.T) {
	all := pdfcrypt.Perms{Print: pdfcrypt.PrintHigh, Modify: true, Copy: true, Annotate: true, FillForms: true, Assemble: true}
	for _, p := range []pdfcrypt.Perms{{Print: pdfcrypt.PrintNone}, {Print: pdfcrypt.PrintLow, Copy: true}, {Print: pdfcrypt.PrintHigh, FillForms: true}, {Print: pdfcrypt.PrintNone, Assemble: true}, all} {
		if got := pdfcrypt.PermsOf(p.P(), 6); got != p {
			t.Errorf("%+v → %d → %+v", p, p.P(), got)
		}
	}
	if !all.All() || (pdfcrypt.Perms{Print: pdfcrypt.PrintHigh}).All() {
		t.Error("All")
	}
}

func TestEncryptBody(t *testing.T) {
	h, _ := pdfcrypt.New("", "o", pdfcrypt.Perms{})
	if _, err := h.EncryptBody("<< /Type /Sig /Contents <00> >>", 1, 0); err == nil {
		t.Error("a signature dictionary was encrypted")
	}
	if _, err := h.EncryptBody("<< /Length 3 0 R >>\nstream\nabc\nendstream", 1, 0); err == nil {
		t.Error("an indirect /Length was accepted")
	}
	out, err := h.EncryptBody("<< /A (a(b)c\\)) /B [<41 42> 1 2 0 R] /C /N#20x >>", 1, 0)
	if err != nil || bytes.Contains([]byte(out), []byte("(")) {
		t.Fatalf("%q %v", out, err)
	}
}

// A stream's data is its /Length bytes, a \r or \n at its end included.
func TestEncryptBodyStreamEnd(t *testing.T) {
	h, _ := pdfcrypt.New("", "o", pdfcrypt.Perms{})
	for _, data := range []string{"ab\r", "ab\n", "ab\r\n", "\r"} {
		body := "<< /Length " + strconv.Itoa(len(data)) + " >>\nstream\n" + data + "\nendstream"
		out, err := h.EncryptBody(body, 1, 0)
		if err != nil {
			t.Fatalf("%q: %v", data, err)
		}
		i := strings.Index(out, "stream\n") + len("stream\n")
		j := strings.LastIndex(out, "\nendstream")
		got, err := h.Decrypt(1, 0, []byte(out[i:j]))
		if err != nil || string(got) != data {
			t.Errorf("%q came back as %q, %v", data, got, err)
		}
	}
	if _, err := h.EncryptBody("<< /Length 9 >>\nstream\nab\nendstream", 1, 0); err == nil {
		t.Error("a /Length past the data was accepted")
	}
}

// AES data of just an IV is empty, and a tail short of a block is
// dropped, as other readers take them.
func TestDecryptLenient(t *testing.T) {
	h, _ := pdfcrypt.New("", "o", pdfcrypt.Perms{})
	for _, n := range []int{0, 5, 16, 20} {
		if got, err := h.Decrypt(1, 0, make([]byte, n)); err != nil || len(got) != 0 {
			t.Errorf("%d bytes: %q, %v", n, got, err)
		}
	}
	enc := h.Encrypt(1, 0, []byte("hello"))
	if got, err := h.Decrypt(1, 0, append(enc, 1, 2, 3)); err != nil || string(got) != "hello" {
		t.Errorf("odd tail: %q, %v", got, err)
	}
}
