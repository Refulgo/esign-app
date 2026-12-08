package pdfread

import (
	"bytes"
	"errors"
	"testing"

	"github.com/Refulgo/esign-app/internal/pdfcrypt"
	"github.com/Refulgo/esign-app/internal/pdfwrite"
)

func doc(t *testing.T, h *pdfcrypt.Handler) *bytes.Reader {
	var d pdfwrite.Document
	cat := d.Reserve()
	pages := d.Add("<< /Type /Pages /Kids [] /Count 0 >>")
	d.Set(cat, "<< /Type /Catalog /Pages "+pdfwrite.ObjRef(pages)+" >>")
	b, err := d.Encrypted(cat, " /ID [<00> <00>]", h)
	if err != nil {
		t.Fatal(err)
	}
	return bytes.NewReader(b)
}

func TestKeyring(t *testing.T) {
	h, _ := pdfcrypt.New("user", "owner", pdfcrypt.Perms{})
	r := doc(t, h)
	if _, _, err := Open(r, r.Size()); !errors.Is(err, ErrLocked) {
		t.Fatalf("locked: %v", err)
	}
	if _, err := Unlock(r, r.Size(), "doc1", "nope"); !errors.Is(err, pdfcrypt.ErrPassword) {
		t.Fatalf("wrong password: %v", err)
	}
	if got, err := Unlock(r, r.Size(), "doc1", "user"); err != nil || got.Owner {
		t.Fatalf("user: %+v %v", got, err)
	}
	if _, got, err := Open(r, r.Size()); err != nil || got == nil || got.Owner {
		t.Fatalf("open: %+v %v", got, err)
	}
	// The permissions password, once given, wins.
	if _, err := Unlock(r, r.Size(), "doc2", "owner"); err != nil {
		t.Fatal(err)
	}
	if _, got, err := Open(r, r.Size()); err != nil || !got.Owner {
		t.Fatalf("owner: %+v %v", got, err)
	}
	Drop("doc1")
	Drop("doc2")
	if _, _, err := Open(r, r.Size()); !errors.Is(err, ErrLocked) {
		t.Fatalf("after Drop: %v", err)
	}
	// No open password: opens without any, and the permissions password
	// is accepted, a wrong one not.
	h2, _ := pdfcrypt.New("", "owner2", pdfcrypt.Perms{})
	r2 := doc(t, h2)
	if _, got, err := Open(r2, r2.Size()); err != nil || got.Owner || got.OpenPassword {
		t.Fatalf("no open password: %+v %v", got, err)
	}
	if _, err := Unlock(r2, r2.Size(), "doc3", "bad"); !errors.Is(err, pdfcrypt.ErrPassword) {
		t.Fatalf("bad: %v", err)
	}
	if got, err := Unlock(r2, r2.Size(), "doc3", "owner2"); err != nil || !got.Owner {
		t.Fatalf("owner2: %+v %v", got, err)
	}
	Drop("doc3")
}

// A password is kept for the document it was given for: another document
// with the same password asks for it, a copy with the same protection
// does not, also once the first one closes.
func TestKeyringPerDocument(t *testing.T) {
	h1, _ := pdfcrypt.New("same", "owner", pdfcrypt.Perms{})
	h2, _ := pdfcrypt.New("same", "owner", pdfcrypt.Perms{})
	one, other, copied := doc(t, h1), doc(t, h2), doc(t, h1)
	if _, err := Unlock(one, one.Size(), "one", "same"); err != nil {
		t.Fatal(err)
	}
	if _, _, err := Open(one, one.Size()); err != nil {
		t.Fatalf("unlocked: %v", err)
	}
	if _, _, err := Open(other, other.Size()); !errors.Is(err, ErrLocked) {
		t.Fatalf("another document with the same password: %v", err)
	}
	Keep("other", other, other.Size())
	if _, _, err := Open(other, other.Size()); !errors.Is(err, ErrLocked) {
		t.Fatalf("kept without its password: %v", err)
	}
	Keep("copy", copied, copied.Size())
	Drop("one")
	if _, _, err := Open(copied, copied.Size()); err != nil {
		t.Fatalf("copy: %v", err)
	}
	rdr, _ := Reader(copied, copied.Size())
	if pws := PasswordsFor(rdr); len(pws) != 1 || pws[0] != "same" {
		t.Fatalf("passwords for the copy: %q", pws)
	}
	Drop("copy")
	Drop("other")
	if _, _, err := Open(copied, copied.Size()); !errors.Is(err, ErrLocked) {
		t.Fatalf("after Drop: %v", err)
	}
}

func TestNeedsPassword(t *testing.T) {
	open, _ := pdfcrypt.New("user", "owner", pdfcrypt.Perms{})
	perms, _ := pdfcrypt.New("", "owner", pdfcrypt.Perms{})
	for _, c := range []struct {
		name string
		h    *pdfcrypt.Handler
		want bool
	}{{"plain", nil, false}, {"open password", open, true}, {"permissions only", perms, false}} {
		r := doc(t, c.h)
		if got := NeedsPassword(r, r.Size()); got != c.want {
			t.Errorf("%s: NeedsPassword = %v, want %v", c.name, got, c.want)
		}
	}
}
