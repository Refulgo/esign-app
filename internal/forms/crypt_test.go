package forms_test

import (
	"bytes"
	"errors"
	"testing"

	"github.com/Refulgo/esign-app/internal/forms"
	"github.com/Refulgo/esign-app/internal/pages"
	"github.com/Refulgo/esign-app/internal/pdfcrypt"
	"github.com/Refulgo/esign-app/internal/pdfread"
	"github.com/Refulgo/esign-app/internal/testutil"
	"github.com/digitorus/pdf"
)

// protect returns doc encrypted with an open and a permissions password.
func protect(t *testing.T, doc []byte, user, owner string, perms pdfcrypt.Perms) []byte {
	t.Helper()
	h, err := pdfcrypt.New(user, owner, perms)
	if err != nil {
		t.Fatal(err)
	}
	out, err := pages.Rewrite(pages.Source{R: bytes.NewReader(doc), Size: int64(len(doc))}, func(*pdf.Reader, *pdfcrypt.Handler) (pages.Options, error) {
		return pages.Options{Protect: h}, nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return out
}

// An encrypted form is filled in and changed as its permissions allow, and
// stays encrypted.
func TestEncryptedForms(t *testing.T) {
	doc := protect(t, testutil.FormFieldsPDF(), "open-pw", "owner-pw", pdfcrypt.Perms{FillForms: true})
	pdfread.Keep("forms-test", bytes.NewReader(doc), int64(len(doc)), "open-pw")
	t.Cleanup(func() { pdfread.Drop("forms-test") })

	filled := fill(t, doc, map[string]string{"Name": "Ana"})
	if g := list(t, filled); g["Name"].Value != "Ana" {
		t.Fatalf("Name = %q", g["Name"].Value)
	}
	if !bytes.Contains(filled[len(doc):], []byte("/Encrypt")) || bytes.Contains(filled[len(doc):], []byte("Ana")) {
		t.Fatal("the update is not encrypted")
	}
	add := forms.Design{Add: []forms.NewField{{Kind: forms.KindText, Name: "Extra", Page: 1, Rect: [4]float64{72, 300, 272, 320}}}}
	if _, err := forms.Change(bytes.NewReader(filled), int64(len(filled)), add); !errors.Is(err, forms.ErrNoDesign) {
		t.Fatalf("design without the permissions password: %v", err)
	}

	// With the permissions password, fields may be added.
	pdfread.Keep("forms-test", bytes.NewReader(filled), int64(len(filled)), "owner-pw")
	changed := change(t, filled, add)
	if g := list(t, changed); g["Extra"].Kind != forms.KindText || g["Name"].Value != "Ana" {
		t.Fatalf("after the design %+v", g)
	}

	// No fill without the permission.
	pdfread.Drop("forms-test")
	locked := protect(t, testutil.FormFieldsPDF(), "", "owner-pw", pdfcrypt.Perms{})
	if _, err := forms.Apply(bytes.NewReader(locked), int64(len(locked)), map[string]string{"Name": "Ana"}); !errors.Is(err, forms.ErrNoFill) {
		t.Fatalf("fill without the permission: %v", err)
	}
}
