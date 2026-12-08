package services

import (
	"bytes"
	"log/slog"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Refulgo/esign-app/internal/pages"
	"github.com/Refulgo/esign-app/internal/pdfcrypt"
	"github.com/Refulgo/esign-app/internal/testutil"
	"github.com/Refulgo/esign-app/internal/validate"
)

func TestProtectAndUnlock(t *testing.T) {
	var buf bytes.Buffer
	prev := slog.Default()
	slog.SetDefault(slog.New(slog.NewJSONHandler(&buf, nil)))
	t.Cleanup(func() { slog.SetDefault(prev) })

	e := newEnv(t)
	s := &DocumentService{Docs: e.reg, State: e.state, Validation: e.v}
	src := e.open(t, testutil.BlankPDF(), false)
	const open, owner = "Open-7xq-secret", "Owner-3kd-secret"
	out := filepath.Join(t.TempDir(), "doc.protected.pdf")

	if res := s.Protect(ProtectRequest{DocID: src.ID, OutPath: out, OpenPassword: open, PermissionsPassword: open}); res.Error == nil || !strings.Contains(res.Error.Message, "differ") {
		t.Fatalf("same passwords: %+v", res.Error)
	}
	res := s.Protect(ProtectRequest{DocID: src.ID, OutPath: out, OpenPassword: open, PermissionsPassword: owner, Perms: pdfcrypt.Perms{Print: pdfcrypt.PrintLow}})
	if res.Error != nil || res.Doc == nil {
		t.Fatalf("protect: %+v", res.Error)
	}
	// The copy opens without asking: the passwords were given.
	r := e.wait(t, res.Doc.ID, done)
	if r.Status != validate.Unsigned || r.Encryption == nil || r.Encryption.Method != "AES-256" || !r.Encryption.Owner || !r.Encryption.OpenPassword || r.NotEditable != "" {
		t.Fatalf("protected copy: %+v %+v", r, r.Encryption)
	}
	s.Close(res.Doc.ID)

	// Opened again, it waits for its password.
	m, err := s.Open(out)
	if err != nil {
		t.Fatal(err)
	}
	if r := e.wait(t, m.ID, done); r.Status != StatusLocked || !r.Encryption.Locked {
		t.Fatalf("reopened: %+v", r)
	}
	if u, err := s.Unlock(m.ID, "wrong"); err != nil || u.OK {
		t.Fatalf("wrong password: %+v %v", u, err)
	}
	if u, err := s.Unlock(m.ID, open); err != nil || !u.OK || u.Owner {
		t.Fatalf("open password: %+v %v", u, err)
	}
	r = e.wait(t, m.ID, func(r *DocValidation) bool { return r.Done && r.Status != StatusLocked })
	if r.Status != validate.Unsigned || r.Encryption.Owner || r.Encryption.Perms.Print != pdfcrypt.PrintLow || r.NotEditable != pages.ErrPermissions.Error() || r.NotSignable == "" {
		t.Fatalf("unlocked: %+v %+v", r, r.Encryption)
	}
	// What its permissions forbid is refused with its reason; printing at
	// low resolution is allowed.
	if r.NotPrintable != "" || r.NotAnnotatable == "" || r.NotFillable == "" || r.NotDesignable == "" || r.NotRecognizable == "" {
		t.Fatalf("refusals: %+v", r)
	}
	// Changing its protection needs the permissions password.
	out2 := filepath.Join(t.TempDir(), "doc.unprotected.pdf")
	if res := s.Protect(ProtectRequest{DocID: m.ID, OutPath: out2, Remove: true}); res.Error == nil {
		t.Fatal("removed without the permissions password")
	}
	if u, err := s.Unlock(m.ID, owner); err != nil || !u.OK || !u.Owner {
		t.Fatalf("permissions password: %+v %v", u, err)
	}
	r = e.wait(t, m.ID, func(r *DocValidation) bool { return r.Done && r.Encryption != nil && r.Encryption.Owner })
	if r.NotEditable != "" || r.NotAnnotatable != "" || r.NotFillable != "" || r.NotDesignable != "" || r.NotRecognizable != "" || r.NotPrintable != "" {
		t.Fatalf("with the permissions password: %+v", r)
	}
	if r.NotSignable == "" {
		t.Fatal("an encrypted document offered for signing")
	}
	res = s.Protect(ProtectRequest{DocID: m.ID, OutPath: out2, Remove: true})
	if res.Error != nil {
		t.Fatalf("remove: %+v", res.Error)
	}
	if r := e.wait(t, res.Doc.ID, done); r.Encryption != nil {
		t.Fatalf("still protected: %+v", r.Encryption)
	}

	log := buf.String()
	if !strings.Contains(log, `"msg":"protect"`) {
		t.Errorf("log lacks the protect entry:\n%s", log)
	}
	for _, secret := range []string{open, owner} {
		if strings.Contains(log, secret) {
			t.Errorf("log contains a password:\n%s", log)
		}
	}
}
