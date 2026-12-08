package services

import (
	"crypto/x509"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Refulgo/esign-app/internal/history"
	"github.com/Refulgo/esign-app/internal/sign"
	"github.com/Refulgo/esign-app/internal/sign/p12"
	"github.com/Refulgo/esign-app/internal/testutil"
	"github.com/Refulgo/esign-app/internal/vault"
	"software.sslmate.com/src/go-pkcs12"
)

// Signing records what was signed, and with which certificate, in the
// history: never the password nor where the identity file is.
func TestSigningHistory(t *testing.T) {
	e := newEnv(t)
	const password = "Pw-h1st-correct"
	pfx, err := pkcs12.Modern.Encode(e.pki.SignerKey, e.pki.Signer, []*x509.Certificate{e.pki.Intermediate}, password)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	identity := filepath.Join(dir, "secret-identity-folder", "me.p12")
	os.MkdirAll(filepath.Dir(identity), 0o700)
	if err := os.WriteFile(identity, pfx, 0o600); err != nil {
		t.Fatal(err)
	}
	src := e.open(t, testutil.BlankPDF(), false)
	hdir := t.TempDir()
	h := history.Open(hdir, nil)
	s := &SigningService{Docs: e.reg, Trust: e.store, State: e.state, History: h, Documents: &DocumentService{Docs: e.reg, State: e.state, Validation: e.v}}
	out := filepath.Join(dir, "out.pdf")
	req := SignRequest{DocID: src.ID, IdentityID: p12.ID(identity), Page: 1, Rect: [4]float64{72, 500, 292, 560}, OutPath: out, Certify: 2}
	s.Sign(req, "wrong") // a failure is not recorded
	if res := s.Sign(req, password); res.Error != nil {
		t.Fatal(res.Error)
	}
	s.SignBatch(BatchRequest{Paths: []string{src.Path}, IdentityID: p12.ID(identity), Placement: sign.Placement{Width: 200, Height: 60}}, password)

	list := h.List()
	if len(list) != 2 {
		t.Fatalf("%d entries: %+v", len(list), list)
	}
	batch, single := list[0], list[1]
	if single.Action != history.ActionSign || single.Output != out || single.Document != src.Name || single.Source != "p12" ||
		single.Signer == "" || single.Fingerprint == "" || single.Certify != 2 || single.Field == "" {
		t.Errorf("single entry: %+v", single)
	}
	if batch.Action != history.ActionSignBatch || batch.Document != filepath.Base(src.Path) || !strings.HasSuffix(batch.Output, ".signed.pdf") {
		t.Errorf("batch entry: %+v", batch)
	}
	raw, err := os.ReadFile(filepath.Join(hdir, "history.json"))
	if err != nil {
		t.Fatal(err)
	}
	for _, secret := range []string{password, "secret-identity-folder", "me.p12"} {
		if strings.Contains(string(raw), secret) {
			t.Errorf("history contains %q", secret)
		}
	}

	// Turned off: nothing more is recorded.
	st := e.state.Settings()
	st.KeepSigningHistory = false
	e.state.SetSettings(st)
	req.OutPath, req.Certify = filepath.Join(dir, "out2.pdf"), 0
	if res := s.Sign(req, password); res.Error != nil {
		t.Fatal(res.Error)
	}
	if n := len(h.List()); n != 2 {
		t.Errorf("recorded with the history off: %d entries", n)
	}
}

// A history the keychain does not unlock records nothing, and the result
// and Settings say so; the signature stands.
func TestSigningHistoryLocked(t *testing.T) {
	e := newEnv(t)
	const password = "Pw-h1st-correct"
	pfx, err := pkcs12.Modern.Encode(e.pki.SignerKey, e.pki.Signer, []*x509.Certificate{e.pki.Intermediate}, password)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	identity := filepath.Join(dir, "me.p12")
	if err := os.WriteFile(identity, pfx, 0o600); err != nil {
		t.Fatal(err)
	}
	src := e.open(t, testutil.BlankPDF(), false)
	h := history.Open(t.TempDir(), vault.New(func() ([]byte, error) { return nil, errors.New("denied") }))
	s := &SigningService{Docs: e.reg, Trust: e.store, State: e.state, History: h, Documents: &DocumentService{Docs: e.reg, State: e.state, Validation: e.v}}
	req := SignRequest{DocID: src.ID, IdentityID: p12.ID(identity), Page: 1, Rect: [4]float64{72, 500, 292, 560}, OutPath: filepath.Join(dir, "out.pdf")}
	res := s.Sign(req, password)
	if res.Error != nil || !res.NotRecorded {
		t.Fatalf("Sign = %+v", res)
	}
	if p := (&HistoryService{History: h}).Page(0, 10); !strings.Contains(p.Problem, "locked") {
		t.Errorf("problem %q", p.Problem)
	}
}
