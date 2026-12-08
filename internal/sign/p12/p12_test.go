package p12_test

import (
	"crypto/x509"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/Refulgo/esign-app/internal/sign"
	"github.com/Refulgo/esign-app/internal/sign/p12"
	"github.com/Refulgo/esign-app/internal/testutil"
	"software.sslmate.com/src/go-pkcs12"
)

func TestOpen(t *testing.T) {
	p := testutil.NewPKI(t)
	pfx, err := pkcs12.Modern.Encode(p.SignerKey, p.Signer, []*x509.Certificate{p.Intermediate}, "correct horse")
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "me.p12")
	if err := os.WriteFile(path, pfx, 0o600); err != nil {
		t.Fatal(err)
	}
	if c := p12.Candidate(path); c.Label != "me.p12" || !c.NeedsSecret || c.Cert != nil {
		t.Fatalf("candidate: %+v", c)
	}
	if _, err := p12.Open(path, "wrong"); !errors.Is(err, sign.ErrWrongPassword) {
		t.Fatalf("wrong password: %v", err)
	}
	id, err := p12.Open(path, "correct horse")
	if err != nil {
		t.Fatal(err)
	}
	if !id.Cert.Equal(p.Signer) || len(id.Chain) != 1 || id.Signer == nil {
		t.Fatalf("identity: %+v", id)
	}
}
