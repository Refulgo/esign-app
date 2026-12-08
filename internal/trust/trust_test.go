package trust_test

import (
	"crypto/x509"
	"testing"
	"time"

	"github.com/Refulgo/esign-app/internal/eutl"
	"github.com/Refulgo/esign-app/internal/testutil"
	"github.com/Refulgo/esign-app/internal/trust"
)

func TestManualPersistsAndRemoves(t *testing.T) {
	p := testutil.NewPKI(t)
	dir := t.TempDir()
	s, _ := trust.Open(dir)
	if err := s.AddManual(p.Intermediate); err != nil {
		t.Fatal(err)
	}
	s, _ = trust.Open(dir) // reload from disk
	m := s.Manual()
	if len(m) != 1 || m[0].CommonName != "Refulgo eSign Test Signing CA" || m[0].SHA256 != eutl.Fingerprint(p.Intermediate) {
		t.Fatalf("manual: %+v", m)
	}
	if _, err := p.Signer.Verify(x509.VerifyOptions{Roots: s.Pool(), KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageAny}}); err != nil {
		t.Fatalf("pool: %v", err)
	}
	if src, i := s.SourceOf([]*x509.Certificate{p.Signer, p.Intermediate}, time.Now(), eutl.TypeCAQC); i != 1 || src.Kind != trust.SourceManual {
		t.Fatalf("source: %+v", src)
	}
	if err := s.RemoveManual(m[0].SHA256); err != nil {
		t.Fatal(err)
	}
	if err := s.RemoveManual("../../etc/passwd"); err == nil {
		t.Fatal("bad fingerprint accepted")
	}
	s, _ = trust.Open(dir)
	if len(s.Manual()) != 0 {
		t.Fatal("removal not persisted")
	}
}

func TestEUAnchorUsageAndTime(t *testing.T) {
	p := testutil.NewPKI(t)
	s, _ := trust.Open(t.TempDir())
	granted := time.Now().Add(-30 * 24 * time.Hour)
	withdrawn := time.Now().Add(-24 * time.Hour)
	s.SetEU(&eutl.Snapshot{Lists: []eutl.List{{Country: "XX", Services: []eutl.Service{{
		Type: eutl.TypeQTST, TSP: "Test TSP", Name: "Test TSA service", Country: "XX", Certs: [][]byte{p.Intermediate.Raw},
		History: []eutl.Period{
			{Type: eutl.TypeQTST, Status: "withdrawn", From: withdrawn},
			{Type: eutl.TypeQTST, Status: "granted", From: granted},
		},
	}}}}})
	if n := s.EUCount(); n != 1 {
		t.Fatalf("%d anchors", n)
	}
	chain := []*x509.Certificate{p.Signer, p.Intermediate}
	during := withdrawn.Add(-time.Hour)
	if _, i := s.SourceOf(chain, during, eutl.TypeCAQC); i >= 0 {
		t.Fatal("a timestamp service anchored a signer")
	}
	src, i := s.SourceOf(chain, during, eutl.TypeQTST)
	if i != 1 || src.Kind != trust.SourceEUTL || src.Status != "granted" || src.Detail != "Test TSP · Test TSA service (XX)" {
		t.Fatalf("while granted: %+v", src)
	}
	if _, i := s.SourceOf(chain, time.Now(), eutl.TypeQTST); i >= 0 {
		t.Fatal("trusted after withdrawal")
	}
	if _, i := s.SourceOf(chain, granted.Add(-time.Hour), eutl.TypeQTST); i >= 0 {
		t.Fatal("trusted before it was granted")
	}

	// Service lookup by identity: the same subject and key re-certified.
	svc, period, ok := s.ServiceFor(p.Intermediate, eutl.TypeQTST, during)
	if !ok || svc.Name != "Test TSA service" || period.Status != "granted" {
		t.Fatalf("ServiceFor: %v %+v", ok, period)
	}
	s.SetEU(nil)
	if n := s.EUCount(); n != 0 {
		t.Fatal("not cleared")
	}
}

func TestSetEUSameKey(t *testing.T) {
	p := testutil.NewPKI(t)
	s, _ := trust.Open(t.TempDir())
	list := func(certs ...*x509.Certificate) *eutl.Snapshot {
		var raw [][]byte
		for _, c := range certs {
			raw = append(raw, c.Raw)
		}
		return &eutl.Snapshot{Lists: []eutl.List{{Country: "XX", Sequence: "7", Services: []eutl.Service{{
			Type: eutl.TypeCAQC, Certs: raw,
			History: []eutl.Period{{Type: eutl.TypeCAQC, Status: "granted", From: time.Now().Add(-time.Hour)}},
		}}}}}
	}
	// A cache migrated from the old format: stale, and poorer than the
	// first refresh, which has the same key.
	migrated := list()
	migrated.Stale = true
	s.SetEU(migrated)
	gen := s.Generation()
	s.SetEU(list(p.Intermediate))
	if s.EUCount() != 1 || s.Generation() == gen {
		t.Fatalf("refresh after migration ignored: %d anchors, generation %d → %d", s.EUCount(), gen, s.Generation())
	}
	// A later refresh finding the same lists only takes the new dates.
	gen = s.Generation()
	again := list(p.Intermediate)
	again.CheckedAt = time.Now()
	s.SetEU(again)
	if s.Generation() != gen || s.EU() != again || s.EUCount() != 1 {
		t.Fatalf("unchanged refresh: generation %d → %d", gen, s.Generation())
	}
}
