package validate

import (
	"bytes"
	"context"
	"crypto/x509/pkix"
	"strings"
	"testing"
	"time"

	"github.com/Refulgo/esign-app/internal/eutl"
	"github.com/Refulgo/esign-app/internal/revocation"
	"github.com/Refulgo/esign-app/internal/testutil"
	"github.com/Refulgo/esign-app/internal/trust"
	pdfrev "github.com/digitorus/pdfsign/revocation"
	"golang.org/x/crypto/ocsp"
)

func store(t *testing.T, p *testutil.PKI, trustRoot bool) *trust.Store {
	t.Helper()
	s, err := trust.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if trustRoot {
		if err := s.AddManual(p.Root); err != nil {
			t.Fatal(err)
		}
	}
	return s
}

func run(t *testing.T, doc []byte, s *trust.Store, o Options) []Signature {
	t.Helper()
	var streamed int
	sigs, err := Document(context.Background(), bytes.NewReader(doc), int64(len(doc)), s, o, nil, func(Signature) { streamed++ })
	if err != nil {
		t.Fatal(err)
	}
	if streamed != len(sigs) {
		t.Fatalf("emitted %d of %d", streamed, len(sigs))
	}
	return sigs
}

func check(t *testing.T, s Signature, id string) Check {
	t.Helper()
	for _, c := range s.Checks {
		if c.ID == id {
			return c
		}
	}
	t.Fatalf("no %q check in %+v", id, s.Checks)
	return Check{}
}

func one(t *testing.T, sigs []Signature) Signature {
	t.Helper()
	if len(sigs) != 1 {
		t.Fatalf("%d signatures", len(sigs))
	}
	return sigs[0]
}

func TestValidManuallyTrusted(t *testing.T) {
	p := testutil.NewPKI(t)
	doc := p.Sign(t, testutil.BlankPDF(), testutil.SignOptions{})
	s := one(t, run(t, doc, store(t, p, true), Options{}))

	if s.Status != Valid {
		t.Fatalf("status %s: %+v", s.Status, s.Checks)
	}
	if s.Trust == nil || s.Trust.Kind != trust.SourceManual {
		t.Fatalf("trust: %+v", s.Trust)
	}
	if s.SignerName != "Test Signer" || s.SignerEmail != "signer@example.com" || s.Reason != "Testing" {
		t.Errorf("signer: %q %q %q", s.SignerName, s.SignerEmail, s.Reason)
	}
	if s.Page == nil || *s.Page != 1 || s.Coverage != "whole" || s.Revision != 1 {
		t.Errorf("field: page=%v coverage=%s rev=%d", s.Page, s.Coverage, s.Revision)
	}
	if s.SignedAtSource != "signer-clock" || s.SignedAt == nil {
		t.Errorf("signed at: %v %s", s.SignedAt, s.SignedAtSource)
	}
	if c := check(t, s, "timestamp"); c.State != Info {
		t.Errorf("timestamp check: %+v", c)
	}
	if len(s.Chain) != 3 || s.Chain[0].Role != "root" || !s.Chain[0].Trusted || s.Chain[2].Role != "leaf" || s.Chain[2].CommonName != "Test Signer" {
		t.Errorf("chain: %+v", s.Chain)
	}
	if s.ExpiresAt == nil || !s.ExpiresAt.Equal(p.Signer.NotAfter) {
		t.Errorf("expires: %v", s.ExpiresAt)
	}
	if DocumentStatus([]Signature{s}) != Valid {
		t.Error("document status")
	}
}

func TestUntrustedIsUnknown(t *testing.T) {
	p := testutil.NewPKI(t)
	doc := p.Sign(t, testutil.BlankPDF(), testutil.SignOptions{})
	s := one(t, run(t, doc, store(t, p, false), Options{}))
	if s.Status != Unknown || s.Trust != nil {
		t.Fatalf("status %s trust %+v", s.Status, s.Trust)
	}
	if c := check(t, s, "identity"); c.State != Warn {
		t.Errorf("identity: %+v", c)
	}
	if c := check(t, s, "integrity"); c.State != Pass {
		t.Errorf("integrity: %+v", c)
	}
	// The chain is still shown, from the embedded certificates.
	if len(s.Chain) != 3 || s.Chain[1].CommonName != "Refulgo eSign Test Signing CA" {
		t.Errorf("chain: %+v", s.Chain)
	}
}

func TestTamperedIsInvalid(t *testing.T) {
	p := testutil.NewPKI(t)
	doc := testutil.Tamper(t, p.Sign(t, testutil.BlankPDF(), testutil.SignOptions{}))
	sigs := run(t, doc, store(t, p, true), Options{})
	s := one(t, sigs)
	if s.Status != Invalid || check(t, s, "integrity").State != Fail {
		t.Fatalf("status %s: %+v", s.Status, s.Checks)
	}
	if DocumentStatus(sigs) != Invalid {
		t.Error("document status")
	}
}

// A certificate valid when signing but expired now, without a timestamp:
// valid at the claimed signing time (Acrobat's default), unknown when
// checked at the current time.
func TestExpiredSignerByTimeMode(t *testing.T) {
	p := testutil.NewPKI(t)
	short := p.Leaf(t, "Expiring Signer", time.Now().Add(-24*time.Hour), time.Now().Add(1500*time.Millisecond))
	doc := p.Sign(t, testutil.BlankPDF(), testutil.SignOptions{Signer: short})
	time.Sleep(time.Until(short.NotAfter.Add(time.Second)))
	st := store(t, p, true)

	s := one(t, run(t, doc, st, Options{}))
	if s.Status != Valid || s.ValidationTimeSource != TimeSigningTime {
		t.Fatalf("signing-time mode: %s (%s): %+v", s.Status, s.ValidationTimeSource, s.Checks)
	}
	s = one(t, run(t, doc, st, Options{CurrentTime: true}))
	if s.Status != Unknown || s.ValidationTimeSource != TimeCurrent {
		t.Fatalf("current-time mode: %s: %+v", s.Status, s.Checks)
	}
	if c := check(t, s, "identity"); !strings.Contains(c.Detail, "expired") {
		t.Errorf("identity: %+v", c)
	}
}

func TestSignedWithExpiredCertificateIsInvalid(t *testing.T) {
	p := testutil.NewPKI(t)
	old := p.Leaf(t, "Expired Signer", time.Now().Add(-40*24*time.Hour), time.Now().Add(-24*time.Hour))
	doc := p.Sign(t, testutil.BlankPDF(), testutil.SignOptions{Signer: old})
	s := one(t, run(t, doc, store(t, p, true), Options{}))
	if s.Status != Invalid || check(t, s, "identity").State != Fail || !strings.Contains(check(t, s, "identity").Detail, "not valid") {
		t.Fatalf("status %s: %+v", s.Status, s.Checks)
	}
	if s.SignerName != "Expired Signer" || len(s.Chain) == 0 {
		t.Errorf("signer not shown: %q, %d certs", s.SignerName, len(s.Chain))
	}
}

func TestInvisible(t *testing.T) {
	p := testutil.NewPKI(t)
	doc := p.Sign(t, testutil.BlankPDF(), testutil.SignOptions{Invisible: true})
	s := one(t, run(t, doc, store(t, p, true), Options{}))
	if s.Page != nil || s.Status != Valid {
		t.Fatalf("page=%v status=%s", s.Page, s.Status)
	}
}

func TestTwoSignatures(t *testing.T) {
	p := testutil.NewPKI(t)
	doc := p.Sign(t, testutil.BlankPDF(), testutil.SignOptions{})
	doc = p.Sign(t, doc, testutil.SignOptions{Rect: [4]float64{300, 600, 500, 660}})
	sigs := run(t, doc, store(t, p, true), Options{})
	if len(sigs) != 2 {
		t.Fatalf("%d signatures", len(sigs))
	}
	first, second := sigs[0], sigs[1]
	if first.Revision != 1 || second.Revision != 2 || first.Coverage != "partial" || second.Coverage != "whole" {
		t.Fatalf("revisions: %d %s, %d %s", first.Revision, first.Coverage, second.Revision, second.Coverage)
	}
	if first.FieldName == second.FieldName {
		t.Fatal("ids not unique")
	}
	if first.Status != Valid || second.Status != Valid {
		t.Fatalf("status %s %s: %+v", first.Status, second.Status, first.Checks)
	}
	if c := check(t, first, "changes"); c.State != Info {
		t.Errorf("changes: %+v", c)
	}
}

func TestTimestamped(t *testing.T) {
	p := testutil.NewPKI(t)
	tsa := p.TSAServer(t)
	doc := p.Sign(t, testutil.BlankPDF(), testutil.SignOptions{TSAURL: tsa.URL})

	s := one(t, run(t, doc, store(t, p, true), Options{RequireTimestamp: true}))
	if s.Status != Valid || s.Timestamp == nil || !s.Timestamp.Trusted || s.SignedAtSource != "timestamp" {
		t.Fatalf("status %s ts %+v source %s: %+v", s.Status, s.Timestamp, s.SignedAtSource, s.Checks)
	}
	if s.Timestamp.Authority != "Refulgo eSign Test TSA" || check(t, s, "timestamp").State != Pass {
		t.Errorf("timestamp: %+v", s.Timestamp)
	}

	// Untrusted authority: unknown.
	s = one(t, run(t, doc, store(t, p, false), Options{}))
	if s.Status != Unknown || s.Timestamp.Trusted || check(t, s, "timestamp").State != Warn {
		t.Errorf("untrusted TSA: %s %+v", s.Status, s.Timestamp)
	}
}

func TestRequireTimestamp(t *testing.T) {
	p := testutil.NewPKI(t)
	doc := p.Sign(t, testutil.BlankPDF(), testutil.SignOptions{})
	s := one(t, run(t, doc, store(t, p, true), Options{RequireTimestamp: true}))
	if s.Status != Unknown || check(t, s, "timestamp").State != Warn {
		t.Fatalf("status %s", s.Status)
	}
}

func TestUnsigned(t *testing.T) {
	p := testutil.NewPKI(t)
	sigs := run(t, testutil.BlankPDF(), store(t, p, true), Options{})
	if len(sigs) != 0 || DocumentStatus(sigs) != Unsigned {
		t.Fatalf("%d signatures", len(sigs))
	}
}

func TestChangesAfterSigning(t *testing.T) {
	p := testutil.NewPKI(t)
	st := store(t, p, true)
	signed := p.Sign(t, testutil.BlankFormPDF(), testutil.SignOptions{})

	s := one(t, run(t, testutil.EditPageContent(t, signed), st, Options{}))
	if s.Status != Unknown || check(t, s, "changes").State != Warn || len(s.Changes) == 0 {
		t.Fatalf("page edit after approval: %s %+v", s.Status, check(t, s, "changes"))
	}
	s = one(t, run(t, testutil.FillField(t, signed, "Name", "Ana"), st, Options{}))
	if s.Status != Valid || check(t, s, "changes").State != Info {
		t.Fatalf("form fill after approval: %s %+v", s.Status, check(t, s, "changes"))
	}

	certified := p.Sign(t, testutil.BlankFormPDF(), testutil.SignOptions{Certify: 1, Invisible: true})
	s = one(t, run(t, certified, st, Options{}))
	if s.Status != Valid || s.MDP != 1 || check(t, s, "changes").State != Pass {
		t.Fatalf("certified, untouched: %s mdp=%d %+v", s.Status, s.MDP, s.Checks)
	}
	s = one(t, run(t, testutil.AddAnnotation(t, certified), st, Options{}))
	if s.Status != Invalid || check(t, s, "changes").State != Fail {
		t.Fatalf("comment on a P=1 document: %s %+v", s.Status, check(t, s, "changes"))
	}
}

func TestRevocationAndLTV(t *testing.T) {
	p := testutil.NewPKI(t)
	st := store(t, p, true)
	leafOK := p.OCSPResponse(t, p.Signer, testutil.OCSPOptions{Status: ocsp.Good})
	interOK := p.OCSPResponse(t, p.Intermediate, testutil.OCSPOptions{Status: ocsp.Good})

	// Embedded in the signature: revocation passes, LTV.
	var ria pdfrev.InfoArchival
	ria.AddOCSP(leafOK)
	ria.AddOCSP(interOK)
	doc := p.Sign(t, testutil.BlankPDF(), testutil.SignOptions{CMSRevocation: ria})
	s := one(t, run(t, doc, st, Options{}))
	if s.Status != Valid || !s.LTV || check(t, s, "revocation").State != Pass {
		t.Fatalf("CMS OCSP: %s ltv=%v %+v", s.Status, s.LTV, check(t, s, "revocation"))
	}
	if r := s.Chain[len(s.Chain)-1].Revocation; r == nil || r.Status != revocation.Good || r.Evidence.Source != revocation.SourceCMS {
		t.Fatalf("leaf revocation: %+v", r)
	}

	// Nothing embedded, offline: info, not LTV.
	plain := p.Sign(t, testutil.BlankPDF(), testutil.SignOptions{})
	s = one(t, run(t, plain, st, Options{}))
	if s.Status != Valid || s.LTV || check(t, s, "revocation").State != Info {
		t.Fatalf("no data: %s ltv=%v %+v", s.Status, s.LTV, check(t, s, "revocation"))
	}

	// Added later in a DSS: LTV.
	s = one(t, run(t, testutil.AddDSS(t, plain, [][]byte{leafOK, interOK}, nil, nil), st, Options{}))
	if !s.LTV || check(t, s, "revocation").State != Pass || check(t, s, "changes").State != Info {
		t.Fatalf("DSS: ltv=%v %+v %+v", s.LTV, check(t, s, "revocation"), check(t, s, "changes"))
	}

	// Revoked before signing: invalid.
	revoked := p.OCSPResponse(t, p.Signer, testutil.OCSPOptions{Status: ocsp.Revoked, RevokedAt: time.Now().Add(-time.Hour)})
	var bad pdfrev.InfoArchival
	bad.AddOCSP(revoked)
	s = one(t, run(t, p.Sign(t, testutil.BlankPDF(), testutil.SignOptions{CMSRevocation: bad}), st, Options{}))
	if s.Status != Invalid || check(t, s, "revocation").State != Fail {
		t.Fatalf("revoked: %s %+v", s.Status, check(t, s, "revocation"))
	}
}

// euList is an EU snapshot with one granted CA/QC service for signatures;
// seq tells snapshots apart (eutl.Snapshot.Key).
func euList(seq string, certs [][]byte, ids []eutl.SubjectSKI) *eutl.Snapshot {
	return &eutl.Snapshot{Lists: []eutl.List{{Country: "XX", Sequence: seq, Services: []eutl.Service{{
		Type: eutl.TypeCAQC, TSP: "Test TSP", Name: "Test QCA", Country: "XX", Certs: certs, SubjectSKIs: ids,
		History: []eutl.Period{{Type: eutl.TypeCAQC, Status: "granted", From: time.Now().Add(-48 * time.Hour), Additional: []string{"ForeSignatures"}}},
	}}}}}
}

func TestNoQualificationWithoutTrust(t *testing.T) {
	p := testutil.NewPKI(t)
	st := store(t, p, false)
	// The list names the issuing CA by subject and key identifier only, as
	// a copied CA certificate would also match; its certificate is not an
	// anchor, so the chain is untrusted.
	st.SetEU(euList("1", [][]byte{testutil.NewPKI(t).Intermediate.Raw}, []eutl.SubjectSKI{{Subject: p.Intermediate.Subject.String(), SKI: p.Intermediate.SubjectKeyId}}))
	if _, _, ok := st.ServiceFor(p.Intermediate, eutl.TypeCAQC, time.Now()); !ok {
		t.Fatal("precondition: the list should name the CA")
	}
	qc := p.LeafWith(t, "Q", time.Now().Add(-time.Hour), time.Now().Add(24*time.Hour), testutil.LeafOptions{Extra: []pkix.Extension{testutil.QCStatements(t, true, true, 1)}})
	doc := p.Sign(t, testutil.BlankPDF(), testutil.SignOptions{Signer: qc})
	s := one(t, run(t, doc, st, Options{}))
	if s.Status != Unknown || s.Qualified.Level != "" {
		t.Fatalf("untrusted chain qualified: %s %+v", s.Status, s.Qualified)
	}
	// Trusted through the same EU service, it is qualified.
	st.SetEU(euList("2", [][]byte{p.Intermediate.Raw}, nil))
	if s := one(t, run(t, doc, st, Options{})); s.Qualified.Level != "qes" {
		t.Fatalf("trusted chain: %s %+v", s.Status, s.Qualified)
	}
}
