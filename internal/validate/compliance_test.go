package validate

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"math/big"
	"strings"
	"testing"
	"time"

	"github.com/Refulgo/esign-app/internal/integrity"
	"github.com/Refulgo/esign-app/internal/testutil"
	"github.com/Refulgo/esign-app/internal/trust"
	"golang.org/x/crypto/ocsp"
)

// newTSA replaces the PKI's timestamp authority with one issued by the
// root with the given extended key usage extension.
func newTSA(t *testing.T, p *testutil.PKI, eku pkix.Extension) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:    big.NewInt(time.Now().UnixNano()),
		Subject:         pkix.Name{CommonName: "Odd TSA"},
		KeyUsage:        x509.KeyUsageDigitalSignature,
		ExtraExtensions: []pkix.Extension{eku},
		NotBefore:       time.Now().Add(-48 * time.Hour), NotAfter: time.Now().Add(365 * 24 * time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, p.Root, &key.PublicKey, p.Key(p.Root))
	if err != nil {
		t.Fatal(err)
	}
	if p.TSA, err = x509.ParseCertificate(der); err != nil {
		t.Fatal(err)
	}
	p.TSAKey = key
}

// RFC 3161 §2.3: a timestamp authority's extended key usage is critical
// and for timestamping alone; otherwise the timestamp is not trusted.
func TestTimestampAuthorityUsage(t *testing.T) {
	both, _ := asnEKU(t, x509.ExtKeyUsageTimeStamping, x509.ExtKeyUsageEmailProtection)
	for name, eku := range map[string]pkix.Extension{
		"not critical": testutil.TimestampingEKU(t, false),
		"not alone":    both,
	} {
		t.Run(name, func(t *testing.T) {
			p := testutil.NewPKI(t)
			newTSA(t, p, eku)
			doc := p.Sign(t, testutil.BlankPDF(), testutil.SignOptions{TSAURL: p.TSAServer(t).URL})
			s := one(t, run(t, doc, store(t, p, true), Options{}))
			if s.Timestamp == nil || s.Timestamp.Trusted || s.Status != Unknown || check(t, s, "timestamp").State != Warn {
				t.Fatalf("%s %+v %+v", s.Status, s.Timestamp, check(t, s, "timestamp"))
			}
		})
	}
	if p := testutil.NewPKI(t); TimestampUsageProblem(p.TSA) != "" || TimestampUsageProblem(p.Signer) == "" {
		t.Fatal("usage rule")
	}
}

func asnEKU(t *testing.T, ekus ...x509.ExtKeyUsage) (pkix.Extension, error) {
	t.Helper()
	oids := map[x509.ExtKeyUsage]string{x509.ExtKeyUsageTimeStamping: "06082b06010505070308", x509.ExtKeyUsageEmailProtection: "06082b06010505070304"}
	var body []byte
	for _, e := range ekus {
		b, _ := hex.DecodeString(oids[e])
		body = append(body, b...)
	}
	return pkix.Extension{Id: oidExtKeyUsage, Critical: true, Value: append([]byte{0x30, byte(len(body))}, body...)}, nil
}

// The timestamp authority's chain is checked for revocation, and LTV
// needs its evidence too.
func TestTimestampAuthorityRevocation(t *testing.T) {
	p := testutil.NewPKI(t)
	st := store(t, p, true)
	doc := p.Sign(t, testutil.BlankPDF(), testutil.SignOptions{TSAURL: p.TSAServer(t).URL})
	leafOK := p.OCSPResponse(t, p.Signer, testutil.OCSPOptions{Status: ocsp.Good})
	interOK := p.OCSPResponse(t, p.Intermediate, testutil.OCSPOptions{Status: ocsp.Good})
	tsaOK := p.OCSPResponse(t, p.TSA, testutil.OCSPOptions{Status: ocsp.Good})
	tsaRevoked := p.OCSPResponse(t, p.TSA, testutil.OCSPOptions{Status: ocsp.Revoked, RevokedAt: time.Now().Add(-time.Hour)})

	// The signer's chain only: valid and LTV under the standard profile,
	// the timestamp's missing data noted.
	signerOnly := testutil.AddDSS(t, doc, [][]byte{leafOK, interOK}, nil, nil)
	s := one(t, run(t, signerOnly, st, Options{}))
	ts := check(t, s, "timestamp")
	if s.Status != Valid || !s.LTV || ts.State != Pass || !strings.Contains(ts.Detail, "timestamp authority's certificate") {
		t.Fatalf("signer only: %s ltv=%v %+v", s.Status, s.LTV, s.Checks)
	}
	// The strict profile asks for it, also for LTV.
	s = one(t, run(t, signerOnly, st, Options{Profile: ProfileStrict}))
	if check(t, s, "timestamp").State != Warn || s.LTV || !strings.Contains(check(t, s, "ltv").Detail, "timestamp authority") {
		t.Fatalf("strict: ltv=%v %+v", s.LTV, s.Checks)
	}

	// Both chains covered: LTV.
	s = one(t, run(t, testutil.AddDSS(t, doc, [][]byte{leafOK, interOK, tsaOK}, nil, nil), st, Options{}))
	if s.Status != Valid || !s.LTV || check(t, s, "timestamp").State != Pass {
		t.Fatalf("both: %s ltv=%v %+v", s.Status, s.LTV, s.Checks)
	}

	// The authority revoked before the timestamp: it proves nothing.
	s = one(t, run(t, testutil.AddDSS(t, doc, [][]byte{leafOK, interOK, tsaRevoked}, nil, nil), st, Options{}))
	if s.Status != Invalid || s.Timestamp.Trusted || s.LTV || check(t, s, "timestamp").State != Fail {
		t.Fatalf("revoked TSA: %s %+v", s.Status, s.Checks)
	}
}

// Weak cryptography and departures from the PAdES baseline are noted under
// the standard and lenient profiles, and make a signature unknown under
// the strict one.
func TestCryptoAndFormatRules(t *testing.T) {
	ir := integrity.Result{Kind: integrity.OK, TSKind: integrity.TSNone,
		Weak:       []string{"the signature uses SHA-1, which is no longer considered secure"},
		Deviations: []string{"it carries a signing-time attribute"}}
	for profile, want := range map[string]string{ProfileStandard: Info, ProfileLenient: Info, ProfileStrict: Warn} {
		d := &document{opts: Options{Profile: profile}}
		sig := Signature{ValidationTime: time.Now()}
		got := d.checks(sig, ir, nil, trust.Source{}, tsaFacts{}, nil, nil, nil, nil)
		s := Signature{Checks: got}
		for _, id := range []string{"algorithms", "format"} {
			if c := check(t, s, id); c.State != want {
				t.Errorf("%s %s: %+v", ProfileName(profile), id, c)
			}
		}
	}
}

// An algorithm this app cannot check leaves the signature unknown, not
// invalid.
func TestUnsupportedAlgorithmIsUnknown(t *testing.T) {
	p := testutil.NewPKI(t)
	doc := p.Sign(t, testutil.BlankPDF(), testutil.SignOptions{})
	sha256, _ := hex.DecodeString("0609608648016503040201")
	sha224, _ := hex.DecodeString("0609608648016503040204")
	swapped := swapAll(t, doc, sha256, sha224)
	s := one(t, run(t, swapped, store(t, p, true), Options{}))
	if s.Status != Unknown || check(t, s, "integrity").State != Warn {
		t.Fatalf("%s %+v", s.Status, s.Checks)
	}
}

// swapAll replaces, in the hex of a signature's /Contents, every
// occurrence of one DER encoding with another of the same length.
func swapAll(t *testing.T, doc, from, to []byte) []byte {
	t.Helper()
	out := bytes.Clone(doc)
	n := 0
	for _, enc := range []func([]byte) string{hex.EncodeToString, func(b []byte) string { return strings.ToUpper(hex.EncodeToString(b)) }} {
		f, r := []byte(enc(from)), []byte(enc(to))
		n += bytes.Count(out, f)
		out = bytes.ReplaceAll(out, f, r)
	}
	if n == 0 {
		t.Fatal("encoding not found")
	}
	return out
}
