package testutil

import (
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"io"
	"math/big"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/crypto/ocsp"
)

// OCSPOptions shape an OCSP response.
type OCSPOptions struct {
	Status     int // ocsp.Good, ocsp.Revoked, ocsp.Unknown
	RevokedAt  time.Time
	ThisUpdate time.Time // zero: a minute ago
	NextUpdate time.Time // zero: a day after ThisUpdate
	// Responder signs instead of the issuer (a delegated responder).
	Responder *x509.Certificate
}

// OCSPResponse returns a response for cert, signed by its issuer (the
// intermediate or the root) or by o.Responder.
func (p *PKI) OCSPResponse(t testing.TB, cert *x509.Certificate, o OCSPOptions) []byte {
	t.Helper()
	issuer := p.issuerOf(t, cert)
	if o.ThisUpdate.IsZero() {
		o.ThisUpdate = time.Now().Add(-time.Minute)
	}
	if o.NextUpdate.IsZero() {
		o.NextUpdate = o.ThisUpdate.Add(24 * time.Hour)
	}
	signer, key := issuer, p.keys[issuer]
	if o.Responder != nil {
		signer, key = o.Responder, p.keys[o.Responder]
	}
	raw, err := ocsp.CreateResponse(issuer, signer, ocsp.Response{
		Status: o.Status, SerialNumber: cert.SerialNumber, RevokedAt: o.RevokedAt,
		ThisUpdate: o.ThisUpdate, NextUpdate: o.NextUpdate, ProducedAt: o.ThisUpdate,
		Certificate: o.Responder, // embedded, as delegated responders do
	}, key)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

// Responder issues an OCSP responder certificate from the intermediate;
// ocspSigning false leaves out id-kp-OCSPSigning (an unauthorised responder).
func (p *PKI) Responder(t testing.TB, ocspSigning bool) *x509.Certificate {
	tmpl := &x509.Certificate{
		Subject:   pkix.Name{CommonName: "Refulgo eSign Test OCSP Responder"},
		KeyUsage:  x509.KeyUsageDigitalSignature,
		NotBefore: time.Now().Add(-48 * time.Hour), NotAfter: time.Now().Add(365 * 24 * time.Hour),
	}
	if ocspSigning {
		tmpl.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageOCSPSigning}
	}
	return p.issue(t, p.Intermediate, tmpl)
}

// CRL returns a CRL from the intermediate listing the given serials as
// revoked at the given times.
func (p *PKI) CRL(t testing.TB, revoked map[*big.Int]time.Time, thisUpdate time.Time) []byte {
	t.Helper()
	tmpl := &x509.RevocationList{Number: big.NewInt(1), ThisUpdate: thisUpdate, NextUpdate: thisUpdate.Add(7 * 24 * time.Hour)}
	for serial, at := range revoked {
		tmpl.RevokedCertificateEntries = append(tmpl.RevokedCertificateEntries, x509.RevocationListEntry{SerialNumber: serial, RevocationTime: at})
	}
	raw, err := x509.CreateRevocationList(rand.Reader, tmpl, p.Intermediate, p.keys[p.Intermediate])
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

// Server is a test HTTP endpoint counting its requests.
type Server struct {
	*httptest.Server
	Requests atomic.Int64
}

// OCSPServer answers OCSP requests for certificates of this PKI with the
// status set for their serial (Good when unset). Delay slows every answer.
func (p *PKI) OCSPServer(t testing.TB, statuses map[string]OCSPOptions, delay time.Duration) *Server {
	t.Helper()
	var mu sync.Mutex
	s := &Server{}
	s.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		s.Requests.Add(1)
		time.Sleep(delay)
		body, _ := io.ReadAll(r.Body)
		req, err := ocsp.ParseRequest(body)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		mu.Lock()
		o := statuses[req.SerialNumber.String()]
		mu.Unlock()
		cert := p.bySerial(req.SerialNumber)
		if cert == nil {
			http.Error(w, "unknown serial", http.StatusNotFound)
			return
		}
		w.Header().Set("Content-Type", "application/ocsp-response")
		w.Write(p.OCSPResponse(t, cert, o))
	}))
	t.Cleanup(s.Close)
	return s
}

// CRLServer serves a fixed CRL.
func (p *PKI) CRLServer(t testing.TB, crl []byte) *Server {
	s := &Server{}
	s.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		s.Requests.Add(1)
		w.Write(crl)
	}))
	t.Cleanup(s.Close)
	return s
}

func (p *PKI) issuerOf(t testing.TB, c *x509.Certificate) *x509.Certificate {
	for cert := range p.keys {
		if string(cert.RawSubject) == string(c.RawIssuer) && c.CheckSignatureFrom(cert) == nil {
			return cert
		}
	}
	t.Fatalf("no issuer for %s", c.Subject.CommonName)
	return nil
}

func (p *PKI) bySerial(serial *big.Int) *x509.Certificate {
	for cert := range p.keys {
		if cert.SerialNumber.Cmp(serial) == 0 {
			return cert
		}
	}
	return nil
}

// QCStatements builds a QC statements extension (ETSI EN 319 412-5):
// QcCompliance, QcSSCD and QcType with the given type OIDs' last arc
// (1 esign, 2 eseal, 3 web).
func QCStatements(t testing.TB, compliance, sscd bool, types ...int) pkix.Extension {
	t.Helper()
	type stmt struct {
		ID   asn1.ObjectIdentifier
		Info asn1.RawValue `asn1:"optional"`
	}
	var stmts []stmt
	if compliance {
		stmts = append(stmts, stmt{ID: asn1.ObjectIdentifier{0, 4, 0, 1862, 1, 1}})
	}
	if sscd {
		stmts = append(stmts, stmt{ID: asn1.ObjectIdentifier{0, 4, 0, 1862, 1, 4}})
	}
	if len(types) > 0 {
		var oids []asn1.ObjectIdentifier
		for _, n := range types {
			oids = append(oids, asn1.ObjectIdentifier{0, 4, 0, 1862, 1, 6, n})
		}
		info, err := asn1.Marshal(oids)
		if err != nil {
			t.Fatal(err)
		}
		stmts = append(stmts, stmt{ID: asn1.ObjectIdentifier{0, 4, 0, 1862, 1, 6}, Info: asn1.RawValue{FullBytes: info}})
	}
	v, err := asn1.Marshal(stmts)
	if err != nil {
		t.Fatal(err)
	}
	return pkix.Extension{Id: asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 1, 3}, Value: v}
}
