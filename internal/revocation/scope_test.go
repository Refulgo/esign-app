package revocation

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"math/big"
	"strings"
	"testing"
	"time"

	"github.com/Refulgo/esign-app/internal/testutil"
	"golang.org/x/crypto/ocsp"
)

// crlWith makes a CRL signed by issuer with extra extensions and entries.
func crlWith(t *testing.T, p *testutil.PKI, issuer *x509.Certificate, this time.Time, entries []x509.RevocationListEntry, exts ...pkix.Extension) []byte {
	t.Helper()
	raw, err := x509.CreateRevocationList(rand.Reader, &x509.RevocationList{
		Number: big.NewInt(2), ThisUpdate: this, NextUpdate: this.Add(7 * 24 * time.Hour),
		RevokedCertificateEntries: entries, ExtraExtensions: exts,
	}, issuer, p.Key(issuer))
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func mustDER(t *testing.T, v any, params string) []byte {
	t.Helper()
	b, err := asn1.MarshalWithParams(v, params)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// idp encodes an issuing distribution point: fields are DER-encoded
// context-specific elements in order.
func idp(t *testing.T, fields ...[]byte) pkix.Extension {
	var body []byte
	for _, f := range fields {
		body = append(body, f...)
	}
	return pkix.Extension{Id: oidIssuingDistPoint, Critical: true, Value: mustDER(t, asn1.RawValue{Class: asn1.ClassUniversal, Tag: asn1.TagSequence, IsCompound: true, Bytes: body}, "")}
}

func idpFlag(t *testing.T, tag int) []byte {
	return mustDER(t, true, "tag:"+itoa(tag))
}

func itoa(i int) string { return big.NewInt(int64(i)).String() }

// idpURI is distributionPoint [0] { fullName [0] { URI [6] } }.
func idpURI(t *testing.T, uri string) []byte {
	name := mustDER(t, asn1.RawValue{Class: asn1.ClassContextSpecific, Tag: 6, Bytes: []byte(uri)}, "")
	full := mustDER(t, asn1.RawValue{Class: asn1.ClassContextSpecific, Tag: 0, IsCompound: true, Bytes: name}, "")
	return mustDER(t, asn1.RawValue{Class: asn1.ClassContextSpecific, Tag: 0, IsCompound: true, Bytes: full}, "")
}

func TestCRLScope(t *testing.T) {
	p := testutil.NewPKI(t)
	now := time.Now()
	const url = "http://crl.example/ca.crl"
	leaf := p.LeafWith(t, "CRL Scope Signer", now.Add(-time.Hour), now.Add(time.Hour), testutil.LeafOptions{CRL: url})
	this := now.Add(-time.Minute)
	check := func(cert, issuer *x509.Certificate, crl []byte) Result {
		return Check(ctx, cert, issuer, now, Pool{CRL: []Item{{crl, SourceDSS}}}, nil)
	}
	reasons := mustDER(t, asn1.BitString{Bytes: []byte{0x40}, BitLength: 2}, "tag:3")

	for name, c := range map[string]struct {
		cert, issuer *x509.Certificate
		ext          pkix.Extension
		want         string // "" for good, else part of the detail
	}{
		"CA certificates only, for a leaf": {leaf, p.Intermediate, idp(t, idpFlag(t, 2)), "CA certificates only"},
		"user certificates only, for a CA": {p.Intermediate, p.Root, idp(t, idpFlag(t, 1)), "end-entity certificates only"},
		"user certificates only, for leaf": {leaf, p.Intermediate, idp(t, idpFlag(t, 1)), ""},
		"CA certificates only, for a CA":   {p.Intermediate, p.Root, idp(t, idpFlag(t, 2)), ""},
		"some reasons only":                {leaf, p.Intermediate, idp(t, reasons), "some revocation reasons"},
		"indirect":                         {leaf, p.Intermediate, idp(t, idpFlag(t, 4)), "indirect"},
		"attribute certificates":           {leaf, p.Intermediate, idp(t, idpFlag(t, 5)), "attribute certificates"},
		"the certificate's point":          {leaf, p.Intermediate, idp(t, idpURI(t, url)), ""},
		"another point":                    {leaf, p.Intermediate, idp(t, idpURI(t, "http://crl.example/part2.crl")), "another distribution point"},
		"a point, certificate names none":  {p.Signer, p.Intermediate, idp(t, idpURI(t, url)), "another distribution point"},
		"unknown critical extension":       {leaf, p.Intermediate, pkix.Extension{Id: asn1.ObjectIdentifier{1, 2, 3, 4}, Critical: true, Value: []byte{5, 0}}, "critical extension"},
		"unknown non-critical extension":   {leaf, p.Intermediate, pkix.Extension{Id: asn1.ObjectIdentifier{1, 2, 3, 4}, Value: []byte{5, 0}}, ""},
		"delta":                            {leaf, p.Intermediate, pkix.Extension{Id: oidDeltaCRLIndicator, Critical: true, Value: mustDER(t, 1, "")}, "delta"},
	} {
		r := check(c.cert, c.issuer, crlWith(t, p, c.issuer, this, nil, c.ext))
		if c.want == "" {
			if r.Status != Good {
				t.Errorf("%s: %+v, want good", name, r)
			}
		} else if r.Status != Unavailable || !strings.Contains(r.Detail, c.want) {
			t.Errorf("%s: %+v, want unavailable with %q", name, r, c.want)
		}
	}

	// A critical entry extension that is not understood spoils the CRL.
	other := p.Leaf(t, "Someone Else", now.Add(-time.Hour), now.Add(time.Hour))
	entry := x509.RevocationListEntry{SerialNumber: other.SerialNumber, RevocationTime: now.Add(-time.Hour),
		ExtraExtensions: []pkix.Extension{{Id: asn1.ObjectIdentifier{2, 5, 29, 29}, Critical: true, Value: []byte{0x30, 0}}}}
	if r := check(leaf, p.Intermediate, crlWith(t, p, p.Intermediate, this, []x509.RevocationListEntry{entry})); r.Status != Unavailable || !strings.Contains(r.Detail, "entry") {
		t.Errorf("critical entry extension: %+v", r)
	}
}

func TestOCSPCertID(t *testing.T) {
	p := testutil.NewPKI(t)
	now := time.Now()
	respond := func(certIDIssuer *x509.Certificate, h crypto.Hash) []byte {
		raw, err := ocsp.CreateResponse(certIDIssuer, p.Intermediate, ocsp.Response{
			Status: ocsp.Good, SerialNumber: p.Signer.SerialNumber, IssuerHash: h,
			ThisUpdate: now.Add(-time.Minute), NextUpdate: now.Add(time.Hour), ProducedAt: now.Add(-time.Minute),
		}, p.Key(p.Intermediate))
		if err != nil {
			t.Fatal(err)
		}
		return raw
	}
	if r := Check(ctx, p.Signer, p.Intermediate, now, pool(respond(p.Intermediate, crypto.SHA256)), nil); r.Status != Good {
		t.Fatalf("SHA-256 CertID: %+v", r)
	}
	// Signed with the right key, the right serial, but about another
	// issuer's certificate: not an answer for this one.
	if r := Check(ctx, p.Signer, p.Intermediate, now, pool(respond(p.Root, crypto.SHA1)), nil); r.Status != Unavailable {
		t.Fatalf("CertID naming another issuer: %+v", r)
	}
}

// delegatedResponder issues an OCSP responder certificate from the
// intermediate, with id-pkix-ocsp-nocheck when asked.
func delegatedResponder(t *testing.T, p *testutil.PKI, noCheck bool) (*x509.Certificate, crypto.Signer) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(time.Now().UnixNano()),
		Subject:      pkix.Name{CommonName: "Delegated Responder"},
		KeyUsage:     x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageOCSPSigning},
		NotBefore: time.Now().Add(-48 * time.Hour), NotAfter: time.Now().Add(48 * time.Hour),
	}
	if noCheck {
		tmpl.ExtraExtensions = []pkix.Extension{{Id: oidOCSPNoCheck, Value: []byte{5, 0}}}
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, p.Intermediate, &key.PublicKey, p.Key(p.Intermediate))
	if err != nil {
		t.Fatal(err)
	}
	c, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return c, key
}

func TestDelegatedResponderRevoked(t *testing.T) {
	p := testutil.NewPKI(t)
	now := time.Now()
	for _, noCheck := range []bool{false, true} {
		resp, key := delegatedResponder(t, p, noCheck)
		if NoCheck(resp) != noCheck {
			t.Fatalf("NoCheck = %v", !noCheck)
		}
		answer, err := ocsp.CreateResponse(p.Intermediate, resp, ocsp.Response{
			Status: ocsp.Good, SerialNumber: p.Signer.SerialNumber, Certificate: resp,
			ThisUpdate: now.Add(-time.Minute), NextUpdate: now.Add(time.Hour), ProducedAt: now.Add(-time.Minute),
		}, key)
		if err != nil {
			t.Fatal(err)
		}
		// Without evidence about the responder, it is accepted either way.
		if r := Check(ctx, p.Signer, p.Intermediate, now, pool(answer), nil); r.Status != Good {
			t.Fatalf("nocheck %v, nothing about the responder: %+v", noCheck, r)
		}
		// A CRL showing the responder revoked before it answered.
		crl := p.CRL(t, map[*big.Int]time.Time{resp.SerialNumber: now.Add(-time.Hour)}, now.Add(-30*time.Minute))
		_, err = evalOCSP(Item{answer, SourceDSS}, p.Signer, p.Intermediate, Pool{CRL: []Item{{crl, SourceDSS}}})
		if noCheck && err != nil {
			t.Fatalf("nocheck responder refused: %v", err)
		}
		if !noCheck && (err == nil || !strings.Contains(err.Error(), "revoked when it answered")) {
			t.Fatalf("revoked responder accepted: %v", err)
		}
	}
}

func TestCertificateHold(t *testing.T) {
	p := testutil.NewPKI(t)
	now := time.Now()
	held := []x509.RevocationListEntry{{SerialNumber: p.Signer.SerialNumber, RevocationTime: now.Add(-60 * 24 * time.Hour), ReasonCode: ocsp.CertificateHold}}
	// A CRL speaking for the time in question: on hold then, so revoked.
	if r := Check(ctx, p.Signer, p.Intermediate, now, Pool{CRL: []Item{{crlWith(t, p, p.Intermediate, now.Add(-time.Hour), held), SourceDSS}}}, nil); r.Status != Revoked {
		t.Fatalf("current hold: %+v", r)
	}
	// An old CRL: the hold may have been lifted since, so it says nothing.
	old := crlWith(t, p, p.Intermediate, now.Add(-30*24*time.Hour), held)
	if r := Check(ctx, p.Signer, p.Intermediate, now, Pool{CRL: []Item{{old, SourceDSS}}}, nil); r.Status != Unavailable {
		t.Fatalf("old hold: %+v", r)
	}
	// The same as a plain revocation is final.
	held[0].ReasonCode = 1 // keyCompromise
	if r := Check(ctx, p.Signer, p.Intermediate, now, Pool{CRL: []Item{{crlWith(t, p, p.Intermediate, now.Add(-30*24*time.Hour), held), SourceDSS}}}, nil); r.Status != Revoked {
		t.Fatalf("old revocation: %+v", r)
	}
	// OCSP: an old answer saying "on hold" does not count either.
	this := now.Add(-48 * time.Hour)
	raw, err := ocsp.CreateResponse(p.Intermediate, p.Intermediate, ocsp.Response{
		Status: ocsp.Revoked, RevocationReason: ocsp.CertificateHold, RevokedAt: this.Add(-time.Hour), SerialNumber: p.Signer.SerialNumber,
		ThisUpdate: this, NextUpdate: this.Add(24 * time.Hour), ProducedAt: this,
	}, p.Key(p.Intermediate))
	if err != nil {
		t.Fatal(err)
	}
	if r := Check(ctx, p.Signer, p.Intermediate, now, pool(raw), nil); r.Status != Unavailable {
		t.Fatalf("old OCSP hold: %+v", r)
	}
	if r := Check(ctx, p.Signer, p.Intermediate, this.Add(time.Hour), pool(raw), nil); r.Status != Revoked {
		t.Fatalf("OCSP hold at its time: %+v", r)
	}
}

// basicOCSP builds a good OCSP response by hand, signed by the issuer, with
// response extensions (x/crypto/ocsp writes single extensions only).
func basicOCSP(t *testing.T, p *testutil.PKI, cert, issuer *x509.Certificate, this time.Time, exts []pkix.Extension) []byte {
	t.Helper()
	keyHash := sha1.Sum(subjectKey(issuer))
	nameHash := sha1.Sum(issuer.RawSubject)
	type certID struct {
		HashAlgorithm pkix.AlgorithmIdentifier
		NameHash      []byte
		KeyHash       []byte
		Serial        *big.Int
	}
	type single struct {
		CertID     certID
		Good       asn1.RawValue
		ThisUpdate time.Time `asn1:"generalized"`
		NextUpdate time.Time `asn1:"generalized,explicit,tag:0"`
	}
	type tbs struct {
		ResponderID asn1.RawValue
		ProducedAt  time.Time `asn1:"generalized"`
		Responses   []single
		Extensions  []pkix.Extension `asn1:"explicit,tag:1,optional"`
	}
	this = this.UTC().Truncate(time.Second)
	tbsDER := mustDER(t, tbs{
		ResponderID: asn1.RawValue{Class: asn1.ClassContextSpecific, Tag: 2, IsCompound: true, Bytes: mustDER(t, keyHash[:], "")},
		ProducedAt:  this,
		Responses: []single{{
			CertID:     certID{pkix.AlgorithmIdentifier{Algorithm: asn1.ObjectIdentifier{1, 3, 14, 3, 2, 26}, Parameters: asn1.NullRawValue}, nameHash[:], keyHash[:], cert.SerialNumber},
			Good:       asn1.RawValue{Class: asn1.ClassContextSpecific, Tag: 0},
			ThisUpdate: this, NextUpdate: this.Add(24 * time.Hour),
		}},
		Extensions: exts,
	}, "")
	digest := sha256.Sum256(tbsDER)
	sig, err := p.Key(issuer).Sign(rand.Reader, digest[:], crypto.SHA256)
	if err != nil {
		t.Fatal(err)
	}
	basic := mustDER(t, struct {
		TBS       asn1.RawValue
		Algorithm pkix.AlgorithmIdentifier
		Signature asn1.BitString
	}{asn1.RawValue{FullBytes: tbsDER}, pkix.AlgorithmIdentifier{Algorithm: asn1.ObjectIdentifier{1, 2, 840, 10045, 4, 3, 2}}, asn1.BitString{Bytes: sig, BitLength: 8 * len(sig)}}, "")
	type bytesASN1 struct {
		Type     asn1.ObjectIdentifier
		Response []byte
	}
	return mustDER(t, struct {
		Status   asn1.Enumerated
		Response bytesASN1 `asn1:"explicit,tag:0"`
	}{0, bytesASN1{asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 48, 1, 1}, basic}}, "")
}

func TestAnswersAfterExpiry(t *testing.T) {
	p := testutil.NewPKI(t)
	now := time.Now()
	expired := p.Leaf(t, "Expired Signer", now.Add(-10*24*time.Hour), now.Add(-5*24*time.Hour))
	signedAt := now.Add(-7 * 24 * time.Hour)
	this := now.Add(-time.Hour)

	// OCSP after expiry: only under an archive cutoff covering it.
	if r := Check(ctx, expired, p.Intermediate, signedAt, pool(basicOCSP(t, p, expired, p.Intermediate, this, nil)), nil); r.Status != Unavailable || !strings.Contains(r.Detail, "expired") {
		t.Fatalf("OCSP after expiry: %+v", r)
	}
	cutoff := func(at time.Time) []pkix.Extension {
		return []pkix.Extension{{Id: oidOCSPArchiveCutoff, Value: mustDER(t, at.UTC().Truncate(time.Second), "generalized")}}
	}
	if r := Check(ctx, expired, p.Intermediate, signedAt, pool(basicOCSP(t, p, expired, p.Intermediate, this, cutoff(now.Add(-365*24*time.Hour)))), nil); r.Status != Good {
		t.Fatalf("OCSP with archive cutoff: %+v", r)
	}
	if r := Check(ctx, expired, p.Intermediate, signedAt, pool(basicOCSP(t, p, expired, p.Intermediate, this, cutoff(now.Add(-24*time.Hour)))), nil); r.Status != Unavailable {
		t.Fatalf("OCSP with an archive cutoff after expiry: %+v", r)
	}
	// Before expiry: as always.
	if r := Check(ctx, p.Signer, p.Intermediate, now, pool(basicOCSP(t, p, p.Signer, p.Intermediate, this, nil)), nil); r.Status != Good {
		t.Fatalf("hand-built OCSP: %+v", r)
	}

	// CRL after expiry: only with ExpiredCertsOnCRL covering it.
	if r := Check(ctx, expired, p.Intermediate, signedAt, Pool{CRL: []Item{{crlWith(t, p, p.Intermediate, this, nil), SourceDSS}}}, nil); r.Status != Unavailable || !strings.Contains(r.Detail, "expired") {
		t.Fatalf("CRL after expiry: %+v", r)
	}
	kept := pkix.Extension{Id: oidExpiredCertsOnCRL, Value: mustDER(t, now.Add(-365*24*time.Hour).UTC().Truncate(time.Second), "generalized")}
	if r := Check(ctx, expired, p.Intermediate, signedAt, Pool{CRL: []Item{{crlWith(t, p, p.Intermediate, this, nil, kept), SourceDSS}}}, nil); r.Status != Good {
		t.Fatalf("CRL with ExpiredCertsOnCRL: %+v", r)
	}
	// A CRL issued before expiry and valid over the signing time.
	if r := Check(ctx, expired, p.Intermediate, signedAt, Pool{CRL: []Item{{crlWith(t, p, p.Intermediate, signedAt.Add(-time.Hour), nil), SourceDSS}}}, nil); r.Status != Good {
		t.Fatalf("CRL before expiry: %+v", r)
	}
	// Listed after expiry still counts as revoked.
	listed := []x509.RevocationListEntry{{SerialNumber: expired.SerialNumber, RevocationTime: now.Add(-8 * 24 * time.Hour)}}
	if r := Check(ctx, expired, p.Intermediate, signedAt, Pool{CRL: []Item{{crlWith(t, p, p.Intermediate, this, listed), SourceDSS}}}, nil); r.Status != Revoked {
		t.Fatalf("revoked after expiry: %+v", r)
	}
}
