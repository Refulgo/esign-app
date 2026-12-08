// Package revocation decides whether certificates were revoked, from OCSP
// responses and CRLs embedded in a signature (CMS adbe-revocationInfoArchival),
// in the document security store, or fetched online, and whether a signature
// carries enough of them for long-term validation (LTV).
//
// Evidence is checked properly: the responder must be the issuing CA or a
// responder it delegated (id-kp-OCSPSigning), a CRL must be signed by the
// issuer, and evidence must be fresh for the time it is used at: produced at
// or after that time, or valid over it (thisUpdate..nextUpdate).
package revocation

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/asn1"
	"fmt"
	"slices"
	"time"

	"github.com/Refulgo/esign-app/internal/eutl"
	"github.com/Refulgo/esign-app/internal/pdfsig"
	pdfrev "github.com/digitorus/pdfsign/revocation"
	"github.com/digitorus/pkcs7"
	"golang.org/x/crypto/ocsp"
)

// Sources of evidence.
const (
	SourceCMS    = "cms"    // embedded in the signature
	SourceDSS    = "dss"    // the document security store
	SourceOnline = "online" // fetched from the certificate authority
)

// Statuses.
const (
	Good        = "good"
	Revoked     = "revoked"
	Unknown     = "unknown"     // the responder does not know the certificate
	Unavailable = "unavailable" // no usable evidence
)

// Item is one OCSP response or CRL.
type Item struct {
	Raw    []byte
	Source string
}

// Pool is the evidence available for a signature.
type Pool struct {
	OCSP, CRL []Item
	// Certs may hold responder certificates not embedded in responses.
	Certs []*x509.Certificate
}

// OIDRevocationInfoArchival is Adobe's signed attribute carrying OCSP
// responses and CRLs in the signature.
var OIDRevocationInfoArchival = asn1.ObjectIdentifier{1, 2, 840, 113583, 1, 1, 8}

// FromCMS reads the revocation data a signature carries.
func FromCMS(p7 *pkcs7.PKCS7) Pool {
	var p Pool
	if p7 == nil {
		return p
	}
	var ria pdfrev.InfoArchival
	if p7.UnmarshalSignedAttribute(OIDRevocationInfoArchival, &ria) == nil {
		for _, o := range ria.OCSP {
			p.OCSP = append(p.OCSP, Item{o.FullBytes, SourceCMS})
		}
		for _, c := range ria.CRL {
			p.CRL = append(p.CRL, Item{c.FullBytes, SourceCMS})
		}
	}
	p.Certs = append(p.Certs, p7.Certificates...)
	return p
}

// FromDSS reads the document security store.
func FromDSS(d pdfsig.DSS) Pool {
	var p Pool
	for _, o := range d.OCSPs {
		p.OCSP = append(p.OCSP, Item{o, SourceDSS})
	}
	for _, c := range d.CRLs {
		p.CRL = append(p.CRL, Item{c, SourceDSS})
	}
	p.Certs = d.Certs
	return p
}

// Merge returns the evidence of both pools, p's first.
func (p Pool) Merge(q Pool) Pool {
	return Pool{
		OCSP:  append(append([]Item{}, p.OCSP...), q.OCSP...),
		CRL:   append(append([]Item{}, p.CRL...), q.CRL...),
		Certs: append(append([]*x509.Certificate{}, p.Certs...), q.Certs...),
	}
}

// Evidence is the response or CRL a result rests on.
type Evidence struct {
	Method     string     `json:"method"` // ocsp | crl
	Source     string     `json:"source"` // cms | dss | online
	ThisUpdate time.Time  `json:"thisUpdate"`
	NextUpdate *time.Time `json:"nextUpdate,omitempty"`
	ProducedAt *time.Time `json:"producedAt,omitempty"`
	Responder  string     `json:"responder"`

	raw []byte // the response or CRL itself, handed out by CheckRaw only
}

// Result is a certificate's revocation status.
type Result struct {
	Status    string     `json:"status"`
	RevokedAt *time.Time `json:"revokedAt,omitempty"`
	Evidence  *Evidence  `json:"evidence,omitempty"`
	// Detail explains an unavailable status (what was missing or wrong).
	Detail string `json:"detail,omitempty"`

	// hold marks a revocation with reason certificateHold: a suspension,
	// which may be lifted, so it counts only where the evidence speaks for
	// the time in question.
	hold bool
}

// Check finds the status of cert (issued by issuer) at time at: from the
// pool, then online when f is not nil and the pool had nothing usable.
//
// Check runs in its own goroutine per certificate; a panic while parsing
// evidence (CMS and CRL parsers panic on some malformed input) makes the
// status unavailable rather than ending the app.
func Check(ctx context.Context, cert, issuer *x509.Certificate, at time.Time, pool Pool, f *Fetcher) Result {
	res, _ := CheckRaw(ctx, cert, issuer, at, pool, f)
	return res
}

// CheckRaw is Check, also returning the OCSP response or CRL the result
// rests on, for embedding it (signing).
func CheckRaw(ctx context.Context, cert, issuer *x509.Certificate, at time.Time, pool Pool, f *Fetcher) (res Result, raw []byte) {
	defer func() {
		if v := recover(); v != nil {
			res, raw = Result{Status: Unavailable, Detail: fmt.Sprint("could not read the revocation data: ", v)}, nil
		}
	}()
	res = check(ctx, cert, issuer, at, pool, f)
	if res.Evidence != nil {
		raw, res.Evidence.raw = res.Evidence.raw, nil
	}
	return res, raw
}

func check(ctx context.Context, cert, issuer *x509.Certificate, at time.Time, pool Pool, f *Fetcher) Result {
	res, problems := fromPool(cert, issuer, at, pool)
	if res.Status != Unavailable {
		return res
	}
	if f != nil {
		// try evaluates one fetched answer; ok when it settles the status.
		try := func(p Pool, err error, what string) (Result, bool) {
			if err != nil {
				problems = append(problems, fmt.Sprintf("%s: %v", what, err))
				return Result{}, false
			}
			r, ps := fromPool(cert, issuer, at, p)
			problems = append(problems, ps...)
			return r, r.Status != Unavailable
		}
		for _, url := range cert.OCSPServer {
			raw, err := f.OCSP(ctx, url, cert, issuer)
			if r, ok := try(Pool{OCSP: []Item{{raw, SourceOnline}}, Certs: pool.Certs}, err, "OCSP "+url); ok {
				return r
			}
		}
		for _, url := range cert.CRLDistributionPoints {
			raw, err := f.CRL(ctx, url)
			if r, ok := try(Pool{CRL: []Item{{raw, SourceOnline}}}, err, "CRL "+url); ok {
				return r
			}
		}
		if len(cert.OCSPServer) == 0 && len(cert.CRLDistributionPoints) == 0 {
			problems = append(problems, "the certificate names no OCSP responder or CRL")
		}
	}
	res.Detail = "no revocation data"
	if len(problems) > 0 {
		res.Detail = problems[0]
	}
	return res
}

// fromPool evaluates the pool's evidence. A usable "revoked" wins over
// "good", which wins over "unknown".
func fromPool(cert, issuer *x509.Certificate, at time.Time, pool Pool) (Result, []string) {
	var results []Result
	var problems []string
	add := func(r Result, err error) {
		// A revocation is final: a revoked answer counts whatever its age;
		// other answers (a suspension too) only for the time they speak for.
		if err == nil && (r.Status != Revoked || r.hold) {
			var next time.Time
			if r.Evidence.NextUpdate != nil {
				next = *r.Evidence.NextUpdate
			}
			var grace time.Duration
			if r.Evidence.Source == SourceCMS {
				grace = cmsGrace
			}
			err = fresh(r.Evidence.ThisUpdate, next, at, grace)
		}
		switch {
		case err == errNotFor:
		case err != nil:
			problems = append(problems, err.Error())
		default:
			results = append(results, r)
		}
	}
	for _, it := range pool.OCSP {
		add(evalOCSP(it, cert, issuer, pool))
	}
	for _, it := range pool.CRL {
		add(evalCRL(it, cert, issuer))
	}
	for _, status := range []string{Revoked, Good, Unknown} {
		if i := slices.IndexFunc(results, func(r Result) bool { return r.Status == status }); i >= 0 {
			return results[i], nil
		}
	}
	return Result{Status: Unavailable}, problems
}

var errNotFor = fmt.Errorf("evidence for another certificate")

// clockSkew tolerates evidence a little ahead of our clock.
const clockSkew = 5 * time.Minute

// cmsGrace is how long before the signing time evidence embedded in the
// signature itself may be issued: the signer fetches it before signing (a
// PIN prompt and a timestamp can come in between), as Acrobat does for
// certifications that allow no later update.
const cmsGrace = 15 * time.Minute

// fresh reports whether evidence issued at thisUpdate (valid until
// nextUpdate, zero for unknown) speaks for time at. grace lets it be issued
// that long before at; it does not extend nextUpdate.
func fresh(thisUpdate, nextUpdate, at time.Time, grace time.Duration) error {
	if thisUpdate.After(time.Now().Add(clockSkew)) {
		return fmt.Errorf("evidence dated in the future (%s)", thisUpdate.UTC().Format(time.RFC3339))
	}
	if !thisUpdate.Before(at) {
		return nil // issued after the time in question
	}
	if !nextUpdate.IsZero() && !at.After(nextUpdate) {
		return nil // valid over the time in question
	}
	if nextUpdate.IsZero() && !thisUpdate.Before(at.Add(-grace)) {
		return nil // issued just before, with no expiry of its own
	}
	return fmt.Errorf("evidence from %s is too old for %s", thisUpdate.UTC().Format("2006-01-02"), at.UTC().Format("2006-01-02"))
}

var oidOCSPNoCheck = asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 48, 1, 5}

func evalOCSP(it Item, cert, issuer *x509.Certificate, pool Pool) (Result, error) {
	resp, err := ocsp.ParseResponseForCert(it.Raw, cert, nil)
	if err != nil {
		if pe, ok := err.(ocsp.ParseError); ok && string(pe) == "no response matching the supplied certificate" {
			return Result{}, errNotFor
		}
		return Result{}, fmt.Errorf("unreadable OCSP response: %v", err)
	}
	// The library matches the CertID by serial only: the issuer's name and
	// key hashes must match too (RFC 6960 §4.1.1), or the answer is about
	// another CA's certificate with the same serial.
	matches, cutoff, err := ocspDetails(it.Raw, cert, issuer)
	if err != nil {
		return Result{}, fmt.Errorf("unreadable OCSP response: %v", err)
	}
	if !matches {
		return Result{}, errNotFor
	}
	responder, err := ocspResponder(resp, issuer, pool)
	if err != nil {
		return Result{}, err
	}
	if !resp.ProducedAt.IsZero() && (resp.ProducedAt.Before(responder.NotBefore) || resp.ProducedAt.After(responder.NotAfter)) {
		return Result{}, fmt.Errorf("the OCSP responder's certificate was not valid when it answered")
	}
	ev := &Evidence{Method: "ocsp", Source: it.Source, ThisUpdate: resp.ThisUpdate, Responder: eutl.DisplayName(responder), raw: it.Raw}
	if !resp.NextUpdate.IsZero() {
		n := resp.NextUpdate
		ev.NextUpdate = &n
	}
	if !resp.ProducedAt.IsZero() {
		p := resp.ProducedAt
		ev.ProducedAt = &p
	}
	switch resp.Status {
	case ocsp.Good:
		// A responder may forget a certificate once it expires: a later
		// "good" counts only under an archive cutoff covering it.
		if !coversExpired(resp.ThisUpdate, cert.NotAfter, cutoff) {
			return Result{}, fmt.Errorf("the OCSP answer was given after the certificate expired, and the responder does not state that it keeps expired certificates")
		}
		return Result{Status: Good, Evidence: ev}, nil
	case ocsp.Revoked:
		t := resp.RevokedAt
		return Result{Status: Revoked, RevokedAt: &t, Evidence: ev, hold: resp.RevocationReason == ocsp.CertificateHold}, nil
	}
	return Result{Status: Unknown, Evidence: ev}, nil
}

// ocspResponder finds and checks who signed an OCSP response: the issuer
// itself, or a responder certificate the issuer signed for OCSP signing.
//
// A delegated responder's own certificate is not looked up online. With
// id-pkix-ocsp-nocheck it needs no check (RFC 6960 §4.2.2.2.1); without it,
// it is refused only when a CRL of the issuer in the pool shows it revoked
// when it answered, and accepted otherwise (as most PDF validators do).
func ocspResponder(resp *ocsp.Response, issuer *x509.Certificate, pool Pool) (*x509.Certificate, error) {
	candidates := []*x509.Certificate{}
	if resp.Certificate != nil {
		candidates = append(candidates, resp.Certificate)
	} else {
		candidates = append(candidates, issuer)
		candidates = append(candidates, pool.Certs...)
	}
	for _, c := range candidates {
		if resp.Certificate == nil && resp.CheckSignatureFrom(c) != nil {
			continue
		}
		if bytes.Equal(c.RawSubjectPublicKeyInfo, issuer.RawSubjectPublicKeyInfo) {
			return c, nil // the issuing CA answers itself
		}
		if c.CheckSignatureFrom(issuer) != nil {
			continue
		}
		delegated := false
		for _, e := range c.ExtKeyUsage {
			delegated = delegated || e == x509.ExtKeyUsageOCSPSigning
		}
		if !delegated {
			return nil, fmt.Errorf("the OCSP responder %q is not authorised to answer for its CA", eutl.DisplayName(c))
		}
		if !NoCheck(c) && responderRevoked(c, issuer, resp.ProducedAt, pool.CRL) {
			return nil, fmt.Errorf("the OCSP responder %q was revoked when it answered", eutl.DisplayName(c))
		}
		return c, nil
	}
	return nil, fmt.Errorf("the OCSP response is not signed by the certificate's CA or a responder it authorised")
}

// responderRevoked reports whether one of crls (the issuer's) shows the
// delegated responder c revoked at or before t (now when zero). Evidence
// about the responder is not looked for further: no OCSP about it, no fetch.
func responderRevoked(c, issuer *x509.Certificate, t time.Time, crls []Item) bool {
	if t.IsZero() {
		t = time.Now()
	}
	for _, it := range crls {
		r, err := evalCRL(it, c, issuer)
		if err == nil && r.Status == Revoked && !r.RevokedAt.After(t) {
			return true
		}
	}
	return false
}

func evalCRL(it Item, cert, issuer *x509.Certificate) (Result, error) {
	crl, err := x509.ParseRevocationList(it.Raw)
	if err != nil {
		return Result{}, fmt.Errorf("unreadable CRL: %v", err)
	}
	if !bytes.Equal(crl.RawIssuer, cert.RawIssuer) {
		return Result{}, errNotFor
	}
	if err := crl.CheckSignatureFrom(issuer); err != nil {
		return Result{}, fmt.Errorf("the CRL is not signed by the certificate's CA: %v", err)
	}
	// A CRL answers only within its scope: not a delta or indirect CRL, nor
	// a partition leaving the certificate out, nor one whose critical
	// extensions are not understood.
	expiredOn, err := crlScope(crl, cert)
	if err != nil {
		return Result{}, err
	}
	ev := &Evidence{Method: "crl", Source: it.Source, ThisUpdate: crl.ThisUpdate, Responder: eutl.DisplayName(issuer), raw: it.Raw}
	if !crl.NextUpdate.IsZero() {
		n := crl.NextUpdate
		ev.NextUpdate = &n
	}
	for _, e := range crl.RevokedCertificateEntries {
		if e.SerialNumber.Cmp(cert.SerialNumber) == 0 {
			t := e.RevocationTime
			return Result{Status: Revoked, RevokedAt: &t, Evidence: ev, hold: e.ReasonCode == ocsp.CertificateHold}, nil
		}
	}
	// A CA may drop a certificate from its CRL once it expires: a later CRL
	// not listing it counts only under ExpiredCertsOnCRL covering it.
	if !coversExpired(crl.ThisUpdate, cert.NotAfter, expiredOn) {
		return Result{}, fmt.Errorf("the CRL was issued after the certificate expired, and does not state that it keeps expired certificates")
	}
	return Result{Status: Good, Evidence: ev}, nil
}

// LTV reports whether the embedded evidence (no online fetch) covers every
// certificate below the trust anchor, chain[anchor], at time at. chain is
// leaf first. It returns the names of certificates left uncovered.
func LTV(ctx context.Context, chain []*x509.Certificate, anchor int, at time.Time, pool Pool) (bool, []string) {
	if anchor <= 0 || anchor >= len(chain) {
		return anchor == 0 && len(chain) > 0, nil // a trusted leaf needs nothing
	}
	var missing []string
	for i := 0; i < anchor; i++ {
		if r := Check(ctx, chain[i], chain[i+1], at, pool, nil); r.Status != Good {
			missing = append(missing, eutl.DisplayName(chain[i]))
		}
	}
	return len(missing) == 0, missing
}

// NoCheck reports whether a responder certificate asks not to be checked
// for revocation (id-pkix-ocsp-nocheck).
func NoCheck(c *x509.Certificate) bool {
	for _, e := range c.Extensions {
		if e.Id.Equal(oidOCSPNoCheck) {
			return true
		}
	}
	return false
}
