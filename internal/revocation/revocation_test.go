package revocation

import (
	"context"
	"crypto/x509"
	"math/big"
	"strings"
	"testing"
	"time"

	"github.com/Refulgo/esign-app/internal/testutil"
	"golang.org/x/crypto/ocsp"
)

var ctx = context.Background()

func pool(ocsps ...[]byte) Pool {
	var p Pool
	for _, o := range ocsps {
		p.OCSP = append(p.OCSP, Item{o, SourceCMS})
	}
	return p
}

func TestOCSPStatuses(t *testing.T) {
	p := testutil.NewPKI(t)
	now := time.Now()
	leaf := p.Signer

	r := Check(ctx, leaf, p.Intermediate, now, pool(p.OCSPResponse(t, leaf, testutil.OCSPOptions{Status: ocsp.Good})), nil)
	if r.Status != Good || r.Evidence.Method != "ocsp" || r.Evidence.Source != SourceCMS {
		t.Fatalf("good: %+v", r)
	}
	revokedAt := now.Add(-time.Hour)
	r = Check(ctx, leaf, p.Intermediate, now, pool(p.OCSPResponse(t, leaf, testutil.OCSPOptions{Status: ocsp.Revoked, RevokedAt: revokedAt})), nil)
	if r.Status != Revoked || r.RevokedAt == nil || r.RevokedAt.Unix() != revokedAt.Unix() {
		t.Fatalf("revoked: %+v", r)
	}
	r = Check(ctx, leaf, p.Intermediate, now, pool(p.OCSPResponse(t, leaf, testutil.OCSPOptions{Status: ocsp.Unknown})), nil)
	if r.Status != Unknown {
		t.Fatalf("unknown: %+v", r)
	}
	// Revoked wins over good when both are present.
	r = Check(ctx, leaf, p.Intermediate, now, pool(
		p.OCSPResponse(t, leaf, testutil.OCSPOptions{Status: ocsp.Good}),
		p.OCSPResponse(t, leaf, testutil.OCSPOptions{Status: ocsp.Revoked, RevokedAt: revokedAt}),
	), nil)
	if r.Status != Revoked {
		t.Fatalf("revoked and good: %+v", r)
	}
}

func TestFreshness(t *testing.T) {
	p := testutil.NewPKI(t)
	now := time.Now()
	good := func(this, next time.Time) Pool {
		return pool(p.OCSPResponse(t, p.Signer, testutil.OCSPOptions{Status: ocsp.Good, ThisUpdate: this, NextUpdate: next}))
	}
	// Issued after the time in question: usable.
	if r := Check(ctx, p.Signer, p.Intermediate, now.Add(-10*24*time.Hour), good(now.Add(-time.Hour), now.Add(time.Hour)), nil); r.Status != Good {
		t.Fatalf("later evidence: %+v", r)
	}
	// Valid over the time in question: usable.
	if r := Check(ctx, p.Signer, p.Intermediate, now.Add(-time.Hour), good(now.Add(-2*time.Hour), now), nil); r.Status != Good {
		t.Fatalf("covering evidence: %+v", r)
	}
	// Expired before the time in question: stale.
	if r := Check(ctx, p.Signer, p.Intermediate, now, good(now.Add(-48*time.Hour), now.Add(-24*time.Hour)), nil); r.Status != Unavailable || !strings.Contains(r.Detail, "too old") {
		t.Fatalf("stale: %+v", r)
	}
	// A revocation is final: an old revoked answer still counts.
	old, oldNext := now.Add(-48*time.Hour), now.Add(-24*time.Hour)
	revoked := pool(p.OCSPResponse(t, p.Signer, testutil.OCSPOptions{Status: ocsp.Revoked, RevokedAt: old.Add(-time.Hour), ThisUpdate: old, NextUpdate: oldNext}))
	if r := Check(ctx, p.Signer, p.Intermediate, now, revoked, nil); r.Status != Revoked {
		t.Fatalf("old revoked OCSP: %+v", r)
	}
	oldCRL := p.CRL(t, map[*big.Int]time.Time{p.Signer.SerialNumber: now.Add(-60 * 24 * time.Hour)}, now.Add(-30*24*time.Hour))
	if r := Check(ctx, p.Signer, p.Intermediate, now, Pool{CRL: []Item{{oldCRL, SourceDSS}}}, nil); r.Status != Revoked {
		t.Fatalf("old CRL listing the certificate: %+v", r)
	}
	if r := Check(ctx, p.Signer, p.Intermediate, now, Pool{CRL: []Item{{p.CRL(t, nil, now.Add(-30*24*time.Hour)), SourceDSS}}}, nil); r.Status != Unavailable {
		t.Fatalf("old clean CRL: %+v", r)
	}
	// Dated in the future: rejected.
	if r := Check(ctx, p.Signer, p.Intermediate, now, good(now.Add(time.Hour), now.Add(2*time.Hour)), nil); r.Status != Unavailable {
		t.Fatalf("future: %+v", r)
	}
}

func TestResponderAuthorisation(t *testing.T) {
	p := testutil.NewPKI(t)
	delegated := p.Responder(t, true)
	r := Check(ctx, p.Signer, p.Intermediate, time.Now(), pool(p.OCSPResponse(t, p.Signer, testutil.OCSPOptions{Status: ocsp.Good, Responder: delegated})), nil)
	if r.Status != Good || r.Evidence.Responder != "Refulgo eSign Test OCSP Responder" {
		t.Fatalf("delegated: %+v", r)
	}
	rogue := p.Responder(t, false)
	r = Check(ctx, p.Signer, p.Intermediate, time.Now(), pool(p.OCSPResponse(t, p.Signer, testutil.OCSPOptions{Status: ocsp.Good, Responder: rogue})), nil)
	if r.Status != Unavailable || !strings.Contains(r.Detail, "not authorised") {
		t.Fatalf("responder without OCSPSigning: %+v", r)
	}
	// A response signed by another CA for the same serial is not evidence.
	other := testutil.NewPKI(t)
	r = Check(ctx, p.Signer, p.Intermediate, time.Now(), pool(other.OCSPResponse(t, other.Signer, testutil.OCSPOptions{Status: ocsp.Good})), nil)
	if r.Status == Good {
		t.Fatalf("foreign response accepted: %+v", r)
	}
}

func TestCRL(t *testing.T) {
	p := testutil.NewPKI(t)
	now := time.Now()
	clean := p.CRL(t, nil, now.Add(-time.Hour))
	r := Check(ctx, p.Signer, p.Intermediate, now, Pool{CRL: []Item{{clean, SourceDSS}}}, nil)
	if r.Status != Good || r.Evidence.Method != "crl" {
		t.Fatalf("clean CRL: %+v", r)
	}
	revoked := p.CRL(t, map[*big.Int]time.Time{p.Signer.SerialNumber: now.Add(-30 * time.Minute)}, now.Add(-10*time.Minute))
	if r := Check(ctx, p.Signer, p.Intermediate, now, Pool{CRL: []Item{{revoked, SourceDSS}}}, nil); r.Status != Revoked {
		t.Fatalf("revoked CRL: %+v", r)
	}
	// Signed by another CA with the same name? Here simply: a CRL from a
	// different PKI does not apply.
	other := testutil.NewPKI(t).CRL(t, nil, now.Add(-time.Hour))
	if r := Check(ctx, p.Signer, p.Intermediate, now, Pool{CRL: []Item{{other, SourceDSS}}}, nil); r.Status == Good {
		t.Fatalf("foreign CRL accepted: %+v", r)
	}
}

func TestFetcher(t *testing.T) {
	p := testutil.NewPKI(t)
	srv := p.OCSPServer(t, nil, 0)
	leaf := p.LeafWith(t, "Online Signer", time.Now().Add(-time.Hour), time.Now().Add(time.Hour), testutil.LeafOptions{OCSP: srv.URL})
	f := &Fetcher{}
	for i := 0; i < 3; i++ {
		if r := Check(ctx, leaf, p.Intermediate, time.Now(), Pool{}, f); r.Status != Good || r.Evidence.Source != SourceOnline {
			t.Fatalf("online: %+v", r)
		}
	}
	if n := srv.Requests.Load(); n != 1 {
		t.Fatalf("%d requests, want 1 (cached)", n)
	}

	// Timeouts are failures, cached briefly, and cleared on request.
	slow := p.OCSPServer(t, nil, 300*time.Millisecond)
	leaf2 := p.LeafWith(t, "Slow Signer", time.Now().Add(-time.Hour), time.Now().Add(time.Hour), testutil.LeafOptions{OCSP: slow.URL})
	f = &Fetcher{Timeout: 50 * time.Millisecond}
	if r := Check(ctx, leaf2, p.Intermediate, time.Now(), Pool{}, f); r.Status != Unavailable {
		t.Fatalf("timeout: %+v", r)
	}
	Check(ctx, leaf2, p.Intermediate, time.Now(), Pool{}, f)
	if n := slow.Requests.Load(); n != 1 {
		t.Fatalf("%d requests after a cached failure", n)
	}
	f.ClearFailures()
	Check(ctx, leaf2, p.Intermediate, time.Now(), Pool{}, f)
	if n := slow.Requests.Load(); n != 2 {
		t.Fatalf("%d requests after clearing failures", n)
	}

	// CRL fallback when there is no OCSP responder.
	crlSrv := p.CRLServer(t, p.CRL(t, nil, time.Now().Add(-time.Hour)))
	leaf3 := p.LeafWith(t, "CRL Signer", time.Now().Add(-time.Hour), time.Now().Add(time.Hour), testutil.LeafOptions{CRL: crlSrv.URL})
	if r := Check(ctx, leaf3, p.Intermediate, time.Now(), Pool{}, &Fetcher{}); r.Status != Good || r.Evidence.Method != "crl" {
		t.Fatalf("online CRL: %+v", r)
	}
}

func TestLTV(t *testing.T) {
	p := testutil.NewPKI(t)
	now := time.Now()
	chain := []*x509.Certificate{p.Signer, p.Intermediate, p.Root}
	leafOK := p.OCSPResponse(t, p.Signer, testutil.OCSPOptions{Status: ocsp.Good})
	interOK := p.OCSPResponse(t, p.Intermediate, testutil.OCSPOptions{Status: ocsp.Good})

	if ok, _ := LTV(ctx, chain, 2, now, pool(leafOK, interOK)); !ok {
		t.Fatal("full chain covered")
	}
	if ok, missing := LTV(ctx, chain, 2, now, pool(leafOK)); ok || len(missing) != 1 || missing[0] != "Refulgo eSign Test Signing CA" {
		t.Fatalf("intermediate missing: %v", missing)
	}
	// Anchored at the intermediate (as EU CA/QC services are): the leaf is enough.
	if ok, _ := LTV(ctx, chain[:2], 1, now, pool(leafOK)); !ok {
		t.Fatal("anchor at the intermediate")
	}
}

// Evidence embedded in a signature may be issued shortly before it, but the
// grace never stretches the evidence's own expiry.
func TestCMSGrace(t *testing.T) {
	at := time.Now()
	before := at.Add(-5 * time.Minute)
	if err := fresh(before, time.Time{}, at, cmsGrace); err != nil {
		t.Errorf("open-ended, issued 5 minutes before: %v", err)
	}
	if err := fresh(before, time.Time{}, at, 0); err == nil {
		t.Error("no grace: issued before is too old")
	}
	if err := fresh(at.Add(-10*time.Minute), at.Add(-time.Minute), at, cmsGrace); err == nil {
		t.Error("expired a minute before: the grace must not extend nextUpdate")
	}
	if err := fresh(at.Add(-time.Hour), time.Time{}, at, cmsGrace); err == nil {
		t.Error("issued an hour before: outside the grace")
	}
}
