package sign_test

import (
	"bytes"
	"context"
	"errors"
	"testing"
	"time"

	"github.com/Refulgo/esign-app/internal/changes"
	"github.com/Refulgo/esign-app/internal/revocation"
	"github.com/Refulgo/esign-app/internal/sign"
	"github.com/Refulgo/esign-app/internal/testutil"
	"github.com/Refulgo/esign-app/internal/validate"
)

func TestDocumentTimestamp(t *testing.T) {
	f := newFixture(t)
	srv := f.p.TSAServer(t)
	tsa := &sign.TSA{URL: srv.URL}
	signed, _ := f.sign(testutil.BlankPDF(), "", nil)

	f.signer.n.Store(0)
	tail, info, err := sign.Timestamp(context.Background(), bytes.NewReader(signed), int64(len(signed)), tsa)
	if err != nil {
		t.Fatal(err)
	}
	if f.signer.n.Load() != 0 || info.Timestamp == nil || len(info.TSAChain) == 0 || !info.TSAChain[0].Equal(f.p.TSA) {
		t.Fatalf("signer asked %d times, timestamp %v, chain %d", f.signer.n.Load(), info.Timestamp, len(info.TSAChain))
	}
	stamped := append(bytes.Clone(signed), tail...)
	if l := catalog(t, stamped).Key("Extensions").Key("ESIC").Key("ExtensionLevel").Int64(); l != 1 {
		t.Fatalf("ESIC extension level %d", l)
	}
	sigs := f.validate(stamped)
	if len(sigs) != 2 {
		t.Fatalf("%d signatures", len(sigs))
	}
	s, ts := sigs[0], sigs[1]
	if s.Status != validate.Valid || !ts.DocTimestamp || ts.Status != validate.Valid {
		t.Fatalf("signature %s, timestamp %v %s: %+v", s.Status, ts.DocTimestamp, ts.Status, ts.Checks)
	}
	if len(s.Changes) != 1 || s.Changes[0].Kind != changes.DocTimestamp || !s.Changes[0].Allowed {
		t.Fatalf("changes after the signature: %+v", s.Changes)
	}

	// Allowed after a certification that allows form filling, refused
	// after one that allows no change, or a lock.
	for _, tc := range []struct {
		doc     []byte
		refused bool
	}{
		{f.p.Sign(t, testutil.BlankPDF(), testutil.SignOptions{Certify: 2, Invisible: true}), false},
		{f.p.Sign(t, testutil.BlankPDF(), testutil.SignOptions{Certify: 1, Invisible: true}), true},
	} {
		tail, _, err := sign.Timestamp(context.Background(), bytes.NewReader(tc.doc), int64(len(tc.doc)), tsa)
		var refusal *sign.Refusal
		if errors.As(err, &refusal) != tc.refused {
			t.Fatalf("refused %v: %v", tc.refused, err)
		}
		if !tc.refused {
			if s := f.validate(append(bytes.Clone(tc.doc), tail...))[0]; s.Status != validate.Valid {
				t.Fatalf("certified, then timestamped: %s %+v", s.Status, s.Changes)
			}
		}
	}
	locked, _ := f.signWith(testutil.BlankPDF(), func(r *sign.Request) { r.Lock = true })
	var refusal *sign.Refusal
	if _, _, err := sign.Timestamp(context.Background(), bytes.NewReader(locked), int64(len(locked)), tsa); !errors.As(err, &refusal) {
		t.Fatalf("locked: %v", err)
	}
}

// ArchiveLTV leaves the signature and the timestamp LTV, offline.
func TestArchiveLTV(t *testing.T) {
	f := newFixture(t)
	id, responder := f.ltvSigner()
	if err := f.store.AddManual(f.p.TSA); err != nil { // the authority needs no revocation data
		t.Fatal(err)
	}
	srv := f.p.TSAServer(t)
	signed, _ := f.signWith(testutil.BlankPDF(), func(r *sign.Request) { r.Identity = id })

	var steps []string
	out, err := sign.ArchiveLTV(context.Background(), f.store, &revocation.Fetcher{}, bytes.NewReader(signed), int64(len(signed)),
		&sign.TSA{URL: srv.URL}, func(s string) { steps = append(steps, s) })
	if err != nil {
		t.Fatal(err)
	}
	if len(out.Updates) != 2 || len(out.Signatures) != 1 || len(out.Signatures[0].Missing) != 0 || len(out.Timestamp.Missing) != 0 || len(steps) != 3 {
		t.Fatalf("%d updates, %+v, timestamp %+v, steps %v", len(out.Updates), out.Signatures, out.Timestamp, steps)
	}
	final := bytes.Clone(signed)
	for _, u := range out.Updates {
		final = append(final, u...)
	}
	responder.Close()
	sigs := f.validate(final)
	if len(sigs) != 2 {
		t.Fatalf("%d signatures", len(sigs))
	}
	for _, s := range sigs {
		if s.Status != validate.Valid || !s.LTV {
			t.Fatalf("%s: status %s, LTV %v: %+v", s.FieldName, s.Status, s.LTV, s.Checks)
		}
	}
	// The signature is protected until the archive timestamp's authority
	// certificate expires; the timestamp, by its own.
	if s := sigs[0]; s.ProtectedBy != validate.ByDocTimestamp || s.ProtectedUntil == nil || !s.ProtectedUntil.Equal(f.p.TSA.NotAfter) {
		t.Fatalf("signature protected by %q until %v", s.ProtectedBy, s.ProtectedUntil)
	}
	if s := sigs[1]; s.ProtectedBy != validate.ByTimestamp || !s.ProtectedUntil.Equal(f.p.TSA.NotAfter) {
		t.Fatalf("timestamp protected by %q until %v", s.ProtectedBy, s.ProtectedUntil)
	}
	renew := validate.RenewBy(sigs, f.p.TSA.NotAfter.Add(-validate.RenewWithin-time.Hour))
	soon := validate.RenewBy(sigs, f.p.TSA.NotAfter.Add(-time.Hour))
	if renew != nil || soon == nil || !soon.Equal(f.p.TSA.NotAfter) {
		t.Fatalf("renew by %v, soon %v", renew, soon)
	}
}
