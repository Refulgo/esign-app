package validate_test

import (
	"bytes"
	"context"
	"testing"

	"github.com/Refulgo/esign-app/internal/sign"
	"github.com/Refulgo/esign-app/internal/testutil"
	"github.com/Refulgo/esign-app/internal/trust"
	"github.com/Refulgo/esign-app/internal/validate"
)

// A document timestamp's certificate must be for timestamping, whatever
// the profile: one made with a signing certificate is not trusted, also
// under the lenient profile, which accepts untrusted timestamps.
func TestDocTimestampNeedsTimestampingCertificate(t *testing.T) {
	p := testutil.NewPKI(t)
	st, err := trust.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if err := st.AddManual(p.Root); err != nil {
		t.Fatal(err)
	}
	stamp := func() []byte {
		doc := testutil.BlankPDF()
		tail, _, err := sign.Timestamp(context.Background(), bytes.NewReader(doc), int64(len(doc)), &sign.TSA{URL: p.TSAServer(t).URL})
		if err != nil {
			t.Fatal(err)
		}
		return append(doc, tail...)
	}
	validateOne := func(doc []byte, o validate.Options) validate.Signature {
		sigs, err := validate.Document(context.Background(), bytes.NewReader(doc), int64(len(doc)), st, o, nil, nil)
		if err != nil || len(sigs) != 1 || !sigs[0].DocTimestamp {
			t.Fatalf("%d signatures: %v", len(sigs), err)
		}
		return sigs[0]
	}

	good := stamp()
	if s := validateOne(good, validate.Options{}); s.Status != validate.Valid || s.Trust == nil {
		t.Fatalf("timestamp authority: %s %+v", s.Status, s.Checks)
	}

	p.TSA, p.TSAKey = p.Signer, p.SignerKey
	bad := stamp()
	for _, profile := range []string{validate.ProfileStandard, validate.ProfileLenient} {
		if s := validateOne(bad, validate.Options{Profile: profile}); s.Status == validate.Valid || s.Trust != nil {
			t.Fatalf("%s: signing certificate as a timestamp authority: %s %+v", profile, s.Status, s.Checks)
		}
	}
}
