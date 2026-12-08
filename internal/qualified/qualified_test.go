package qualified

import (
	"crypto/x509"
	"crypto/x509/pkix"
	"testing"
	"time"

	"github.com/Refulgo/esign-app/internal/eutl"
	"github.com/Refulgo/esign-app/internal/testutil"
)

// lookup lists one CA/QC service, for the intermediate.
type lookup struct {
	ca  *x509.Certificate
	svc eutl.Service
}

func (l lookup) ServiceFor(c *x509.Certificate, typ string, at time.Time) (eutl.Service, eutl.Period, bool) {
	if !c.Equal(l.ca) {
		return eutl.Service{}, eutl.Period{}, false
	}
	p, ok := l.svc.GrantedAt(typ, at)
	return l.svc, p, ok
}

// setup lists the PKI's intermediate as a CA/QC granted two days ago and
// withdrawn an hour from now.
func setup(t *testing.T, qualifiers []eutl.Qualifier, additional ...string) (*testutil.PKI, lookup) {
	p := testutil.NewPKI(t)
	return p, lookup{p.Intermediate, eutl.Service{
		Type: eutl.TypeCAQC, Name: "Test QCA", Country: "XX",
		History: []eutl.Period{
			{Type: eutl.TypeCAQC, Status: "withdrawn", From: time.Now().Add(time.Hour)},
			{Type: eutl.TypeCAQC, Status: "granted", From: time.Now().Add(-48 * time.Hour), Qualifiers: qualifiers, Additional: additional},
		},
	}}
}

func leaf(t *testing.T, p *testutil.PKI, ext pkix.Extension) *x509.Certificate {
	return p.LeafWith(t, "Q", time.Now().Add(-time.Hour), time.Now().Add(24*time.Hour), testutil.LeafOptions{Extra: []pkix.Extension{ext}})
}

func TestLevels(t *testing.T) {
	p, l := setup(t, nil, "ForeSignatures", "ForeSeals")
	for _, tc := range []struct {
		name             string
		compliance, sscd bool
		types            []int
		want             string
	}{
		{"QES", true, true, []int{1}, QES},
		{"QESeal", true, true, []int{2}, QESeal},
		{"no QcType means esign", true, true, nil, QES},
		{"no QSCD", true, false, []int{1}, QC},
		{"not compliant", false, true, []int{1}, ""},
	} {
		c := leaf(t, p, testutil.QCStatements(t, tc.compliance, tc.sscd, tc.types...))
		if r := Signature([]*x509.Certificate{c, p.Intermediate}, time.Now(), l); r.Level != tc.want {
			t.Errorf("%s: %+v", tc.name, r)
		}
	}
	// Outside the service's granted period: not qualified, with a reason.
	c := leaf(t, p, testutil.QCStatements(t, true, true, 1))
	for _, at := range []time.Time{time.Now().Add(-72 * time.Hour), time.Now().Add(2 * time.Hour)} {
		if r := Signature([]*x509.Certificate{c, p.Intermediate}, at, l); r.Level != "" || r.Detail == "" {
			t.Errorf("at %v: %+v", at, r)
		}
	}
}

func TestQualifiersAndPurpose(t *testing.T) {
	// The list overrides the certificate: no QSCD for certificates with
	// the nonRepudiation key usage (all test leaves have it).
	p, l := setup(t, []eutl.Qualifier{{Qualifiers: []string{"QCNoQSCD"}, Assert: "all", KeyUsage: map[string]bool{"nonRepudiation": true}}}, "ForeSignatures")
	c := leaf(t, p, testutil.QCStatements(t, true, true, 1))
	if r := Signature([]*x509.Certificate{c, p.Intermediate}, time.Now(), l); r.Level != QC || r.QSCD {
		t.Errorf("QCNoQSCD: %+v", r)
	}

	// Criteria that cannot be evaluated: a restriction is taken to apply,
	// a grant is not.
	p, l = setup(t, []eutl.Qualifier{
		{Qualifiers: []string{"NotQualified"}, Assert: "atLeastOne", Unsupported: true},
	}, "ForeSignatures")
	c = leaf(t, p, testutil.QCStatements(t, true, true, 1))
	if r := Signature([]*x509.Certificate{c, p.Intermediate}, time.Now(), l); r.Level != "" || r.Detail == "" {
		t.Errorf("NotQualified with unsupported criteria ignored: %+v", r)
	}
	p, l = setup(t, []eutl.Qualifier{
		{Qualifiers: []string{"QCNoQSCD"}, Assert: "all", Nested: []eutl.Qualifier{{Assert: "all", Unsupported: true}}},
	}, "ForeSignatures")
	c = leaf(t, p, testutil.QCStatements(t, true, true, 1))
	if r := Signature([]*x509.Certificate{c, p.Intermediate}, time.Now(), l); r.Level != QC || r.QSCD {
		t.Errorf("QCNoQSCD with a nested unsupported list ignored: %+v", r)
	}
	p, l = setup(t, []eutl.Qualifier{
		{Qualifiers: []string{"QCWithQSCD"}, Assert: "all", Unsupported: true},
	}, "ForeSignatures")
	c = leaf(t, p, testutil.QCStatements(t, true, false, 1))
	if r := Signature([]*x509.Certificate{c, p.Intermediate}, time.Now(), l); r.Level != QC || r.QSCD {
		t.Errorf("QCWithQSCD with unsupported criteria applied: %+v", r)
	}

	// Known criteria decide even next to unsupported ones: a policy set
	// that does not match makes an "all" list false.
	p, l = setup(t, []eutl.Qualifier{
		{Qualifiers: []string{"NotQualified"}, Assert: "all", Policies: [][]string{{"1.2.3.4.5"}}, Unsupported: true},
	}, "ForeSignatures")
	c = leaf(t, p, testutil.QCStatements(t, true, true, 1))
	if r := Signature([]*x509.Certificate{c, p.Intermediate}, time.Now(), l); r.Level != QES {
		t.Errorf("non-matching policy with unsupported criteria: %+v", r)
	}

	// A nested list that is evaluated: none of (nonRepudiation) excludes
	// the test leaves.
	p, l = setup(t, []eutl.Qualifier{
		{Qualifiers: []string{"NotQualified"}, Assert: "all", Nested: []eutl.Qualifier{{Assert: "none", KeyUsage: map[string]bool{"nonRepudiation": true}}}},
	}, "ForeSignatures")
	c = leaf(t, p, testutil.QCStatements(t, true, true, 1))
	if r := Signature([]*x509.Certificate{c, p.Intermediate}, time.Now(), l); r.Level != QES {
		t.Errorf("nested none list: %+v", r)
	}

	// A seal certificate from a service qualified for signatures only.
	p, l = setup(t, nil, "ForeSignatures")
	c = leaf(t, p, testutil.QCStatements(t, true, true, 2))
	if r := Signature([]*x509.Certificate{c, p.Intermediate}, time.Now(), l); r.Level != "" || r.Detail == "" {
		t.Errorf("seal from a signatures-only service: %+v", r)
	}
}

func TestParse(t *testing.T) {
	p := testutil.NewPKI(t)
	st := Parse(leaf(t, p, testutil.QCStatements(t, true, true, 2)))
	if !st.Present || !st.Compliance || !st.SSCD || len(st.Types) != 1 || st.Types[0] != ESeal {
		t.Fatalf("%+v", st)
	}
	if st := Parse(p.Signer); st.Present {
		t.Fatal("statements on a plain certificate")
	}
}

// A qualified timestamp service listed by the timestamp authority's own
// certificate or by the CA that issues it, granted at the token's time.
func TestTimestampService(t *testing.T) {
	p := testutil.NewPKI(t)
	svc := eutl.Service{Type: eutl.TypeQTST, Name: "Test QTSA", Country: "XX", History: []eutl.Period{
		{Type: eutl.TypeQTST, Status: "granted", From: time.Now().Add(-48 * time.Hour)},
	}}
	chain := []*x509.Certificate{p.TSA, p.Root}
	for name, listed := range map[string]*x509.Certificate{"authority": p.TSA, "issuing CA": p.Root} {
		if ok, label := Timestamp(chain, time.Now(), lookup{listed, svc}); !ok || label == "" {
			t.Errorf("%s listed: not qualified", name)
		}
		if ok, _ := Timestamp(chain, time.Now().Add(-72*time.Hour), lookup{listed, svc}); ok {
			t.Errorf("%s listed: qualified before the service was granted", name)
		}
	}
	if ok, _ := Timestamp(chain[:1], time.Now(), lookup{p.Root, svc}); ok {
		t.Error("qualified without the listed CA in the chain")
	}
}
