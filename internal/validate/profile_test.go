package validate

import (
	"testing"

	"github.com/Refulgo/esign-app/internal/testutil"
)

func TestStandardIsZero(t *testing.T) {
	if (Options{}).Rules() != (Options{Profile: ProfileStandard}).Rules() {
		t.Fatal("zero options differ from the standard profile")
	}
	if r := (Options{RequireTimestamp: true}).Rules(); r.NoTimestamp != Warn {
		t.Fatalf("require timestamp: %+v", r)
	}
	// The switch belongs to the standard profile only.
	if r := (Options{Profile: ProfileLenient, RequireTimestamp: true}).Rules(); r.NoTimestamp != Info {
		t.Fatalf("lenient with require timestamp: %+v", r)
	}
}

func TestProfiles(t *testing.T) {
	p := testutil.NewPKI(t)
	doc := p.Sign(t, testutil.BlankPDF(), testutil.SignOptions{})
	trusted, untrusted := store(t, p, true), store(t, p, false)

	cases := []struct {
		profile string
		st      bool
		status  string
		checks  map[string]string
	}{
		// Manually trusted, no timestamp, no revocation data, not qualified.
		{ProfileStandard, true, Valid, map[string]string{"timestamp": Info, "revocation": Info}},
		{ProfileLenient, true, Valid, map[string]string{"timestamp": Info, "revocation": Info}},
		{ProfileStrict, true, Unknown, map[string]string{"timestamp": Warn, "revocation": Warn, "qualified": Warn}},
		// Untrusted.
		{ProfileStandard, false, Unknown, map[string]string{"identity": Warn}},
		{ProfileLenient, false, Unknown, map[string]string{"identity": Warn}},
		{ProfileStrict, false, Invalid, map[string]string{"identity": Fail}},
	}
	for _, tc := range cases {
		st := untrusted
		if tc.st {
			st = trusted
		}
		s := one(t, run(t, doc, st, Options{Profile: tc.profile}))
		if s.Status != tc.status {
			t.Errorf("%q trusted=%v: status %s, want %s: %+v", tc.profile, tc.st, s.Status, tc.status, s.Checks)
		}
		for id, want := range tc.checks {
			if c := check(t, s, id); c.State != want {
				t.Errorf("%q trusted=%v: %s %s, want %s (%s)", tc.profile, tc.st, id, c.State, want, c.Detail)
			}
		}
		if tc.profile != ProfileStrict {
			for _, c := range s.Checks {
				if c.ID == "qualified" {
					t.Errorf("%q: qualification checked", tc.profile)
				}
			}
		}
	}
}
