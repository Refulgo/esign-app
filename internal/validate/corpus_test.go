package validate

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/Refulgo/esign-app/internal/qualified"
	"github.com/Refulgo/esign-app/internal/revocation"
	"github.com/Refulgo/esign-app/internal/testutil"
	"github.com/Refulgo/esign-app/internal/trust"
)

// TestCorpus checks the real PDFs in testdata/corpus (gitignored, personal
// data) against Acrobat's verdicts in expected.json, trusting the recorded
// EU lists (testdata/eutl). Skipped when the corpus is absent.
func TestCorpus(t *testing.T) {
	root := testutil.RepoRoot(t)
	b, err := os.ReadFile(filepath.Join(root, "testdata", "corpus", "expected.json"))
	if err != nil {
		t.Skip("corpus not present")
	}
	var expected struct {
		Files map[string]struct {
			Signatures []struct {
				Revision  int     `json:"revision"`
				Field     string  `json:"field"`
				Page      *int    `json:"page"`
				Visible   bool    `json:"visible"`
				Signer    string  `json:"signer"`
				Email     *string `json:"email"`
				Status    string  `json:"status"`
				Trust     string  `json:"trustSource"`
				Integrity string  `json:"integrity"`
				Timestamp string  `json:"timestamp"`
				LTV       bool    `json:"ltv"`
				Qualified *string `json:"qualified"`
			} `json:"signatures"`
		} `json:"files"`
	}
	if err := json.Unmarshal(b, &expected); err != nil {
		t.Fatal(err)
	}

	store, err := trust.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	store.SetEU(testutil.RecordedEU(t))

	for name, file := range expected.Files {
		t.Run(name, func(t *testing.T) {
			f, err := os.Open(filepath.Join(root, "testdata", "corpus", name))
			if err != nil {
				t.Fatal(err)
			}
			defer f.Close()
			st, _ := f.Stat()
			sigs, err := Document(context.Background(), f, st.Size(), store, Options{}, nil, nil)
			if err != nil {
				t.Fatal(err)
			}
			if len(sigs) != len(file.Signatures) {
				t.Fatalf("%d signatures, want %d", len(sigs), len(file.Signatures))
			}
			for i, want := range file.Signatures {
				got := sigs[i]
				// Refulgo eSign does not use the AATL (decision 2026-12-03): signatures
				// Acrobat trusts only through it are unknown here.
				status := want.Status
				if want.Trust == "AATL" {
					status = Unknown
				}
				if got.Status != status {
					t.Errorf("%s: status %s, want %s: %+v", want.Field, got.Status, status, got.Checks)
				}
				if got.FieldName != want.Field || got.Revision != want.Revision || (got.Page == nil) == want.Visible {
					t.Errorf("field %s rev %d page %v, want %s rev %d visible %v", got.FieldName, got.Revision, got.Page, want.Field, want.Revision, want.Visible)
				}
				if (got.Page == nil) != (want.Page == nil) || (got.Page != nil && *got.Page != *want.Page) {
					t.Errorf("%s: page %v, want %v", want.Field, got.Page, want.Page)
				}
				if got.SignerName != want.Signer {
					t.Errorf("signer %q, want %q", got.SignerName, want.Signer)
				}
				if want.Email != nil && got.SignerEmail != *want.Email {
					t.Errorf("%s: email %q, want %q", want.Field, got.SignerEmail, *want.Email)
				}
				if want.Integrity == "unmodified" && check(t, got, "integrity").State != Pass {
					t.Errorf("%s: integrity %+v", want.Field, check(t, got, "integrity"))
				}
				if want.Trust == "EUTL" && (got.Trust == nil || got.Trust.Kind != trust.SourceEUTL) {
					t.Errorf("%s: trust %+v", want.Field, got.Trust)
				}
				wantTS := map[string]string{"embedded": "timestamp", "signer-clock": "signer-clock"}[want.Timestamp]
				if got.SignedAtSource != wantTS {
					t.Errorf("%s: signed-at source %q, want %q", want.Field, got.SignedAtSource, wantTS)
				}
				wantQ := ""
				if want.Qualified != nil {
					wantQ = map[string]string{"QES": qualified.QES, "QESeal": qualified.QESeal}[*want.Qualified]
				}
				if got.Qualified.Level != wantQ {
					t.Errorf("%s: qualified %+v, want %q", want.Field, got.Qualified, wantQ)
				}
				if got.LTV != want.LTV {
					t.Errorf("%s: LTV %v, want %v (%+v)", want.Field, got.LTV, want.LTV, check(t, got, "ltv"))
				}
				// Offline: revocation passes exactly where data is embedded.
				if rc := check(t, got, "revocation"); (rc.State == Pass) != want.LTV {
					t.Errorf("%s: revocation %+v", want.Field, rc)
				}
				t.Logf("%s: %s · %s qscd=%v (%s) · ts: %+v", got.FieldName, got.Status, got.Qualified.Level, got.Qualified.QSCD, got.Qualified.Service, got.Timestamp)
			}
		})
	}
}

// TestCorpusOnline checks revocation with the certificate authorities.
// Opt in with RDSESIGN_LIVE=1.
func TestCorpusOnline(t *testing.T) {
	if os.Getenv("RDSESIGN_LIVE") == "" {
		t.Skip("set RDSESIGN_LIVE=1 to contact certificate authorities")
	}
	root := testutil.RepoRoot(t)
	store, _ := trust.Open(t.TempDir())
	store.SetEU(testutil.RecordedEU(t))
	for _, name := range []string{"ONRC.pdf", "Self.pdf"} {
		f, err := os.Open(filepath.Join(root, "testdata", "corpus", name))
		if err != nil {
			t.Skip("corpus not present")
		}
		st, _ := f.Stat()
		sigs, err := Document(context.Background(), f, st.Size(), store, Options{Online: true}, &revocation.Fetcher{}, nil)
		f.Close()
		if err != nil {
			t.Fatal(err)
		}
		for _, s := range sigs {
			rc := check(t, s, "revocation")
			t.Logf("%s %s: %s · %s", name, s.FieldName, rc.State, rc.Detail)
			if rc.State != Pass {
				t.Errorf("%s %s: revocation %s", name, s.FieldName, rc.State)
			}
		}
	}
}
