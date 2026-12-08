package validate

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Refulgo/esign-app/internal/testutil"
	"github.com/Refulgo/esign-app/internal/trust"
)

// verdict is what the changes check must say of a file: whether any
// signature reports a change it does not allow. The signatures' status is
// not checked: the throwaway certificates and CRLs expire, the changes do
// not.
type verdict string

const (
	clean      verdict = "clean"      // no disallowed change
	disallowed verdict = "disallowed" // a disallowed change on some signature
	unreadable verdict = "unreadable" // the document does not open
)

// TestAdversarial checks the auditor's bypass files (testdata/adversarial,
// by round): every attack reports a disallowed change, or does not open; the
// signed baselines and the updates both parsers read alike stay clean.
func TestAdversarial(t *testing.T) {
	special := map[string]verdict{
		"xrefstm-signed.pdf": clean, // baselines: the signed documents
		"objstm-signed.pdf":  clean,
		// Both parsers keep the last of a repeated key: the signed value.
		"dupkey-member-rev.pdf":       clean,
		"name-hex-dup-benignlast.pdf": clean,
		// /Size below the object rewritten: the reader cannot open it.
		"size-boundary-3.pdf": unreadable,
		"size-boundary-4.pdf": unreadable,
	}
	checkVerdicts(t, "adversarial/*/*.pdf", 41, func(name string) verdict {
		if v, ok := special[name]; ok {
			return v
		}
		return disallowed
	})
}

// TestWriters checks the writer corpus (testdata/writers: pyHanko, MuPDF,
// PDFBox and iText updates over five base documents) reports no disallowed
// change, except on the hybrid-reference original.
func TestWriters(t *testing.T) {
	known := map[string]verdict{
		// The reader cannot read MuPDF's cross-reference stream over a
		// hybrid original.
		"hand-hybrid.07-mupdf-annotation.pdf": unreadable,
		"hand-hybrid.08-mupdf-properties.pdf": unreadable,
		// iText keeps /XRefStm in its update to a hybrid original, which
		// the shape check refuses (docs/COMPLIANCE.md, hybrid updates).
		"hand-hybrid.13-itext-annotation.pdf": disallowed,
	}
	checkVerdicts(t, "writers/writers/*.pdf", 53, func(name string) verdict {
		if v, ok := known[name]; ok {
			return v
		}
		return clean
	})
}

func checkVerdicts(t *testing.T, glob string, count int, want func(name string) verdict) {
	files, err := filepath.Glob(filepath.Join(testutil.RepoRoot(t), "testdata", glob))
	if err != nil {
		t.Fatal(err)
	}
	if len(files) != count {
		t.Fatalf("%d files match testdata/%s, want %d", len(files), glob, count)
	}
	store, err := trust.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	for _, path := range files {
		name := filepath.Base(path)
		t.Run(name, func(t *testing.T) {
			got, why := verdictOf(t, store, path)
			if w := want(name); got != w {
				t.Errorf("%s, want %s%s", got, w, why)
			}
		})
	}
}

func verdictOf(t *testing.T, store *trust.Store, path string) (verdict, string) {
	f, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		t.Fatal(err)
	}
	sigs, err := Document(context.Background(), f, st.Size(), store, Options{}, nil, nil)
	if err != nil {
		return unreadable, ": " + err.Error()
	}
	var labels []string
	for _, s := range sigs {
		for _, c := range s.Changes {
			if !c.Allowed {
				labels = append(labels, c.Label)
			}
		}
	}
	if len(labels) > 0 {
		return disallowed, ": " + strings.Join(labels, "; ")
	}
	return clean, ""
}
