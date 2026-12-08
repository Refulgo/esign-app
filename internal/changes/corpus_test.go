package changes

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/Refulgo/esign-app/internal/pdfsig"
	"github.com/Refulgo/esign-app/internal/testutil"
)

// ONRC: signature 2 and a DSS-only revision follow signature 1; Acrobat
// reports the document unmodified since each signature.
func TestCorpusONRC(t *testing.T) {
	f, err := os.Open(filepath.Join(testutil.RepoRoot(t), "testdata", "corpus", "ONRC.pdf"))
	if err != nil {
		t.Skip("corpus not present")
	}
	defer f.Close()
	st, _ := f.Stat()
	fields, _ := pdfsig.Read(f, st.Size())
	for _, fl := range fields {
		rep, err := Classify(f, st.Size(), fl.End, Policy{})
		if err != nil {
			t.Fatal(err)
		}
		for _, c := range rep.Changes {
			t.Logf("%s: rev %d %s %q allowed=%v", fl.Name, c.Revision, c.Kind, c.Label, c.Allowed)
		}
		if rep.Verdict != Allowed {
			t.Errorf("%s: verdict %s", fl.Name, rep.Verdict)
		}
	}
}
