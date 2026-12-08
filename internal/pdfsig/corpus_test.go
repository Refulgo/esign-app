package pdfsig

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/Refulgo/esign-app/internal/testutil"
)

// The real PDFs in testdata/corpus (gitignored); skipped when absent.
func TestCorpusFields(t *testing.T) {
	type want struct {
		name      string
		page      int
		signed    bool
		invisible bool
		revision  int
		coverage  string
	}
	cases := map[string][]want{
		"ONRC.pdf": {{"Signature1", 1, true, false, 1, CoveragePartial}, {"field1", 1, true, false, 2, CoveragePartial}},
		// Self.pdf also has a widget "Signature" on page 4 that is not in the
		// field tree (an Apple signature marker), so it is not a field.
		"Self.pdf":   {{"Signature3", 4, true, false, 1, CoverageWhole}},
		"Google.pdf": {{"Signature1", 0, true, true, 1, CoverageWhole}},
	}
	for file, wants := range cases {
		t.Run(file, func(t *testing.T) {
			f, err := os.Open(filepath.Join(testutil.RepoRoot(t), "testdata", "corpus", file))
			if err != nil {
				t.Skip("corpus not present")
			}
			defer f.Close()
			st, _ := f.Stat()
			got, err := Read(f, st.Size())
			if err != nil {
				t.Fatal(err)
			}
			if len(got) != len(wants) {
				for _, g := range got {
					t.Logf("%s p%d signed=%v", g.Name, g.Page, g.Signed)
				}
				t.Fatalf("got %d fields", len(got))
			}
			for i, w := range wants {
				g := got[i]
				if g.Name != w.name || g.Page != w.page || g.Signed != w.signed || (g.Page == 0) != w.invisible || g.Revision != w.revision || g.Coverage != w.coverage {
					t.Errorf("field %d: got {%s p%d signed=%v rev=%d %s}, want %+v", i, g.Name, g.Page, g.Signed, g.Revision, g.Coverage, w)
				}
			}
		})
	}
}
