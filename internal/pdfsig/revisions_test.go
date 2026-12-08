package pdfsig

import (
	"bytes"
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/Refulgo/esign-app/internal/testutil"
	"github.com/digitorus/pdf"
)

func TestCorpusRevisionsAndDSS(t *testing.T) {
	root := testutil.RepoRoot(t)
	open := func(name string) (*os.File, int64) {
		f, err := os.Open(filepath.Join(root, "testdata", "corpus", name))
		if err != nil {
			t.Skip("corpus not present")
		}
		t.Cleanup(func() { f.Close() })
		st, _ := f.Stat()
		return f, st.Size()
	}

	f, size := open("ONRC.pdf")
	fields, _ := Read(f, size)
	// After signature 1: signature 2's revision and the DSS revision.
	if got := Revisions(f, size, fields[0].End); len(got) != 2 || got[1] != size {
		t.Fatalf("ONRC revisions after sig1: %v (size %d)", got, size)
	}
	if got := Revisions(f, size, fields[1].End); len(got) != 1 {
		t.Fatalf("ONRC revisions after sig2: %v", got)
	}
	rdr, _ := pdf.NewReader(f, size)
	dss := ReadDSS(rdr)
	if len(dss.OCSPs) != 2 || len(dss.CRLs) != 0 || len(dss.Certs) != 5 || len(dss.VRI) != 3 {
		t.Fatalf("ONRC DSS: %d OCSP, %d CRL, %d certs, %d VRI", len(dss.OCSPs), len(dss.CRLs), len(dss.Certs), len(dss.VRI))
	}

	// Self is linearized: its first-page %%EOF is inside the signed range.
	f, size = open("Self.pdf")
	fields, _ = Read(f, size)
	if got := Revisions(f, size, fields[0].End); len(got) != 0 {
		t.Fatalf("Self revisions after signing: %v", got)
	}
	for _, fl := range fields {
		if fl.MDP != 0 || fl.Lock != nil {
			t.Errorf("%s: MDP %d lock %+v", fl.Name, fl.MDP, fl.Lock)
		}
	}
}

// The file's revisions, labelled as signatures are numbered.
func TestHistory(t *testing.T) {
	p := testutil.NewPKI(t)
	doc := testutil.BlankPDF()
	one := p.Sign(t, doc, testutil.SignOptions{})
	edited := testutil.AddAnnotation(t, one)
	two := p.Sign(t, edited, testutil.SignOptions{Rect: [4]float64{300, 600, 500, 660}})
	last := testutil.AddAnnotation(t, two)

	r := bytes.NewReader(last)
	fields, err := Read(r, int64(len(last)))
	if err != nil {
		t.Fatal(err)
	}
	revs := History(r, int64(len(last)), fields)
	var got []string
	for _, rev := range revs {
		got = append(got, rev.Label)
	}
	want := []string{"Original", "Rev. 1", "Update after Rev. 1", "Rev. 2", "Update after Rev. 2"}
	if !slices.Equal(got, want) {
		t.Fatalf("labels %q, want %q", got, want)
	}
	if revs[1].End != int64(len(one)) || revs[3].End != int64(len(two)) || revs[1].Signature != fields[0].Name || revs[4].End != int64(len(last)) {
		t.Fatalf("revisions %+v", revs)
	}
}
