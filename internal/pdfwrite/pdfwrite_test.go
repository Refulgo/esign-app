package pdfwrite_test

import (
	"bytes"
	"testing"

	"github.com/Refulgo/esign-app/internal/pdfwrite"
	"github.com/Refulgo/esign-app/internal/testutil"
	"github.com/digitorus/pdf"
)

// An update reads back with its new and changed objects, in the form of the
// document's cross-reference section.
func TestUpdateRoundTrip(t *testing.T) {
	for name, doc := range map[string][]byte{"table": testutil.BlankPDF(), "stream": testutil.BlankXrefStreamPDF()} {
		u, err := pdfwrite.NewUpdate(bytes.NewReader(doc), int64(len(doc)))
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		added := u.Add("<< /Answer 42 >>")
		root := u.Reader().Trailer().Key("Root")
		body, err := pdfwrite.SerializeWith(root, map[string]string{"Extra": pdfwrite.Ref(added)})
		if err != nil {
			t.Fatal(err)
		}
		u.Set(root.GetPtr(), body)
		tail, err := u.Bytes()
		if err != nil {
			t.Fatal(err)
		}
		if stream := bytes.Contains(tail, []byte("/Type /XRef")); stream != (name == "stream") {
			t.Errorf("%s: cross-reference stream %v", name, stream)
		}
		out := append(bytes.Clone(doc), tail...)
		rdr, err := pdf.NewReader(bytes.NewReader(out), int64(len(out)))
		if err != nil {
			t.Fatalf("%s: reread: %v", name, err)
		}
		if got := rdr.Trailer().Key("Root").Key("Extra").Key("Answer").Int64(); got != 42 {
			t.Errorf("%s: new object not reachable (%d)", name, got)
		}
		if rdr.NumPage() != 1 || rdr.Page(1).V.Key("Contents").Kind() != pdf.Stream {
			t.Errorf("%s: old objects lost", name)
		}
		// The concatenating reader sees the same bytes.
		got := make([]byte, len(out))
		if _, err := pdfwrite.Concat(bytes.NewReader(doc), int64(len(doc)), tail).ReadAt(got, 0); err != nil || !bytes.Equal(got, out) {
			t.Errorf("%s: concat: %v", name, err)
		}
	}
}
