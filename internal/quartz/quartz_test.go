//go:build quartz

package quartz

import (
	"bytes"
	"testing"

	"github.com/Refulgo/esign-app/internal/pdfread"
	"github.com/Refulgo/esign-app/internal/testutil"
)

// go test -tags quartz ./internal/quartz runs the real filters.
func TestApply(t *testing.T) {
	fs := Filters()
	var gray string
	for _, f := range fs {
		if f.Name == "Gray Tone" {
			gray = f.Path
		}
	}
	if gray == "" || !Allowed(gray) {
		t.Fatalf("no Gray Tone filter in %+v", fs)
	}
	doc := testutil.BlankPDF()
	out, err := Apply(doc, gray)
	if err != nil {
		t.Fatal(err)
	}
	rdr, err := pdfread.Reader(bytes.NewReader(out), int64(len(out)))
	if err != nil || rdr.NumPage() != 1 {
		t.Fatalf("filtered copy: %v", err)
	}
	if _, err := Apply(doc, "/nonexistent.qfilter"); err != ErrNoFilter {
		t.Fatalf("missing filter: %v", err)
	}
}
