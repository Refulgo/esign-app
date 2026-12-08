package annots_test

import (
	"bytes"
	"errors"
	"testing"
	"time"

	"github.com/Refulgo/esign-app/internal/annots"
	"github.com/Refulgo/esign-app/internal/pages"
	"github.com/Refulgo/esign-app/internal/pdfcrypt"
	"github.com/Refulgo/esign-app/internal/pdfread"
	"github.com/Refulgo/esign-app/internal/testutil"
	"github.com/digitorus/pdf"
)

// Comments on an encrypted document follow its permissions, and the update
// is encrypted.
func TestEncryptedDocuments(t *testing.T) {
	h, err := pdfcrypt.New("", "owner-pw", pdfcrypt.Perms{})
	if err != nil {
		t.Fatal(err)
	}
	src := testutil.BlankPDF()
	doc, err := pages.Rewrite(pages.Source{R: bytes.NewReader(src), Size: int64(len(src))}, func(*pdf.Reader, *pdfcrypt.Handler) (pages.Options, error) {
		return pages.Options{Protect: h}, nil
	})
	if err != nil {
		t.Fatal(err)
	}
	draft := annots.Draft{Add: newOnes()}
	if _, err := annots.Apply(bytes.NewReader(doc), int64(len(doc)), draft, "Ana Pop", time.Now()); !errors.Is(err, annots.ErrPermissions) {
		t.Fatalf("without the permissions password: %v", err)
	}
	pdfread.Keep("annots-test", bytes.NewReader(doc), int64(len(doc)), "owner-pw")
	t.Cleanup(func() { pdfread.Drop("annots-test") })
	out := apply(t, doc, draft)
	if bytes.Contains(out[len(doc):], []byte("Check this")) {
		t.Fatal("the note is not encrypted")
	}
	if got := list(t, out); len(got) != 3 || got[1].Contents != "Check this, ș" {
		t.Fatalf("listed %+v", got)
	}
}
