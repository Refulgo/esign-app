package sign

import (
	"bytes"
	"errors"
	"testing"

	"github.com/Refulgo/esign-app/internal/pdfcrypt"
	"github.com/Refulgo/esign-app/internal/pdfwrite"
)

// Encrypted documents are refused, with or without an open password.
func TestEncryptedRefused(t *testing.T) {
	for _, user := range []string{"", "open"} {
		h, err := pdfcrypt.New(user, "owner", pdfcrypt.Perms{})
		if err != nil {
			t.Fatal(err)
		}
		var d pdfwrite.Document
		cat := d.Reserve()
		pages := d.Add("<< /Type /Pages /Kids [] /Count 0 >>")
		d.Set(cat, "<< /Type /Catalog /Pages "+pdfwrite.ObjRef(pages)+" >>")
		b, err := d.Encrypted(cat, " /ID [<00> <00>]", h)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := newUpdate(bytes.NewReader(b), int64(len(b))); !errors.Is(err, ErrEncrypted) {
			t.Errorf("open password %q: %v", user, err)
		}
	}
}
