package sign_test

import (
	"bytes"
	"testing"

	"github.com/Refulgo/esign-app/internal/pdfwrite"
	"github.com/Refulgo/esign-app/internal/sign"
	"github.com/Refulgo/esign-app/internal/testutil"
	"github.com/Refulgo/esign-app/internal/validate"
	"github.com/digitorus/pdf"
)

// withCatalog returns doc with entries set in its catalog.
func withCatalog(t *testing.T, doc []byte, repl map[string]string) []byte {
	t.Helper()
	u, err := pdfwrite.NewUpdate(bytes.NewReader(doc), int64(len(doc)))
	if err != nil {
		t.Fatal(err)
	}
	if err := u.SetWith(u.Reader().Trailer().Key("Root"), repl); err != nil {
		t.Fatal(err)
	}
	tail, err := u.Bytes()
	if err != nil {
		t.Fatal(err)
	}
	return append(bytes.Clone(doc), tail...)
}

func catalog(t *testing.T, doc []byte) pdf.Value {
	t.Helper()
	rdr, err := pdf.NewReader(bytes.NewReader(doc), int64(len(doc)))
	if err != nil {
		t.Fatal(err)
	}
	return rdr.Trailer().Key("Root")
}

// A DSS added to a PDF 1.x document declares the PAdES extension (ESIC),
// keeping other extensions, without changing what the signature allows.
func TestDSSExtension(t *testing.T) {
	f := newFixture(t)
	for _, tc := range []struct {
		name string
		doc  []byte
		want int64 // ESIC level expected; 0: none
		adbe int64
	}{
		{"plain", testutil.BlankPDF(), 1, 0},
		{"ADBE kept", withCatalog(t, testutil.BlankPDF(), map[string]string{"Extensions": "<< /ADBE << /BaseVersion /1.7 /ExtensionLevel 8 >> >>"}), 1, 8},
		{"higher ESIC kept", withCatalog(t, testutil.BlankPDF(), map[string]string{"Extensions": "<< /ESIC << /BaseVersion /1.7 /ExtensionLevel 3 >> >>"}), 3, 0},
		{"PDF 2.0", withCatalog(t, testutil.BlankPDF(), map[string]string{"Version": "/2.0"}), 0, 0},
	} {
		signed, info := f.sign(tc.doc, "", nil)
		dss, err := sign.AppendDSS(bytes.NewReader(signed), int64(len(signed)), sign.VRIEntry{Contents: info.Contents, Evidence: sign.Evidence{OCSPs: [][]byte{[]byte("not checked here")}}})
		if err != nil {
			t.Fatalf("%s: %v", tc.name, err)
		}
		final := append(bytes.Clone(signed), dss...)
		root := catalog(t, final)
		ext := root.Key("Extensions")
		if got := ext.Key("ESIC").Key("ExtensionLevel").Int64(); got != tc.want || tc.want > 0 && ext.Key("ESIC").Key("BaseVersion").Name() != "1.7" {
			t.Errorf("%s: ESIC level %d, want %d (%v)", tc.name, got, tc.want, ext)
		}
		if got := ext.Key("ADBE").Key("ExtensionLevel").Int64(); got != tc.adbe {
			t.Errorf("%s: ADBE level %d, want %d", tc.name, got, tc.adbe)
		}
		if root.Key("DSS").Kind() != pdf.Dict {
			t.Errorf("%s: no DSS", tc.name)
		}
		s := f.validate(final)[0]
		for _, c := range s.Changes {
			if !c.Allowed {
				t.Errorf("%s: change not allowed: %+v", tc.name, c)
			}
		}
		if s.Status == validate.Invalid {
			t.Errorf("%s: %s %+v", tc.name, s.Status, s.Checks)
		}
	}
}
