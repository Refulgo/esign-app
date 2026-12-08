package forms

import (
	"bytes"
	"slices"
	"testing"

	"github.com/Refulgo/esign-app/internal/pdfwrite"
	"github.com/Refulgo/esign-app/internal/testutil"
)

func TestFilled(t *testing.T) {
	doc := testutil.FillField(t, testutil.FormFieldsPDF(), "Name", "Ana")
	// A multiple-choice list with two options chosen, which List leaves out.
	u, err := pdfwrite.NewUpdate(bytes.NewReader(doc), int64(len(doc)))
	if err != nil {
		t.Fatal(err)
	}
	fields := u.Reader().Trailer().Key("Root").Key("AcroForm").Key("Fields")
	for i := 0; i < fields.Len(); i++ {
		if f := fields.Index(i); f.Key("T").Text() == "Size" {
			body, err := pdfwrite.SerializeWith(f, map[string]string{"Ff": "2097152", "V": "[(S) (M)]"})
			if err != nil {
				t.Fatal(err)
			}
			u.Set(f.GetPtr(), body)
		}
	}
	tail, err := u.Bytes()
	if err != nil {
		t.Fatal(err)
	}
	doc = append(doc, tail...)

	names, err := Filled(bytes.NewReader(doc), int64(len(doc)))
	if err != nil {
		t.Fatal(err)
	}
	// Fixed is read-only, but holds a value; Agree and Choice are Off.
	slices.Sort(names)
	if !slices.Equal(names, []string{"Fixed", "Name", "Size"}) {
		t.Fatalf("filled: %v", names)
	}
}
