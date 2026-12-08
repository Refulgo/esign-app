package sign

import (
	"bytes"
	"errors"
	"testing"

	"github.com/Refulgo/esign-app/internal/changes"
	"github.com/Refulgo/esign-app/internal/pdfsig"
	"github.com/Refulgo/esign-app/internal/pdfwrite"
	"github.com/Refulgo/esign-app/internal/testutil"
)

// A field lock without a permission (FieldMDP /All or /Exclude, no /P)
// covers new fields too: no box may be added under it.
func TestLockCoversNewFields(t *testing.T) {
	doc := testutil.BlankPDF()
	for _, tc := range []struct {
		lock *pdfsig.Lock
		ok   bool
	}{
		{&pdfsig.Lock{Action: "All"}, false},
		{&pdfsig.Lock{Action: "Exclude", Fields: []string{"Other"}}, false},
		{&pdfsig.Lock{Action: "Exclude", Fields: []string{"Free"}}, true},
		{&pdfsig.Lock{Action: "Include", Fields: []string{"Other"}}, true},
	} {
		u, err := pdfwrite.NewUpdate(bytes.NewReader(doc), int64(len(doc)))
		if err != nil {
			t.Fatal(err)
		}
		nf := makeNewFields(u, nil, changes.Policy{Locks: []*pdfsig.Lock{tc.lock}}, changes.FormField, map[string]string{})
		_, err = nf.add(Box{Page: 1, Rect: [4]float64{72, 72, 200, 120}, Name: "Free"}, nil, "", boxContent)
		var refusal *Refusal
		if refused := errors.As(err, &refusal); refused == tc.ok {
			t.Errorf("%+v: err %v", tc.lock, err)
		}
	}
}
