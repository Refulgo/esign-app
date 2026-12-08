package validate

import (
	"testing"

	"github.com/Refulgo/esign-app/internal/testutil"
)

func TestUnsignedChanges(t *testing.T) {
	p := testutil.NewPKI(t)
	signed := p.Sign(t, testutil.FillField(t, testutil.FormFieldsPDF(), "Name", "Ana"), testutil.SignOptions{})
	st := store(t, p, true)
	if u := UnsignedChanges(run(t, signed, st, Options{})); len(u) != 0 {
		t.Fatalf("signed as is: %+v", u)
	}
	if u := UnsignedChanges(run(t, testutil.AddDSS(t, signed, [][]byte{{1}}, nil, nil), st, Options{})); len(u) != 0 {
		t.Fatalf("validation data only: %+v", u)
	}
	filled := testutil.FillField(t, signed, "Notes", "later")
	sigs := run(t, filled, st, Options{})
	if u := UnsignedChanges(sigs); len(u) != 1 || u[0].Field != "Notes" || sigs[0].Status != Valid {
		t.Fatalf("filled after signing: %s %+v", sigs[0].Status, u)
	}
	if u := UnsignedChanges(run(t, testutil.EditPageContent(t, signed), st, Options{})); len(u) != 0 {
		t.Fatalf("page content edited (not allowed): %+v", u)
	}
}
