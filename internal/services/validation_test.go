package services

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Refulgo/esign-app/internal/appstate"
	"github.com/Refulgo/esign-app/internal/docs"
	"github.com/Refulgo/esign-app/internal/testutil"
	"github.com/Refulgo/esign-app/internal/trust"
	"github.com/Refulgo/esign-app/internal/validate"
	"github.com/wailsapp/wails/v3/pkg/application"
)

type env struct {
	v     *ValidationService
	state *appstate.Store
	store *trust.Store
	pki   *testutil.PKI
	reg   *docs.Registry
}

func newEnv(t *testing.T) *env {
	t.Helper()
	state, err := appstate.Open(t.TempDir(), nil)
	if err != nil {
		t.Fatal(err)
	}
	store, err := trust.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	e := &env{state: state, store: store, pki: testutil.NewPKI(t), reg: docs.NewRegistry()}
	e.v = &ValidationService{Docs: e.reg, Trust: store, State: state}
	if err := e.v.ServiceStartup(t.Context(), application.ServiceOptions{}); err != nil {
		t.Fatal(err)
	}
	return e
}

func (e *env) open(t *testing.T, doc []byte, verify bool) docs.Meta {
	t.Helper()
	p := filepath.Join(t.TempDir(), "doc.pdf")
	if err := os.WriteFile(p, doc, 0o600); err != nil {
		t.Fatal(err)
	}
	m, err := e.reg.Open(p, "tab")
	if err != nil {
		t.Fatal(err)
	}
	e.v.open(*m, verify)
	return *m
}

// wait polls until the document's run satisfies ok.
func (e *env) wait(t *testing.T, id string, ok func(*DocValidation) bool) *DocValidation {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		if r := e.v.Results(id); r != nil && ok(r) {
			return r
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("timed out; last state %+v", e.v.Results(id))
	return nil
}

func done(r *DocValidation) bool { return r.Done }

func TestOpenPublishesStatus(t *testing.T) {
	e := newEnv(t)
	unsigned := e.open(t, testutil.BlankPDF(), true)
	if r := e.wait(t, unsigned.ID, done); r.Status != validate.Unsigned || r.SignedCount != 0 {
		t.Fatalf("unsigned: %+v", r)
	}
	signed := e.pki.Sign(t, testutil.BlankPDF(), testutil.SignOptions{})
	m := e.open(t, signed, false)
	if r := e.wait(t, m.ID, done); r.Status != validate.Unchecked || r.SignedCount != 1 || len(r.Signatures) != 0 {
		t.Fatalf("unchecked: %+v", r)
	}
	if err := e.v.Validate(m.ID); err != nil {
		t.Fatal(err)
	}
	if r := e.wait(t, m.ID, func(r *DocValidation) bool { return r.Done && r.Status != validate.Unchecked }); r.Status != validate.Unknown || len(r.Signatures) != 1 {
		t.Fatalf("validated: %+v", r)
	}
}

func TestStaleRunsRerun(t *testing.T) {
	e := newEnv(t)
	m := e.open(t, e.pki.Sign(t, testutil.BlankPDF(), testutil.SignOptions{}), true)
	first := e.wait(t, m.ID, done)
	if first.Status != validate.Unknown {
		t.Fatalf("untrusted: %s", first.Status)
	}

	// Trusting the root reruns the document.
	if err := e.store.AddManual(e.pki.Root); err != nil {
		t.Fatal(err)
	}
	second := e.wait(t, m.ID, func(r *DocValidation) bool { return r.Done && r.Run > first.Run })
	if second.Status != validate.Valid {
		t.Fatalf("after trust: %s", second.Status)
	}

	// A setting that affects validation reruns it; one that does not, does not.
	st := e.state.Settings()
	st.VerifyOnOpen = false
	if err := e.state.SetSettings(st); err != nil {
		t.Fatal(err)
	}
	time.Sleep(50 * time.Millisecond)
	if r := e.v.Results(m.ID); r.Run != second.Run {
		t.Fatal("rerun on an unrelated setting")
	}
	st.RequireTimestamp = true
	if err := e.state.SetSettings(st); err != nil {
		t.Fatal(err)
	}
	third := e.wait(t, m.ID, func(r *DocValidation) bool { return r.Done && r.Run > second.Run })
	if third.Status != validate.Unknown {
		t.Fatalf("timestamp required: %s", third.Status)
	}

	// A profile reruns it too, and the result names it.
	st.ValidationProfile = validate.ProfileLenient
	if err := e.state.SetSettings(st); err != nil {
		t.Fatal(err)
	}
	fourth := e.wait(t, m.ID, func(r *DocValidation) bool { return r.Done && r.Run > third.Run })
	if fourth.Status != validate.Valid || fourth.Profile != validate.ProfileLenient {
		t.Fatalf("lenient: %s %q", fourth.Status, fourth.Profile)
	}
}

// A dynamic XFA form not drawn yet is shown and printed drawn, with its
// signature fields by their captions; comments are refused.
func TestXFAForm(t *testing.T) {
	e := newEnv(t)
	m := e.open(t, testutil.XFAFormPDF(), true)
	r := e.wait(t, m.ID, func(r *DocValidation) bool { return r.Done && r.XFA != nil })
	if r.Status != validate.Unsigned || r.XFA == nil || r.XFA.Rendered || r.XFA.Problem != "" {
		t.Fatalf("state: %+v xfa %+v", r, r.XFA)
	}
	if r.View == 0 || r.NotAnnotatable == "" {
		t.Errorf("view %d, annotations refused %q", r.View, r.NotAnnotatable)
	}
	if len(r.EmptyFields) != 2 || r.EmptyFields[0].Label != "Semnătură utilizator" || r.EmptyFields[0].Page == nil {
		t.Fatalf("empty fields: %+v", r.EmptyFields)
	}
	data, err := e.reg.PrintCopy(m.ID)
	if err != nil || len(data) <= int(m.Size) {
		t.Fatalf("print copy: %d bytes, %v", len(data), err)
	}
	if r.NotFillable != "" {
		t.Errorf("not fillable: %s", r.NotFillable)
	}

	// Filled in, it is shown and printed drawn again, over the unsaved state.
	forms := &FormService{Docs: e.reg, Documents: &DocumentService{Docs: e.reg, State: e.state, Validation: e.v}}
	if err := forms.Fill(m.ID, map[string]string{"form1[0].body[0].CA[0].NUMBER[0]": "RO-123"}); err != nil {
		t.Fatal(err)
	}
	edit := e.reg.StateOf(m.ID).Edit
	filled := e.wait(t, m.ID, func(r *DocValidation) bool { return r.Done && r.edit == edit && r.View != 0 })
	if filled.View == r.View {
		t.Error("the view was not made again")
	}
	data, err = e.reg.PrintCopy(m.ID)
	if err != nil || data == nil {
		t.Fatalf("print copy: %v", err)
	}
	if shown := testutil.PageText(t, data); !strings.Contains(shown, "RO-123") {
		t.Errorf("the value is not drawn: %q", shown)
	}

	// An ordinary document has neither.
	plain := e.open(t, testutil.BlankPDF(), true)
	if r := e.wait(t, plain.ID, done); r.XFA != nil || r.View != 0 {
		t.Errorf("plain document: xfa %+v view %d", r.XFA, r.View)
	}
	if data, _ := e.reg.PrintCopy(plain.ID); data != nil {
		t.Error("plain document: print copy")
	}
}
