package services

import (
	"bytes"
	"context"
	"crypto/x509"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Refulgo/esign-app/internal/pdfsig"
	"github.com/Refulgo/esign-app/internal/pdfwrite"
	"github.com/Refulgo/esign-app/internal/sign"
	"github.com/Refulgo/esign-app/internal/sign/p12"
	"github.com/Refulgo/esign-app/internal/testutil"
	"github.com/Refulgo/esign-app/internal/validate"
	"software.sslmate.com/src/go-pkcs12"
)

func TestSignWithP12(t *testing.T) {
	e := newEnv(t)
	if err := e.store.AddManual(e.pki.Root); err != nil {
		t.Fatal(err)
	}
	pfx, err := pkcs12.Modern.Encode(e.pki.SignerKey, e.pki.Signer, []*x509.Certificate{e.pki.Intermediate}, "secret")
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	identity := filepath.Join(dir, "me.p12")
	if err := os.WriteFile(identity, pfx, 0o600); err != nil {
		t.Fatal(err)
	}
	src := e.open(t, testutil.BlankPDF(), false)
	s := &SigningService{Docs: e.reg, Trust: e.store, State: e.state, Documents: &DocumentService{Docs: e.reg, State: e.state, Validation: e.v}}
	out := filepath.Join(dir, "signed.pdf")
	req := SignRequest{DocID: src.ID, IdentityID: p12.ID(identity), Page: 1, Rect: [4]float64{72, 500, 292, 560}, OutPath: out}

	if r := s.Sign(req, "wrong"); r.Error == nil || r.Error.Code != "wrong-secret" {
		t.Fatalf("wrong password: %+v", r.Error)
	}
	same := req
	same.OutPath = src.Path
	if r := s.Sign(same, "secret"); r.Error == nil || r.Error.Code != "refused" {
		t.Fatalf("over the original: %+v", r.Error)
	}
	if _, err := os.Stat(out); !os.IsNotExist(err) {
		t.Fatal("a failed signature left a file")
	}

	// With the handwritten signature, at a size remembered for next time.
	if err := e.state.SetSignature(&pdfwrite.Drawing{Width: 100, Height: 50, Strokes: [][][2]float64{{{10, 10}, {90, 40}}}}); err != nil {
		t.Fatal(err)
	}
	req.Drawing, req.DrawingScale = true, 0.55
	r := s.Sign(req, "secret")
	if r.Error != nil || r.Doc == nil || r.LTV || len(r.Missing) == 0 {
		t.Fatalf("sign: %+v %+v", r, r.Error)
	}
	if got := e.state.Settings().SignatureScale; got != 0.55 {
		t.Fatalf("scale not remembered: %v", got)
	}
	if got := e.wait(t, r.Doc.ID, func(v *DocValidation) bool { return v.Done && len(v.Signatures) == 1 }); got.Status != validate.Valid {
		t.Fatalf("signed copy: %+v", got)
	}
}

// Boxes join the document's unsaved state; saving writes them into its file.
func TestAddBoxes(t *testing.T) {
	e := newEnv(t)
	src := e.open(t, testutil.BlankPDF(), false)
	docSvc := &DocumentService{Docs: e.reg, State: e.state, Validation: e.v}
	s := &SigningService{Docs: e.reg, Trust: e.store, State: e.state, Documents: docSvc}
	req := BoxesRequest{DocID: src.ID, Boxes: []sign.Box{{Page: 1, Rect: [4]float64{72, 300, 292, 360}}}}
	if r := s.AddBoxes(BoxesRequest{DocID: src.ID}); r == nil {
		t.Fatal("no boxes: no error")
	}
	if r := s.AddBoxes(req); r != nil {
		t.Fatalf("add: %+v", r)
	}
	if e.reg.Edit(src.ID) == nil {
		t.Fatal("no unsaved state")
	}
	if ok, err := docSvc.Save(src.ID); !ok || err != nil {
		t.Fatalf("save: %v %v", ok, err)
	}
	got := e.wait(t, src.ID, func(v *DocValidation) bool { return v.Done && len(v.EmptyFields) == 1 })
	if len(got.EmptyFields) != 1 {
		t.Fatalf("empty fields: %+v", got)
	}
}

// Three documents, one refused: the other two are signed, each copy next to
// its document and none replacing a file.
func TestSignBatch(t *testing.T) {
	e := newEnv(t)
	if err := e.store.AddManual(e.pki.Root); err != nil {
		t.Fatal(err)
	}
	pfx, err := pkcs12.Modern.Encode(e.pki.SignerKey, e.pki.Signer, []*x509.Certificate{e.pki.Intermediate}, "secret")
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	write := func(name string, b []byte) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, b, 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	identity := write("me.p12", pfx)
	blank := write("blank.pdf", testutil.BlankPDF())
	form := write("form.pdf", testutil.BlankSigFieldPDF())
	locked := write("locked.pdf", e.pki.Sign(t, testutil.BlankPDF(), testutil.SignOptions{Certify: 1, Invisible: true}))
	write("blank.signed.pdf", []byte("an earlier copy")) // must not be replaced

	s := &SigningService{Docs: e.reg, Trust: e.store, State: e.state, Documents: &DocumentService{Docs: e.reg, State: e.state, Validation: e.v}}
	req := BatchRequest{
		Paths: []string{blank, form, locked}, IdentityID: p12.ID(identity),
		Placement: sign.Placement{EmptyField: true, LastPage: true, Corner: "bottom-right", Width: 200, Height: 60},
	}
	if r := s.SignBatch(req, "wrong"); r.Error == nil || r.Error.Code != "wrong-secret" || len(r.Items) != 0 {
		t.Fatalf("wrong password: %+v", r)
	}
	r := s.SignBatch(req, "secret")
	if r.Error != nil || len(r.Items) != 3 {
		t.Fatalf("batch: %+v", r)
	}
	if r.Items[0].Out != filepath.Join(dir, "blank.signed-2.pdf") || r.Items[1].Out != filepath.Join(dir, "form.signed.pdf") {
		t.Fatalf("outputs: %q, %q", r.Items[0].Out, r.Items[1].Out)
	}
	if it := r.Items[2]; it.Error == nil || it.Error.Code != "refused" || it.Out != "" {
		t.Fatalf("certified P=1: %+v", it)
	}
	if b, _ := os.ReadFile(filepath.Join(dir, "blank.signed.pdf")); string(b) != "an earlier copy" {
		t.Fatal("an existing file was replaced")
	}
	for _, it := range r.Items[:2] {
		b, err := os.ReadFile(it.Out)
		if err != nil {
			t.Fatal(err)
		}
		sigs, err := validate.Document(context.Background(), bytes.NewReader(b), int64(len(b)), e.store, validate.Options{}, nil, nil)
		if err != nil || len(sigs) != 1 || sigs[0].Status != validate.Valid {
			t.Fatalf("%s: %+v %v", it.Out, sigs, err)
		}
	}
	// The form's empty field was used; the blank page got a box.
	b, _ := os.ReadFile(r.Items[1].Out)
	if fields, _ := pdfsig.Read(bytes.NewReader(b), int64(len(b))); len(fields) != 1 || fields[0].Name != "Approval" || !fields[0].Signed {
		t.Fatalf("form fields: %+v", fields)
	}
}

// The log records outcomes (code and file name), never the password.
func TestSigningLogHasNoSecrets(t *testing.T) {
	var buf bytes.Buffer
	prev := slog.Default()
	slog.SetDefault(slog.New(slog.NewJSONHandler(&buf, nil)))
	t.Cleanup(func() { slog.SetDefault(prev) })

	e := newEnv(t)
	const password, wrong = "Pw-9f3k-correct", "Pw-x7q2-wrong"
	pfx, err := pkcs12.Modern.Encode(e.pki.SignerKey, e.pki.Signer, []*x509.Certificate{e.pki.Intermediate}, password)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	identity := filepath.Join(dir, "me.p12")
	if err := os.WriteFile(identity, pfx, 0o600); err != nil {
		t.Fatal(err)
	}
	src := e.open(t, testutil.BlankPDF(), false)
	s := &SigningService{Docs: e.reg, Trust: e.store, State: e.state, Documents: &DocumentService{Docs: e.reg, State: e.state, Validation: e.v}}
	req := SignRequest{DocID: src.ID, IdentityID: p12.ID(identity), Page: 1, Rect: [4]float64{72, 500, 292, 560}, OutPath: filepath.Join(dir, "out.pdf")}
	s.Sign(req, wrong)
	s.Sign(req, password)
	s.SignBatch(BatchRequest{Paths: []string{src.Path}, IdentityID: p12.ID(identity), Placement: sign.Placement{Width: 200, Height: 60}}, password)

	log := buf.String()
	for _, want := range []string{`"code":"wrong-secret"`, `"file":"out.pdf"`, `"msg":"sign-batch"`} {
		if !strings.Contains(log, want) {
			t.Errorf("log lacks %s:\n%s", want, log)
		}
	}
	for _, secret := range []string{password, wrong, "Test Signer"} {
		if strings.Contains(log, secret) {
			t.Errorf("log contains %q:\n%s", secret, log)
		}
	}
}
