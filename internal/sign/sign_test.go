package sign_test

import (
	"bytes"
	"context"
	"crypto"
	"crypto/sha1"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Refulgo/esign-app/internal/changes"
	"github.com/Refulgo/esign-app/internal/pdfsig"
	"github.com/Refulgo/esign-app/internal/pdfwrite"
	"github.com/Refulgo/esign-app/internal/revocation"
	"github.com/Refulgo/esign-app/internal/sign"
	"github.com/Refulgo/esign-app/internal/testutil"
	"github.com/Refulgo/esign-app/internal/trust"
	"github.com/Refulgo/esign-app/internal/validate"
	"github.com/digitorus/pdf"
)

// counting wraps a key and counts signing operations, as a token would see
// them.
type counting struct {
	crypto.Signer
	n atomic.Int32
}

func (c *counting) Sign(r io.Reader, digest []byte, o crypto.SignerOpts) ([]byte, error) {
	c.n.Add(1)
	return c.Signer.Sign(r, digest, o)
}

type fixture struct {
	t      *testing.T
	p      *testutil.PKI
	store  *trust.Store
	signer *counting
}

func newFixture(t *testing.T) *fixture {
	p := testutil.NewPKI(t)
	st, err := trust.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if err := st.AddManual(p.Root); err != nil {
		t.Fatal(err)
	}
	return &fixture{t: t, p: p, store: st, signer: &counting{Signer: p.SignerKey}}
}

func (f *fixture) identity() sign.Identity {
	return sign.Identity{Cert: f.p.Signer, Chain: []*x509.Certificate{f.p.Intermediate, f.p.Root}, Signer: f.signer}
}

// sign signs doc on page 1 (or the named field) and returns the new file.
func (f *fixture) sign(doc []byte, field string, tsa *sign.TSA) ([]byte, sign.Signed) {
	f.t.Helper()
	return f.signWith(doc, func(r *sign.Request) { r.Field, r.TSA = field, tsa })
}

// signWith signs doc on page 1 with a request edit changes.
func (f *fixture) signWith(doc []byte, edit func(*sign.Request)) ([]byte, sign.Signed) {
	f.t.Helper()
	req := sign.Request{Identity: f.identity(), Page: 1, Rect: [4]float64{72, 500, 292, 560}, Reason: "Approved", Location: "Iași"}
	edit(&req)
	tail, info, err := sign.Sign(context.Background(), bytes.NewReader(doc), int64(len(doc)), req)
	if err != nil {
		f.t.Fatal(err)
	}
	return append(bytes.Clone(doc), tail...), info
}

func (f *fixture) validate(doc []byte) []validate.Signature {
	f.t.Helper()
	sigs, err := validate.Document(context.Background(), bytes.NewReader(doc), int64(len(doc)), f.store, validate.Options{}, nil, nil)
	if err != nil {
		f.t.Fatal(err)
	}
	return sigs
}

func check(s validate.Signature, id string) validate.Check {
	for _, c := range s.Checks {
		if c.ID == id {
			return c
		}
	}
	return validate.Check{}
}

func TestSignNewField(t *testing.T) {
	f := newFixture(t)
	for name, doc := range map[string][]byte{"table": testutil.BlankPDF(), "stream": testutil.BlankXrefStreamPDF()} {
		f.signer.n.Store(0)
		signed, info := f.sign(doc, "", nil)
		if f.signer.n.Load() != 1 {
			t.Errorf("%s: %d signing operations, want 1", name, f.signer.n.Load())
		}
		sigs := f.validate(signed)
		if len(sigs) != 1 {
			t.Fatalf("%s: %d signatures", name, len(sigs))
		}
		s := sigs[0]
		if s.Status != validate.Valid || s.FieldName != "Signature1" || info.Field != "Signature1" {
			t.Errorf("%s: %s %q %+v", name, s.Status, s.FieldName, s.Checks)
		}
		if s.SubFilter != "ETSI.CAdES.detached" || s.Coverage != pdfsig.CoverageWhole || s.Page == nil || *s.Page != 1 {
			t.Errorf("%s: subfilter %s coverage %s page %v", name, s.SubFilter, s.Coverage, s.Page)
		}
		if s.Reason != "Approved" || s.Location != "Iași" || s.SignedAtSource != "signer-clock" || s.SignedAt == nil {
			t.Errorf("%s: reason %q location %q signed at %v (%s)", name, s.Reason, s.Location, s.SignedAt, s.SignedAtSource)
		}
		if c := check(s, "integrity"); c.State != validate.Pass {
			t.Errorf("%s: integrity %+v", name, c)
		}
		// PAdES: no signing-time attribute in the CMS.
		fields, _ := pdfsig.Read(bytes.NewReader(signed), int64(len(signed)))
		if len(fields) != 1 || fields[0].Widget.Key("AP").Key("N").Kind() == 0 {
			t.Errorf("%s: no appearance", name)
		}
		if bytes.Contains(signed, []byte("/adbe.pkcs7")) {
			t.Errorf("%s: legacy subfilter", name)
		}
	}
}

func TestSignExistingField(t *testing.T) {
	f := newFixture(t)
	doc := testutil.BlankSigFieldPDF()
	signed, info := f.sign(doc, "Approval", nil)
	if info.Field != "Approval" {
		t.Fatalf("field %q", info.Field)
	}
	fields, err := pdfsig.Read(bytes.NewReader(signed), int64(len(signed)))
	if err != nil || len(fields) != 1 || !fields[0].Signed || fields[0].Name != "Approval" {
		t.Fatalf("fields: %v %+v", err, fields)
	}
	if fields[0].Rect != [4]float64{300, 100, 520, 160} {
		t.Errorf("rect moved: %v", fields[0].Rect)
	}
	if s := f.validate(signed); len(s) != 1 || s[0].Status != validate.Valid {
		t.Fatalf("validation: %+v", s)
	}
	// Already signed: refused.
	_, _, err = sign.Sign(context.Background(), bytes.NewReader(signed), int64(len(signed)), sign.Request{Identity: f.identity(), Field: "Approval"})
	var refusal *sign.Refusal
	if !errors.As(err, &refusal) {
		t.Fatalf("signing a signed field: %v", err)
	}
}

func TestSecondSignature(t *testing.T) {
	f := newFixture(t)
	for name, doc := range map[string][]byte{"table": testutil.BlankPDF(), "stream": testutil.BlankXrefStreamPDF()} {
		once, _ := f.sign(doc, "", nil)
		twice, info := f.sign(once, "", nil)
		if info.Field != "Signature2" {
			t.Errorf("%s: second field %q", name, info.Field)
		}
		sigs := f.validate(twice)
		if len(sigs) != 2 {
			t.Fatalf("%s: %d signatures", name, len(sigs))
		}
		for _, s := range sigs {
			if s.Status != validate.Valid {
				t.Errorf("%s: %s %s %+v", name, s.FieldName, s.Status, s.Checks)
			}
		}
		for _, c := range sigs[0].Changes {
			if !c.Allowed {
				t.Errorf("%s: first signature sees a disallowed change: %+v", name, c)
			}
		}
		if len(sigs[0].Changes) == 0 || sigs[0].Changes[0].Kind != changes.Signature {
			t.Errorf("%s: changes %+v", name, sigs[0].Changes)
		}
	}
}

func TestTimestamped(t *testing.T) {
	f := newFixture(t)
	srv := f.p.TSAServer(t)
	f.signer.n.Store(0)
	signed, info := f.sign(testutil.BlankPDF(), "", &sign.TSA{URL: srv.URL})
	if f.signer.n.Load() != 1 || info.Timestamp == nil {
		t.Fatalf("%d operations, timestamp %v", f.signer.n.Load(), info.Timestamp)
	}
	s := f.validate(signed)[0]
	if s.Status != validate.Valid || s.Timestamp == nil || !s.Timestamp.Trusted || s.ValidationTimeSource != validate.TimeTimestamp {
		t.Fatalf("timestamp: %s %+v %+v", s.Status, s.Timestamp, s.Checks)
	}

	// An unreachable authority is a TSAError, and nothing is signed... the
	// signer has been asked once (the signature exists before its
	// timestamp), never twice.
	srv.Close()
	f.signer.n.Store(0)
	_, _, err := sign.Sign(context.Background(), bytes.NewReader(testutil.BlankPDF()), int64(len(testutil.BlankPDF())),
		sign.Request{Identity: f.identity(), Page: 1, Rect: [4]float64{72, 500, 292, 560}, TSA: &sign.TSA{URL: srv.URL, Timeout: time.Second}})
	var tsaErr *sign.TSAError
	if !errors.As(err, &tsaErr) || f.signer.n.Load() != 1 {
		t.Fatalf("unreachable TSA: %v (%d operations)", err, f.signer.n.Load())
	}
}

func TestRefusals(t *testing.T) {
	f := newFixture(t)
	certified := f.p.Sign(t, testutil.BlankPDF(), testutil.SignOptions{Certify: 1, Invisible: true})
	expired := f.p.Leaf(t, "Expired", time.Now().Add(-48*time.Hour), time.Now().Add(-24*time.Hour))
	for name, tc := range map[string]struct {
		doc []byte
		id  sign.Identity
	}{
		"certified, no changes": {certified, f.identity()},
		"expired certificate":   {testutil.BlankPDF(), sign.Identity{Cert: expired, Signer: f.p.Key(expired)}},
	} {
		_, _, err := sign.Sign(context.Background(), bytes.NewReader(tc.doc), int64(len(tc.doc)), sign.Request{Identity: tc.id, Page: 1, Rect: [4]float64{72, 500, 292, 560}})
		var refusal *sign.Refusal
		if !errors.As(err, &refusal) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// appearance returns the first field's appearance content.
func appearance(t *testing.T, signed []byte) string {
	t.Helper()
	fields, _ := pdfsig.Read(bytes.NewReader(signed), int64(len(signed)))
	rc := fields[0].Widget.Key("AP").Key("N").Reader()
	defer rc.Close()
	content, err := io.ReadAll(rc)
	if err != nil {
		t.Fatal(err)
	}
	return string(content)
}

func TestAppearanceText(t *testing.T) {
	f := newFixture(t)
	signed, _ := f.sign(testutil.BlankPDF(), "", nil)
	content := appearance(t, signed)
	// "Iași": ș has no WinAnsi code; it gets the first extra code, named
	// in the font's /Differences.
	for _, want := range []string{"(Test Signer)", "Digitally signed by Test Signer", `Location: Ia\001i`} {
		if !strings.Contains(content, want) {
			t.Errorf("appearance lacks %q:\n%s", want, content)
		}
	}
}

// With the signer's OCSP responder reachable, the validation data added
// after signing makes the signature LTV offline.
// ltvSigner anchors the store at the intermediate, so only the signer's
// certificate needs revocation data, and returns a signer whose OCSP
// responder answers "good".
func (f *fixture) ltvSigner() (sign.Identity, *testutil.Server) {
	f.t.Helper()
	if err := f.store.AddManual(f.p.Intermediate); err != nil {
		f.t.Fatal(err)
	}
	responder := f.p.OCSPServer(f.t, nil, 0)
	leaf := f.p.LeafWith(f.t, "LTV Signer", time.Now().Add(-time.Hour), time.Now().Add(24*time.Hour), testutil.LeafOptions{OCSP: responder.URL})
	return sign.Identity{Cert: leaf, Chain: []*x509.Certificate{f.p.Intermediate, f.p.Root}, Signer: f.p.Key(leaf)}, responder
}

func TestLongTermValidation(t *testing.T) {
	f := newFixture(t)
	id, responder := f.ltvSigner()
	leaf := id.Cert
	doc := testutil.BlankPDF()
	tail, info, err := sign.Sign(context.Background(), bytes.NewReader(doc), int64(len(doc)), sign.Request{Identity: id, Page: 1, Rect: [4]float64{72, 500, 292, 560}})
	if err != nil {
		t.Fatal(err)
	}
	signed := append(bytes.Clone(doc), tail...)
	ev := sign.CollectEvidence(context.Background(), f.store, &revocation.Fetcher{}, leaf, id.Chain, info.TSAChain)
	if len(ev.Missing) != 0 || len(ev.OCSPs) != 1 {
		t.Fatalf("evidence: missing %v, %d OCSP", ev.Missing, len(ev.OCSPs))
	}
	dss, err := sign.AppendDSS(bytes.NewReader(signed), int64(len(signed)), sign.VRIEntry{Contents: info.Contents, Evidence: ev})
	if err != nil {
		t.Fatal(err)
	}
	final := append(signed, dss...)

	responder.Close() // validated offline: no fetcher
	s := f.validate(final)[0]
	if s.Status != validate.Valid || !s.LTV {
		t.Fatalf("status %s, LTV %v: %+v", s.Status, s.LTV, s.Checks)
	}
	if r := s.Chain[len(s.Chain)-1].Revocation; r == nil || r.Status != revocation.Good || r.Evidence.Source != revocation.SourceDSS {
		t.Fatalf("leaf revocation: %+v", r)
	}
	if len(s.Changes) != 1 || s.Changes[0].Kind != changes.DSS || !s.Changes[0].Allowed {
		t.Fatalf("changes: %+v", s.Changes)
	}
	dssDict := readDSS(t, final)
	if len(dssDict.VRI) != 1 || dssDict.VRI[0] != fmt.Sprintf("%X", sha1.Sum(info.Contents)) {
		t.Fatalf("VRI: %v", dssDict.VRI)
	}

	// A second signature's data joins the same store.
	again, info2 := f.sign(final, "", nil)
	ev2 := sign.Evidence{OCSPs: ev.OCSPs}
	dss2, err := sign.AppendDSS(bytes.NewReader(again), int64(len(again)), sign.VRIEntry{Contents: info2.Contents, Evidence: ev2})
	if err != nil {
		t.Fatal(err)
	}
	both := append(again, dss2...)
	merged := readDSS(t, both)
	if len(merged.OCSPs) != 2 || len(merged.VRI) != 2 {
		t.Fatalf("merged DSS: %d OCSP, VRI %v", len(merged.OCSPs), merged.VRI)
	}
}

// What cannot be covered is reported, not silently dropped.
func TestEvidenceMissing(t *testing.T) {
	f := newFixture(t)
	// Anchored at the root: the intermediate has no OCSP or CRL location.
	ev := sign.CollectEvidence(context.Background(), f.store, &revocation.Fetcher{}, f.p.Signer, []*x509.Certificate{f.p.Intermediate}, nil)
	if len(ev.Missing) != 2 {
		t.Fatalf("missing: %v", ev.Missing)
	}
	untrusted, _ := trust.Open(t.TempDir())
	if ev := sign.CollectEvidence(context.Background(), untrusted, &revocation.Fetcher{}, f.p.Signer, nil, nil); len(ev.Missing) != 1 || !strings.Contains(ev.Missing[0], "not trusted") {
		t.Fatalf("untrusted: %v", ev.Missing)
	}
}

func readDSS(t *testing.T, doc []byte) pdfsig.DSS {
	t.Helper()
	rdr, err := pdf.NewReader(bytes.NewReader(doc), int64(len(doc)))
	if err != nil {
		t.Fatal(err)
	}
	return pdfsig.ReadDSS(rdr)
}

// A handwritten signature is drawn in place of the name, and the signature
// stays valid.
func TestDrawnSignature(t *testing.T) {
	f := newFixture(t)
	drawing := &pdfwrite.Drawing{Width: 500, Height: 200, Strokes: [][][2]float64{{{50, 150}, {120, 40}, {200, 160}, {300, 60}}, {{350, 100}}}}
	signed, _ := f.signWith(testutil.BlankPDF(), func(r *sign.Request) { r.Drawing = drawing })
	s := appearance(t, signed)
	if !strings.Contains(s, " c ") || strings.Contains(s, "(Test Signer) Tj") || !strings.Contains(s, "Digitally signed by Test Signer") {
		t.Fatalf("appearance:\n%s", s)
	}
	if sigs := f.validate(signed); sigs[0].Status != validate.Valid {
		t.Fatalf("status %s", sigs[0].Status)
	}
}

// On a rotated page the appearance is laid out as the reader sees it and
// turned back by its /Matrix; the widget says so in /MK /R.
func TestRotatedPage(t *testing.T) {
	f := newFixture(t)
	for _, deg := range []int{90, 180, 270} {
		signed, _ := f.signWith(testutil.RotatedPDF(deg), func(r *sign.Request) { r.Rect = [4]float64{400, 300, 460, 520} }) // 60 × 220
		fields, _ := pdfsig.Read(bytes.NewReader(signed), int64(len(signed)))
		w := fields[0].Widget
		n := w.Key("AP").Key("N")
		bbox := []float64{n.Key("BBox").Index(2).Float64(), n.Key("BBox").Index(3).Float64()}
		wantBox := []float64{60, 220}
		if deg != 180 {
			wantBox = []float64{220, 60}
		}
		if bbox[0] != wantBox[0] || bbox[1] != wantBox[1] || n.Key("Matrix").Len() != 6 || w.Key("MK").Key("R").Int64() != int64(deg) {
			t.Errorf("%d°: bbox %v, matrix %v, MK %v", deg, bbox, n.Key("Matrix"), w.Key("MK"))
		}
		if sigs := f.validate(signed); sigs[0].Status != validate.Valid {
			t.Errorf("%d°: status %s", deg, sigs[0].Status)
		}
	}
	// An unrotated page has neither.
	signed, _ := f.sign(testutil.BlankPDF(), "", nil)
	fields, _ := pdfsig.Read(bytes.NewReader(signed), int64(len(signed)))
	if fields[0].Widget.Key("AP").Key("N").Key("Matrix").Kind() != pdf.Null || fields[0].Widget.Key("MK").Kind() != pdf.Null {
		t.Error("unrotated page got a matrix or /MK")
	}
}

// Boxes added with a signature are covered by it; a second signer fills one
// and the first signature only sees an allowed change.
func TestBoxesForOtherSigners(t *testing.T) {
	f := newFixture(t)
	boxes := []sign.Box{{Page: 1, Rect: [4]float64{72, 300, 292, 360}}, {Page: 1, Rect: [4]float64{320, 300, 540, 360}, Name: "Director"}}
	signed, info := f.signWith(testutil.BlankPDF(), func(r *sign.Request) { r.Boxes = boxes })
	if info.Field != "Signature1" {
		t.Fatalf("signed %q", info.Field)
	}
	all, err := pdfsig.Read(bytes.NewReader(signed), int64(len(signed)))
	nSigned, empty := pdfsig.Summary(all)
	if err != nil || nSigned != 1 || len(empty) != 2 || empty[0].Name != "Signature2" || empty[1].Name != "Director" {
		t.Fatalf("summary: %d signed, empty %+v, %v", nSigned, empty, err)
	}
	if sigs := f.validate(signed); sigs[0].Status != validate.Valid || check(sigs[0], "changes").State != "" {
		t.Fatalf("first: %s, changes %+v", sigs[0].Status, check(sigs[0], "changes"))
	}

	twice, _ := f.sign(signed, "Director", nil)
	sigs := f.validate(twice)
	if len(sigs) != 2 || sigs[0].Status != validate.Valid || sigs[1].Status != validate.Valid || check(sigs[0], "changes").State == validate.Warn {
		t.Fatalf("after the second signer: %+v", sigs)
	}

	// A name already in the document is refused.
	_, _, err = sign.Sign(context.Background(), bytes.NewReader(signed), int64(len(signed)), sign.Request{Identity: f.identity(), Page: 1, Rect: [4]float64{72, 100, 292, 160}, Boxes: []sign.Box{{Page: 1, Rect: [4]float64{1, 1, 50, 50}, Name: "Director"}}})
	var refusal *sign.Refusal
	if !errors.As(err, &refusal) {
		t.Fatalf("duplicate name: %v", err)
	}
}

// Boxes alone, on an unsigned document, then signed by someone.
func TestPrepareFields(t *testing.T) {
	f := newFixture(t)
	doc := testutil.BlankPDF()
	tail, names, err := sign.PrepareFields(bytes.NewReader(doc), int64(len(doc)), []sign.Box{{Page: 1, Rect: [4]float64{72, 300, 292, 360}}, {Page: 1, Rect: [4]float64{320, 300, 540, 360}}})
	if err != nil || len(names) != 2 || names[0] != "Signature1" || names[1] != "Signature2" {
		t.Fatalf("prepare: %v %v", names, err)
	}
	prepared := append(bytes.Clone(doc), tail...)
	all, _ := pdfsig.Read(bytes.NewReader(prepared), int64(len(prepared)))
	if _, empty := pdfsig.Summary(all); len(empty) != 2 {
		t.Fatalf("empty fields: %+v", empty)
	}
	if !strings.Contains(appearance(t, prepared), "(Sign here)") {
		t.Fatal("no box appearance")
	}
	signed, _ := f.sign(prepared, "Signature2", nil)
	if sigs := f.validate(signed); len(sigs) != 1 || sigs[0].Status != validate.Valid {
		t.Fatalf("signed box: %+v", sigs)
	}
}

// A certification with a box for a second signer: the second signer fills
// the box, which the certification allows.
func TestCertify(t *testing.T) {
	f := newFixture(t)
	certified, _ := f.signWith(testutil.BlankPDF(), func(r *sign.Request) {
		r.Certify = 2
		r.Boxes = []sign.Box{{Page: 1, Rect: [4]float64{320, 300, 540, 360}, Name: "Second"}}
	})
	fields, _ := pdfsig.Read(bytes.NewReader(certified), int64(len(certified)))
	if fields[0].MDP != 2 {
		t.Fatalf("MDP %d", fields[0].MDP)
	}
	rdr, _ := pdf.NewReader(bytes.NewReader(certified), int64(len(certified)))
	if rdr.Trailer().Key("Root").Key("Perms").Key("DocMDP").Kind() != pdf.Dict {
		t.Fatal("no /Perms /DocMDP in the catalog")
	}
	if sigs := f.validate(certified); sigs[0].Status != validate.Valid {
		t.Fatalf("certified: %s", sigs[0].Status)
	}

	both, _ := f.sign(certified, "Second", nil)
	sigs := f.validate(both)
	if len(sigs) != 2 || sigs[0].Status != validate.Valid || sigs[1].Status != validate.Valid || check(sigs[0], "changes").State == validate.Warn || check(sigs[0], "changes").State == validate.Fail {
		t.Fatalf("after the second signer: %+v", sigs)
	}
	// An annotation is not allowed under P=2.
	if s := f.validate(testutil.AddAnnotation(t, both)); s[0].Status != validate.Invalid {
		t.Fatalf("annotation after certification: %s", s[0].Status)
	}
	// Boxes cannot be added to a certified document afterwards.
	var refusal *sign.Refusal
	if _, _, err := sign.PrepareFields(bytes.NewReader(certified), int64(len(certified)), []sign.Box{{Page: 1, Rect: [4]float64{1, 1, 90, 40}}}); !errors.As(err, &refusal) {
		t.Fatalf("boxes after certification: %v", err)
	}
}

func TestCertifyRefusals(t *testing.T) {
	f := newFixture(t)
	var refusal *sign.Refusal
	locked, _ := f.signWith(testutil.BlankPDF(), func(r *sign.Request) { r.Certify = 1 })
	if _, _, err := sign.Sign(context.Background(), bytes.NewReader(locked), int64(len(locked)), sign.Request{Identity: f.identity(), Page: 1, Rect: [4]float64{72, 100, 292, 160}}); !errors.As(err, &refusal) {
		t.Fatalf("signing a P=1 document: %v", err)
	}
	signed, _ := f.sign(testutil.BlankPDF(), "", nil)
	if _, _, err := sign.Sign(context.Background(), bytes.NewReader(signed), int64(len(signed)), sign.Request{Identity: f.identity(), Page: 1, Rect: [4]float64{72, 100, 292, 160}, Certify: 2}); !errors.As(err, &refusal) {
		t.Fatalf("certifying a signed document: %v", err)
	}
	certified, _ := f.signWith(testutil.BlankPDF(), func(r *sign.Request) { r.Certify = 2 })
	box := []sign.Box{{Page: 1, Rect: [4]float64{72, 300, 292, 360}}}
	if _, _, err := sign.Sign(context.Background(), bytes.NewReader(certified), int64(len(certified)), sign.Request{Identity: f.identity(), Page: 1, Rect: [4]float64{72, 100, 292, 160}, Boxes: box}); !errors.As(err, &refusal) {
		t.Fatalf("adding boxes to a certified document while signing: %v", err)
	}
	if _, _, err := sign.Sign(context.Background(), bytes.NewReader(certified), int64(len(certified)), sign.Request{Identity: f.identity(), Page: 1, Rect: [4]float64{72, 100, 292, 160}}); !errors.As(err, &refusal) {
		t.Fatalf("a new signature field on a certified document: %v", err)
	}
}

// signEmbedded signs a blank document through SignLTV as edit says,
// expecting the validation data inside the signature and no DSS, and
// validates it offline: valid and LTV from the CMS.
func (f *fixture) signEmbedded(edit func(*sign.Request)) ([]byte, sign.Evidence, validate.Signature) {
	f.t.Helper()
	id, responder := f.ltvSigner()
	doc := testutil.BlankPDF()
	req := sign.Request{Identity: id, Page: 1, Rect: [4]float64{72, 500, 292, 560}}
	edit(&req)
	tail, dss, _, ev, err := sign.SignLTV(context.Background(), f.store, &revocation.Fetcher{}, bytes.NewReader(doc), int64(len(doc)), req, func(string) {})
	if err != nil {
		f.t.Fatal(err)
	}
	if dss != nil || len(ev.Missing) != 0 || len(ev.OCSPs) != 1 {
		f.t.Fatalf("DSS %d bytes, missing %v, %d OCSP", len(dss), ev.Missing, len(ev.OCSPs))
	}
	signed := append(bytes.Clone(doc), tail...)
	responder.Close() // validated offline
	s := f.validate(signed)[0]
	if s.Status != validate.Valid || !s.LTV {
		f.t.Fatalf("status %s, LTV %v: %+v", s.Status, s.LTV, s.Checks)
	}
	if r := s.Chain[len(s.Chain)-1].Revocation; r == nil || r.Status != revocation.Good || r.Evidence.Source != revocation.SourceCMS {
		f.t.Fatalf("leaf revocation: %+v", r)
	}
	return signed, ev, s
}

// A certification with no changes allowed carries its validation data in
// the signature: no update may follow it.
func TestCertifyNoChangesLTV(t *testing.T) {
	f := newFixture(t)
	signed, ev, s := f.signEmbedded(func(r *sign.Request) { r.Certify = 1 })
	if len(s.Changes) != 0 {
		t.Fatalf("changes %+v", s.Changes)
	}
	// A DSS added afterwards breaks the certification, as in Acrobat.
	fields, _ := pdfsig.Read(bytes.NewReader(signed), int64(len(signed)))
	later, err := sign.AppendDSS(bytes.NewReader(signed), int64(len(signed)), sign.VRIEntry{Contents: []byte(fields[0].Value.Key("Contents").RawString()), Evidence: ev})
	if err != nil {
		t.Fatal(err)
	}
	if s := f.validate(append(signed, later...))[0]; s.Status != validate.Invalid {
		t.Fatalf("DSS after a P=1 certification: %s", s.Status)
	}
}

// Asked to, an approval signature carries its validation data inside it
// too (as Acrobat does), with no DSS update; the document stays open to
// later signatures and validation data.
func TestValidationDataInSignature(t *testing.T) {
	f := newFixture(t)
	signed, _, _ := f.signEmbedded(func(r *sign.Request) { r.RevocationInSignature = true })
	if s := f.validate(testutil.AddDSS(t, signed, [][]byte{{1}}, nil, nil))[0]; s.Status != validate.Valid {
		t.Fatalf("DSS after it: %s", s.Status)
	}
}

// "Lock document after signing" works for any signature, the last of
// several included: nothing may follow it, not even validation data.
func TestLock(t *testing.T) {
	f := newFixture(t)
	first, _ := f.sign(testutil.BlankPDF(), "", nil)
	locked, _ := f.signWith(first, func(r *sign.Request) {
		r.Rect, r.Lock = [4]float64{72, 300, 292, 360}, true
	})
	fields, _ := pdfsig.Read(bytes.NewReader(locked), int64(len(locked)))
	if l := fields[1].Lock; l == nil || l.Action != "All" || l.P != 1 || fields[1].Dict.Key("Lock").Key("P").Int64() != 1 {
		t.Fatalf("lock: %+v", fields[1].Lock)
	}
	if sigs := f.validate(locked); sigs[0].Status != validate.Valid || sigs[1].Status != validate.Valid {
		t.Fatalf("locked: %s, %s", sigs[0].Status, sigs[1].Status)
	}
	var refusal *sign.Refusal
	if _, _, err := sign.Sign(context.Background(), bytes.NewReader(locked), int64(len(locked)), sign.Request{Identity: f.identity(), Page: 1, Rect: [4]float64{72, 100, 292, 160}}); !errors.As(err, &refusal) {
		t.Fatalf("signing a locked document: %v", err)
	}
	if s := f.validate(testutil.AddAnnotation(t, locked)); s[1].Status != validate.Invalid {
		t.Fatalf("annotation after the lock: %s", s[1].Status)
	}
	if s := f.validate(testutil.AddDSS(t, locked, [][]byte{{1}}, nil, nil)); s[1].Status != validate.Invalid {
		t.Fatalf("DSS after the lock: %s", s[1].Status)
	}

	// With validation data, it goes in the signature.
	id, _ := f.ltvSigner()
	doc := testutil.BlankPDF()
	req := sign.Request{Identity: id, Page: 1, Rect: [4]float64{72, 500, 292, 560}, Certify: 2, Lock: true}
	_, dss, _, ev, err := sign.SignLTV(context.Background(), f.store, &revocation.Fetcher{}, bytes.NewReader(doc), int64(len(doc)), req, func(string) {})
	if err != nil || dss != nil || len(ev.OCSPs) != 1 {
		t.Fatalf("locked certification with LTV: err %v, DSS %d bytes, %d OCSP", err, len(dss), len(ev.OCSPs))
	}
}

// Validation data for signatures already in the document, whoever made
// them, goes in one update with an entry per signature.
func TestAddValidationData(t *testing.T) {
	f := newFixture(t)
	id, responder := f.ltvSigner()
	doc := testutil.BlankPDF()
	withID := func(rect [4]float64) func(*sign.Request) {
		return func(r *sign.Request) { r.Identity, r.Rect = id, rect }
	}
	one, _ := f.signWith(doc, withID([4]float64{72, 500, 292, 560}))
	two, _ := f.signWith(one, withID([4]float64{72, 300, 292, 360}))
	if s := f.validate(two); s[0].LTV || s[1].LTV {
		t.Fatal("LTV before adding validation data")
	}

	fetcher := &revocation.Fetcher{}
	update, found, err := sign.AddValidationData(context.Background(), f.store, fetcher, bytes.NewReader(two), int64(len(two)))
	if err != nil || update == nil || len(found) != 2 || len(found[0].Missing)+len(found[1].Missing) != 0 {
		t.Fatalf("err %v, update %d bytes, found %+v", err, len(update), found)
	}
	final := append(bytes.Clone(two), update...)
	responder.Close() // validated offline
	for _, s := range f.validate(final) {
		if s.Status != validate.Valid || !s.LTV {
			t.Fatalf("%s: status %s, LTV %v: %+v", s.FieldName, s.Status, s.LTV, s.Checks)
		}
	}
	if dss := readDSS(t, final); len(dss.VRI) != 2 || len(dss.OCSPs) != 1 {
		t.Fatalf("DSS: %d VRI, %d OCSP (shared answers are stored once)", len(dss.VRI), len(dss.OCSPs))
	}

	// What cannot be covered is reported per signature.
	plain, _ := f.sign(testutil.BlankPDF(), "", nil)
	if _, found, err := sign.AddValidationData(context.Background(), f.store, fetcher, bytes.NewReader(plain), int64(len(plain))); err != nil || len(found) != 1 || len(found[0].Missing) == 0 {
		t.Fatalf("uncoverable: err %v, %+v", err, found)
	}
	// Nothing may follow a lock.
	locked, _ := f.signWith(testutil.BlankPDF(), func(r *sign.Request) { r.Lock = true })
	var refusal *sign.Refusal
	if _, _, err := sign.AddValidationData(context.Background(), f.store, fetcher, bytes.NewReader(locked), int64(len(locked))); !errors.As(err, &refusal) {
		t.Fatalf("locked document: %v", err)
	}
}

// Certificate authorities and certificates for other purposes are not
// signing identities.
func TestForDocuments(t *testing.T) {
	f := newFixture(t)
	if !sign.ForDocuments(f.p.Signer) {
		t.Error("a signer's certificate")
	}
	if sign.ForDocuments(f.p.Root) || sign.ForDocuments(f.p.Intermediate) {
		t.Error("a certificate authority's certificate")
	}
	tls := *f.p.Signer
	tls.KeyUsage, tls.ExtKeyUsage = x509.KeyUsageKeyEncipherment, []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}
	if sign.ForDocuments(&tls) {
		t.Error("a TLS server certificate")
	}
	// As Acrobat: code signing certificates sign documents, client
	// authentication ones (VPN, device management) do not.
	code, client := *f.p.Signer, *f.p.Signer
	code.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageCodeSigning}
	client.KeyUsage, client.ExtKeyUsage = 0, []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}
	if !sign.ForDocuments(&code) || sign.ForDocuments(&client) {
		t.Errorf("code signing %v, client authentication %v", sign.ForDocuments(&code), sign.ForDocuments(&client))
	}
}
