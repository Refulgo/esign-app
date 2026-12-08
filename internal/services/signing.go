package services

import (
	"bytes"
	"context"
	"errors"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/Refulgo/esign-app/internal/annots"
	"github.com/Refulgo/esign-app/internal/appstate"
	"github.com/Refulgo/esign-app/internal/docs"
	"github.com/Refulgo/esign-app/internal/eutl"
	"github.com/Refulgo/esign-app/internal/forms"
	"github.com/Refulgo/esign-app/internal/fsutil"
	"github.com/Refulgo/esign-app/internal/history"
	"github.com/Refulgo/esign-app/internal/pages"
	"github.com/Refulgo/esign-app/internal/pdfsig"
	"github.com/Refulgo/esign-app/internal/revocation"
	"github.com/Refulgo/esign-app/internal/sign"
	"github.com/Refulgo/esign-app/internal/sign/keychain"
	"github.com/Refulgo/esign-app/internal/sign/p12"
	"github.com/Refulgo/esign-app/internal/trust"
	"github.com/wailsapp/wails/v3/pkg/application"
)

const EventSigningProgress = "signing:progress"

// SigningProgress is the step a signature is at: signing (the key, and the
// timestamp), validation-data, saving.
type SigningProgress struct {
	Step string `json:"step"`
	// Index (1-based) and Total place the document when signing several.
	Index int `json:"index,omitempty"`
	Total int `json:"total,omitempty"`
}

func init() {
	application.RegisterEvent[SigningProgress](EventSigningProgress)
}

// SigningService lists signing identities and signs documents.
type SigningService struct {
	Docs      *docs.Registry
	Trust     *trust.Store
	State     *appstate.Store
	Fetcher   *revocation.Fetcher
	Documents *DocumentService
	// History records what was signed (nil: nothing is recorded).
	History *history.Store

	mu     sync.Mutex  // one signature (or batch) at a time
	cancel atomic.Bool // set by CancelBatch
}

// IdentityInfo describes an identity for the signing dialog.
type IdentityInfo struct {
	ID      string     `json:"id"`
	Source  string     `json:"source"` // token | keychain | p12
	Label   string     `json:"label"`
	Name    string     `json:"name"` // empty for a .p12 not yet opened
	Issuer  string     `json:"issuer"`
	ValidTo *time.Time `json:"validTo,omitempty"`
	// Qualified is the eIDAS level the signature would have (qes, qeseal,
	// qc), judged against the EU trusted lists now.
	Qualified   string `json:"qualified"`
	NeedsSecret bool   `json:"needsSecret"`
	// Problem says why the identity cannot sign; Warning is to be read
	// before signing.
	Problem string `json:"problem,omitempty"`
	Warning string `json:"warning,omitempty"`
}

// IdentityList is the identities of every source, with the sources that
// could not be read.
type IdentityList struct {
	Identities []IdentityInfo `json:"identities"`
	Warnings   []string       `json:"warnings,omitempty"`
}

// ListIdentities returns the identities of every source: tokens and the
// keychain, and the .p12 files added. A source that fails is reported in
// Warnings and does not hide the others.
func (s *SigningService) ListIdentities() IdentityList {
	st := s.State.Settings()
	kc, kcErr := keychain.List()
	// The Keychain holds identities for other purposes (VPN, device
	// management, TLS inspection); only document-signing ones are offered.
	// Identity files the user added stay listed, with why they cannot sign.
	cands := slices.DeleteFunc(kc, func(c sign.Candidate) bool { return c.Cert != nil && !sign.ForDocuments(c.Cert) })
	for _, path := range st.P12Files {
		cands = append(cands, p12.Candidate(path))
	}
	out := IdentityList{Identities: s.describeAll(cands)}
	if kcErr != nil {
		out.Warnings = append(out.Warnings, "Tokens and the Keychain could not be read: "+kcErr.Error()+".")
	}
	return out
}

func (s *SigningService) describeAll(cands []sign.Candidate) []IdentityInfo {
	out := make([]IdentityInfo, len(cands))
	for i, c := range cands {
		out[i] = s.describe(c)
	}
	return out
}

func (s *SigningService) describe(c sign.Candidate) IdentityInfo {
	info := IdentityInfo{ID: c.ID, Source: c.Source, Label: c.Label, NeedsSecret: c.NeedsSecret, Problem: c.Problem, Warning: c.Warning}
	if c.Cert == nil {
		return info
	}
	now := time.Now()
	info.Name, info.Issuer = eutl.DisplayName(c.Cert), c.Cert.Issuer.CommonName
	to := c.Cert.NotAfter
	info.ValidTo = &to
	if r := sign.Usable(c.Cert, now); r != nil {
		info.Problem = r.Reason
	}
	info.Qualified = sign.Qualification(c.Cert, s.Trust, now)
	return info
}

// ImportP12 adds a .p12/.pfx file the user picks to the identities (its
// path only) and returns it; nil when the user cancels.
func (s *SigningService) ImportP12() (*IdentityInfo, error) {
	path, err := application.Get().Dialog.OpenFileWithOptions(&application.OpenFileDialogOptions{
		CanChooseFiles: true,
		Title:          "Add a Signing Identity File",
		Filters:        []application.FileFilter{{DisplayName: "Identity files", Pattern: "*.p12;*.pfx"}},
	}).PromptForSingleSelection()
	if err != nil || path == "" {
		return nil, err
	}
	st := s.State.Settings()
	if !slices.Contains(st.P12Files, path) {
		st.P12Files = append(slices.Clone(st.P12Files), path)
	}
	if err := s.State.SetSettings(st); err != nil {
		return nil, err
	}
	info := s.describe(p12.Candidate(path))
	return &info, nil
}

// ForgetIdentity removes an added .p12 file from the identities (the file
// itself is left alone).
func (s *SigningService) ForgetIdentity(id string) error {
	st := s.State.Settings()
	st.P12Files = slices.DeleteFunc(slices.Clone(st.P12Files), func(p string) bool { return p12.ID(p) == id })
	return s.State.SetSettings(st)
}

// SetTSAPassword stores the timestamp server password of username in the
// keychain, and makes username the one in Settings: the dialog's own update
// of the name may not have been saved yet.
func (s *SigningService) SetTSAPassword(username, password string) error {
	if st := s.State.Settings(); st.TSAUsername != username {
		st.TSAUsername = username
		if err := s.State.SetSettings(st); err != nil {
			return err
		}
	}
	return keychain.SetTSAPassword(username, password)
}

// HasTSAPassword reports whether a timestamp server password is stored.
func (s *SigningService) HasTSAPassword() bool {
	pw, err := keychain.TSAPassword(s.State.Settings().TSAUsername)
	return err == nil && pw != ""
}

// ChooseOutput asks where to save the signed copy of a document, next to it
// as "<name>.signed.pdf" by default. "" means the user cancelled.
func (s *SigningService) ChooseOutput(docID string) (string, error) {
	return chooseCopy(s.Docs, docID, "Save Signed Document", func(name string) string { return copyName(name, "signed", ".pdf") })
}

// ChooseLTVOutput asks where to save the copy with validation data, next
// to the document as "<name>.ltv.pdf" by default. "" means cancelled.
func (s *SigningService) ChooseLTVOutput(docID string) (string, error) {
	return chooseCopy(s.Docs, docID, "Save Document with Validation Data", func(name string) string { return copyName(name, "ltv", ".pdf") })
}

// chooseCopy asks where to write a new copy of the open document docID:
// never over it or another open one.
func chooseCopy(reg *docs.Registry, docID, title string, name func(string) string) (string, error) {
	m, ok := reg.Get(docID)
	if !ok {
		return "", errNotOpen
	}
	path, err := saveDialog(title, filepath.Dir(m.Path), name(m.Name), "PDF documents", "*.pdf")
	if err != nil || path == "" {
		return "", err
	}
	if err := checkOut(reg, path, m.Path); err != nil {
		return "", err
	}
	return path, nil
}

var (
	errOverOriginal = &sign.Refusal{Reason: "Choose another file: the new copy never replaces the original."}
	errOverOpen     = &sign.Refusal{Reason: "Choose another file: that one is open in a tab. Close it first to replace it."}
)

// checkOut refuses to write a new file over the files it is made from or
// over another open document, whose tab would go on showing the old file.
func checkOut(reg *docs.Registry, out string, originals ...string) error {
	if out == "" {
		return errOverOriginal
	}
	for _, p := range originals {
		if fsutil.SameFile(out, p) {
			return errOverOriginal
		}
	}
	if _, open := reg.Find(out); open {
		return errOverOpen
	}
	return nil
}

// SignRequest is what the signing dialog asks for.
type SignRequest struct {
	DocID      string `json:"docId"`
	IdentityID string `json:"identityId"`
	// Field is an empty signature field to sign; otherwise a new one on
	// Page at Rect (PDF user space).
	Field     string     `json:"field"`
	Page      int        `json:"page"`
	Rect      [4]float64 `json:"rect"`
	Reason    string     `json:"reason"`
	Location  string     `json:"location"`
	Contact   string     `json:"contact"`
	Timestamp bool       `json:"timestamp"`
	// Drawing shows the saved handwritten signature in the appearance, at
	// DrawingScale of its room (remembered for the next signature).
	Drawing      bool    `json:"drawing"`
	DrawingScale float64 `json:"drawingScale"`
	// Initials puts the signer's initials (handwritten when saved, else
	// typed from the certificate) on every other page, in InitialsCorner
	// (sign.Placement's corners).
	Initials       bool   `json:"initials"`
	InitialsCorner string `json:"initialsCorner"`
	// InitialsBoxes are initials boxes drawn by hand (one per page), used
	// on their pages instead of the corner.
	InitialsBoxes []pdfsig.PageRect `json:"initialsBoxes"`
	// EmbedValidationData adds revocation data (long-term validation).
	EmbedValidationData bool `json:"embedValidationData"`
	// ValidationDataInSignature puts it inside the signature (as Acrobat
	// does) instead of a DSS update after it; always so when nothing may
	// follow the signature (a lock, an XFA form).
	ValidationDataInSignature bool   `json:"validationDataInSignature"`
	OutPath                   string `json:"outPath"`
	// Boxes are empty signature fields for other signers, covered by this
	// signature.
	Boxes []sign.Box `json:"boxes"`
	// Certify (1–3) makes a certification signature with that DocMDP
	// permission; 0 an approval signature.
	Certify int `json:"certify"`
	// Lock locks the document after this signature (any type): nothing may
	// change afterwards, other signatures included.
	Lock bool `json:"lock"`
	// LockFilled locks the form fields filled in so far (FieldMDP
	// Include), so the next signers cannot change them.
	LockFilled bool `json:"lockFilled"`
}

// SignResult reports a signature: the signed copy (opened in a tab), or why
// there is none. Expected failures come here rather than as errors, so the
// dialog can explain them.
type SignResult struct {
	Doc     *docs.Meta `json:"doc,omitempty"`
	LTV     bool       `json:"ltv"`
	Missing []string   `json:"missing"` // what kept the signature from LTV
	Error   *SignError `json:"error,omitempty"`
	// NotRecorded: the signing history is kept but could not record this
	// signature (Settings › Signing history says why).
	NotRecorded bool `json:"notRecorded,omitempty"`
}

// SignError is a failure the dialog explains. Codes: cancelled,
// wrong-secret, pin-locked, token-missing, tsa, refused, failed.
type SignError struct {
	Code     string `json:"code"`
	Message  string `json:"message"`
	CountLow bool   `json:"countLow,omitempty"`
}

// Sign signs the document with the identity (secret is the .p12 password;
// macOS asks for Keychain and token PINs itself), saves the copy
// to OutPath and opens it.
func (s *SigningService) Sign(req SignRequest, secret string) SignResult {
	s.mu.Lock()
	defer s.mu.Unlock()
	res, err := s.sign(req, secret)
	if err != nil {
		res.Error = signError(err)
	}
	res.NotRecorded = err == nil && s.notRecorded()
	logSigning("sign", req.OutPath, res.Error, err)
	return res
}

// logSigning records a signing outcome: the step, the file's name and the
// error code. Never the secret, the signer's name or the document's content.
func logSigning(what, out string, e *SignError, err error) {
	switch {
	case e == nil:
		slog.Info(what, "file", filepath.Base(out))
	case e.Code == "failed":
		// An unexpected failure: its error says what went wrong.
		slog.Error(what, "file", filepath.Base(out), "code", e.Code, "err", err)
	default:
		slog.Warn(what, "file", filepath.Base(out), "code", e.Code)
	}
}

func (s *SigningService) sign(req SignRequest, secret string) (SignResult, error) {
	var res SignResult
	f, size, err := source(s.Docs, req.DocID, req.OutPath)
	if err != nil {
		return res, err
	}
	defer f.Close()

	id, done, err := s.openIdentity(req.IdentityID, secret)
	if err != nil {
		return res, err
	}
	defer done()
	sreq, err := s.baseRequest(id, req.options())
	if err != nil {
		return res, err
	}
	sreq.Field, sreq.Page, sreq.Rect = req.Field, req.Page, req.Rect
	sreq.Boxes, sreq.Certify, sreq.Lock = req.Boxes, req.Certify, req.Lock
	if req.LockFilled && !req.Lock {
		if sreq.LockFields, err = forms.Filled(f, size); err != nil {
			return res, err
		}
	}
	sreq.RevocationInSignature = req.ValidationDataInSignature
	rec := s.historyEntry(history.ActionSign, req.IdentityID, id)
	if rec != nil {
		rec.Document = docName(s.Docs, req.DocID)
	}
	if res.LTV, res.Missing, err = s.signFile(f, size, sreq, req.EmbedValidationData, req.OutPath, rec, s.progress); err != nil {
		return res, err
	}
	s.rememberPrefs(req.options())
	res.Doc, err = s.Documents.Open(req.OutPath)
	return res, err
}

// signOptions are what signing one document and several share.
type signOptions struct {
	Reason, Location, Contact string
	Timestamp, Drawing        bool
	DrawingScale              float64
	// Initials initials every other page, in InitialsCorner, or in the
	// boxes drawn for them (single documents only).
	Initials       bool
	InitialsCorner string
	InitialsBoxes  []pdfsig.PageRect
}

func (r SignRequest) options() signOptions {
	return signOptions{r.Reason, r.Location, r.Contact, r.Timestamp, r.Drawing, r.DrawingScale, r.Initials, r.InitialsCorner, r.InitialsBoxes}
}

// openIdentity opens the identity's key, embedding the chain the validator
// will build; done releases the key.
func (s *SigningService) openIdentity(idStr, secret string) (sign.Identity, func(), error) {
	id, err := s.open(idStr, secret)
	if err != nil {
		return id, nil, err
	}
	done := func() {}
	if c, ok := id.Signer.(io.Closer); ok {
		done = func() { c.Close() }
	}
	return id.Anchored(s.Trust, time.Now()), done, nil
}

// baseRequest is the part of a signature every document shares: the
// identity, the details, the handwritten signature and the timestamp server.
func (s *SigningService) baseRequest(id sign.Identity, o signOptions) (sign.Request, error) {
	sreq := sign.Request{Identity: id, Reason: o.Reason, Location: o.Location, Contact: o.Contact, InitialsDrawing: s.State.Initials()}
	if o.Drawing {
		if d := s.State.Signature(); d != nil {
			sreq.Drawing, sreq.DrawingScale = d, o.DrawingScale
		}
	}
	if o.Initials {
		// The handwritten initials when there are some, else the
		// certificate holder's in type.
		sreq.Initials = &sign.Initials{Drawing: s.State.Initials(), Corner: o.InitialsCorner, Boxes: o.InitialsBoxes}
	}
	if o.Timestamp {
		tsa, err := s.tsa()
		if err != nil {
			return sreq, err
		}
		sreq.TSA = tsa
	}
	return sreq, nil
}

// tsa is the timestamp server set in Settings, with its Keychain password.
func (s *SigningService) tsa() (*sign.TSA, error) {
	settings := s.State.Settings()
	if settings.TSAURL == "" {
		return nil, &sign.Refusal{Reason: "No timestamp server is set in Settings."}
	}
	pw, _ := keychain.TSAPassword(settings.TSAUsername)
	return &sign.TSA{URL: settings.TSAURL, Username: settings.TSAUsername, Password: pw}, nil
}

// signFile signs the size bytes of src as sreq says, adds validation data
// when embed is set (inside the signature when sreq.RevocationInSignature
// is), and writes the copy to out. It reports whether the signature is LTV
// and, if not, what is missing. rec, when set, is recorded in the history
// once the copy is written, with what the signature turned out to be.
func (s *SigningService) signFile(src io.ReaderAt, size int64, sreq sign.Request, embed bool, out string, rec *history.Entry, progress func(string)) (bool, []string, error) {
	ctx := context.Background()
	var tail, dss []byte
	var info sign.Signed
	var err error
	missing := []string{"validation data was not added"}
	if embed {
		var ev sign.Evidence
		tail, dss, info, ev, err = sign.SignLTV(ctx, s.Trust, s.Fetcher, src, size, sreq, progress)
		missing = ev.Missing
	} else {
		progress("signing")
		tail, info, err = sign.Sign(ctx, src, size, sreq)
	}
	if err != nil {
		return false, nil, err
	}
	progress("saving")
	if err := writeCopy(out, src, size, tail, dss); err != nil {
		return false, nil, err
	}
	ltv := len(missing) == 0
	if rec != nil {
		e := *rec
		e.Output, e.Field, e.Certify, e.Locked = out, info.Field, sreq.Certify, sreq.Lock
		e.Timestamp, e.LTV = info.Timestamp, ltv
		s.addHistory(e)
	}
	return ltv, missing, nil
}

// rememberPrefs keeps the handwritten signature's size and the initials'
// corner for next time.
func (s *SigningService) rememberPrefs(o signOptions) {
	st := s.State.Settings()
	changed := false
	if o.Drawing && o.DrawingScale != st.SignatureScale {
		st.SignatureScale, changed = o.DrawingScale, true
	}
	if o.Initials && o.InitialsCorner != st.InitialsCorner {
		st.InitialsCorner, changed = o.InitialsCorner, true
	}
	if changed {
		s.State.SetSettings(st) // a preference: failing to keep it does not undo the signature
	}
}

// source opens the open document docID, as it is now (with its unsaved
// changes), to write a new copy of it at out, which must be neither the
// document itself nor another open document.
func source(reg *docs.Registry, docID, out string) (*docs.Source, int64, error) {
	m, ok := reg.Get(docID)
	if !ok {
		return nil, 0, errNotOpen
	}
	if err := checkOut(reg, out, m.Path); err != nil {
		return nil, 0, err
	}
	src, err := reg.Current(docID)
	if err != nil {
		return nil, 0, err
	}
	return src, src.Size, nil
}

// openSized opens the file at path and reports its size.
func openSized(path string) (*os.File, int64, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, 0, err
	}
	st, err := f.Stat()
	if err != nil {
		f.Close()
		return nil, 0, err
	}
	return f, st.Size(), nil
}

// writeCopy writes the size bytes of src followed by the updates to out,
// atomically.
func writeCopy(out string, src io.ReaderAt, size int64, updates ...[]byte) error {
	parts := []io.Reader{io.NewSectionReader(src, 0, size)}
	for _, u := range updates {
		parts = append(parts, bytes.NewReader(u))
	}
	return fsutil.WriteAtomicFrom(out, io.MultiReader(parts...), 0o644)
}

// BoxesRequest adds empty signature fields to a document.
type BoxesRequest struct {
	DocID string     `json:"docId"`
	Boxes []sign.Box `json:"boxes"`
}

// AddBoxes adds empty signature fields for others to sign to the document's
// unsaved state, which File › Save writes into its file and Save As into
// another. Failures come back as a SignError.
func (s *SigningService) AddBoxes(req BoxesRequest) *SignError {
	err := retryChanged(func() error { return s.addBoxes(req) })
	var res *SignError
	if err != nil {
		res = signError(err)
	}
	logSigning("add-boxes", docName(s.Docs, req.DocID), res, err)
	return res
}

func (s *SigningService) addBoxes(req BoxesRequest) error {
	data, version, err := s.Docs.BytesAt(req.DocID)
	if err != nil {
		return err
	}
	tail, _, err := sign.PrepareFields(bytes.NewReader(data), int64(len(data)), req.Boxes)
	if err != nil {
		return err
	}
	return s.Documents.editIf(req.DocID, version, slices.Concat(data, tail))
}

// LTVRequest asks for validation data for a document's signatures, and
// optionally a document timestamp after it (PAdES-LTA).
type LTVRequest struct {
	DocID   string `json:"docId"`
	OutPath string `json:"outPath"`
	// Timestamp adds a document timestamp from the server in Settings,
	// with its own validation data.
	Timestamp bool `json:"timestamp"`
}

// LTVResult reports AddValidationData: the copy written (opened in a tab;
// nil when nothing could be added) and what each signature still lacks,
// or why there is no copy.
type LTVResult struct {
	Doc        *docs.Meta         `json:"doc"`
	Signatures []sign.SigEvidence `json:"signatures"`
	// Timestamp is what the document timestamp still lacks, when one was
	// added; TimestampTime is its time.
	Timestamp     *sign.SigEvidence `json:"timestamp"`
	TimestampTime *time.Time        `json:"timestampTime"`
	Error         *SignError        `json:"error"`
	// NotRecorded: as SignResult's.
	NotRecorded bool `json:"notRecorded,omitempty"`
}

// AddValidationData adds revocation data for every signature of the
// document, whoever signed it, and a document timestamp when asked, writes
// the result to req.OutPath (a new copy) and opens it.
func (s *SigningService) AddValidationData(req LTVRequest) LTVResult {
	s.mu.Lock()
	defer s.mu.Unlock()
	var res LTVResult
	err := func() error {
		f, size, err := source(s.Docs, req.DocID, req.OutPath)
		if err != nil {
			return err
		}
		defer f.Close()
		ctx := context.Background()
		var updates [][]byte
		if req.Timestamp {
			tsa, err := s.tsa()
			if err != nil {
				return err
			}
			out, err := sign.ArchiveLTV(ctx, s.Trust, s.Fetcher, f, size, tsa, s.progress)
			res.Signatures = out.Signatures
			if err != nil {
				return err
			}
			res.Timestamp, res.TimestampTime = &out.Timestamp, &out.Time
			updates = out.Updates
		} else {
			s.progress("validation-data")
			update, found, err := sign.AddValidationData(ctx, s.Trust, s.Fetcher, f, size)
			res.Signatures = found
			if err != nil || update == nil {
				return err
			}
			updates = [][]byte{update}
		}
		s.progress("saving")
		if err := writeCopy(req.OutPath, f, size, updates...); err != nil {
			return err
		}
		s.recordValidationData(docName(s.Docs, req.DocID), req.OutPath, res)
		res.Doc, err = s.Documents.Open(req.OutPath)
		return err
	}()
	if err != nil {
		res.Error = signError(err)
	}
	what := "add-validation-data"
	if req.Timestamp {
		what = "add-document-timestamp"
	}
	logSigning(what, req.OutPath, res.Error, err)
	res.NotRecorded = res.Doc != nil && s.notRecorded()
	return res
}

// open opens the identity's key from its source.
func (s *SigningService) open(id, secret string) (sign.Identity, error) {
	switch identitySource(id) {
	case sign.SourceKeychain:
		return keychain.Open(id)
	case sign.SourceP12:
		return p12.Open(strings.TrimPrefix(id, "p12:"), secret)
	}
	return sign.Identity{}, errors.New("unknown identity")
}

// identitySource is the source an identity ID names by its prefix:
// sign.SourceKeychain (tokens included) or SourceP12; "" for
// none. Never the identity file's path.
func identitySource(id string) string {
	src, _, _ := strings.Cut(id, ":")
	switch src {
	case sign.SourceKeychain, sign.SourceP12:
		return src
	}
	return ""
}

func (s *SigningService) progress(step string) { s.emit(SigningProgress{Step: step}) }

func (s *SigningService) emit(p SigningProgress) {
	if app := application.Get(); app != nil {
		app.Event.Emit(EventSigningProgress, p)
	}
}

func signError(err error) *SignError {
	var pin *sign.PINError
	var refusal *sign.Refusal
	var annotRefusal *annots.Refusal
	var pagesRefusal *pages.Refusal
	var formsRefusal *forms.Refusal
	var tsa *sign.TSAError
	switch {
	case errors.Is(err, sign.ErrCancelled):
		return &SignError{Code: "cancelled", Message: "Signing was cancelled."}
	case errors.Is(err, context.Canceled):
		return &SignError{Code: "cancelled", Message: "Cancelled."}
	case errors.Is(err, sign.ErrWrongPassword):
		return &SignError{Code: "wrong-secret", Message: "The password is not correct."}
	case errors.As(err, &pin) && pin.Wrong:
		return &SignError{Code: "wrong-secret", Message: "The PIN is not correct.", CountLow: pin.CountLow}
	case errors.As(err, &pin):
		return &SignError{Code: "pin-locked", Message: capitalize(pin.Error()) + "."}
	case errors.Is(err, sign.ErrTokenMissing):
		return &SignError{Code: "token-missing", Message: "The token is not connected. Plug it in and try again."}
	case errors.As(err, &tsa):
		return &SignError{Code: "tsa", Message: "The timestamp server could not be reached: " + tsa.Err.Error()}
	case errors.As(err, &refusal):
		return &SignError{Code: "refused", Message: refusal.Reason}
	case errors.As(err, &annotRefusal):
		return &SignError{Code: "refused", Message: annotRefusal.Reason}
	case errors.As(err, &pagesRefusal):
		return &SignError{Code: "refused", Message: pagesRefusal.Reason}
	case errors.As(err, &formsRefusal):
		return &SignError{Code: "refused", Message: formsRefusal.Reason}
	}
	return &SignError{Code: "failed", Message: capitalize(err.Error())}
}

func capitalize(s string) string {
	if s == "" {
		return s
	}
	return strings.ToUpper(s[:1]) + s[1:]
}
