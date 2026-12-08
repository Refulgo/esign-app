package services

import (
	"context"
	"crypto/x509"
	"errors"
	"fmt"
	"hash/fnv"
	"io"
	"log"
	"log/slog"
	"runtime/debug"
	"slices"
	"sync"
	"time"

	"github.com/Refulgo/esign-app/internal/annots"
	"github.com/Refulgo/esign-app/internal/appearance"
	"github.com/Refulgo/esign-app/internal/appstate"
	"github.com/Refulgo/esign-app/internal/changes"
	"github.com/Refulgo/esign-app/internal/docs"
	"github.com/Refulgo/esign-app/internal/forms"
	"github.com/Refulgo/esign-app/internal/pages"
	"github.com/Refulgo/esign-app/internal/pdfcrypt"
	"github.com/Refulgo/esign-app/internal/pdfread"
	"github.com/Refulgo/esign-app/internal/pdfsig"
	"github.com/Refulgo/esign-app/internal/pdfwrite"
	"github.com/Refulgo/esign-app/internal/revocation"
	"github.com/Refulgo/esign-app/internal/sign"
	"github.com/Refulgo/esign-app/internal/trust"
	"github.com/Refulgo/esign-app/internal/validate"
	"github.com/Refulgo/esign-app/internal/xfa"
	"github.com/wailsapp/wails/v3/pkg/application"
)

// EventValidationChanged carries a document's whole DocValidation after
// every change (run started, signature checked, run done).
const EventValidationChanged = "validation:changed"

func init() {
	application.RegisterEvent[DocValidation](EventValidationChanged)
}

// DocValidation is the state of a document's latest validation run.
type DocValidation struct {
	DocID string `json:"docId"`
	Run   int    `json:"run"`
	// Rev increases with every change of any document's state; the newest
	// copy wins on the frontend, whether it came by event or by Results.
	Rev  int  `json:"rev"`
	Done bool `json:"done"`
	// Status is the document status: checking (while a run is in progress),
	// unchecked (signed, but validation not requested), unsigned, or the
	// result (valid, unknown, invalid).
	Status     string               `json:"status"`
	Error      string               `json:"error"`
	Signatures []validate.Signature `json:"signatures"`
	// Profile is the validation profile the run checks with ("" standard).
	Profile string `json:"profile"`
	// SignedCount is the number of signed fields, known before validation.
	SignedCount int `json:"signedCount"`
	// EmptyFields are signature fields nobody has signed yet.
	EmptyFields []EmptyField `json:"emptyFields"`
	// Revisions are the file's revisions, oldest first, known before
	// validation; each can be shown at /doc/{id}?upto={end}.
	Revisions []pdfsig.Revision `json:"revisions"`
	// CanAddValidationData is set when validation data may be added to the
	// signatures: none of them allows no later change.
	CanAddValidationData bool `json:"canAddValidationData"`
	// NotAnnotatable says why annotations may not be added, changed or
	// deleted (a signature or the permissions forbid it); empty when they
	// may.
	NotAnnotatable string `json:"notAnnotatable"`
	// NotFillable says why the document's form may not be filled in (an
	// XFA form, a certification allowing no change, the permissions);
	// empty when it may. Fields a signer locked are marked one by one
	// (forms.Field.Locked).
	NotFillable string `json:"notFillable"`
	// NotDesignable says why form fields may not be added or removed (a
	// signed document, an XFA form, the permissions); empty when they may.
	NotDesignable string `json:"notDesignable"`
	// NotSignable says why the document may not be signed (an XFA form it
	// cannot show); empty when it may.
	NotSignable string `json:"notSignable"`
	// NotEditable says why the pages may not be organized or split (the
	// document is signed, an XFA form, or its permissions do not allow
	// it); empty when they may.
	NotEditable string `json:"notEditable"`
	// NotRecognizable says why text recognition may not add text to the
	// pages (as NotEditable, with the permission to change the document in
	// place of changing pages); empty when it may.
	NotRecognizable string `json:"notRecognizable"`
	// NotPrintable says why the document may not be printed (its
	// permissions); empty when it may.
	NotPrintable string `json:"notPrintable"`
	// NotProtectable says why the document may not be protected with a
	// password (writing it anew would break its signatures, or an XFA
	// form); empty when it may.
	NotProtectable string `json:"notProtectable"`
	// NotUnsignable says why a copy without the document's signatures may
	// not be saved (it has none, an XFA form, its permissions); empty when
	// it may.
	NotUnsignable string `json:"notUnsignable"`
	// Encryption describes the document's encryption; nil when it has
	// none.
	Encryption *EncryptionInfo `json:"encryption"`
	// RenewBy, when set, is when a document timestamp should be added at
	// the latest to keep the long-term signatures verifiable (it may have
	// passed).
	RenewBy *time.Time `json:"renewBy"`
	// UnsignedChanges are the changes after the last signature, which no
	// signature covers (validate.UnsignedChanges): allowed ones, else
	// the signatures would say so.
	UnsignedChanges []changes.Change `json:"unsignedChanges"`

	// size and modified identify the file the run read (a report must not
	// pair its results with a file changed since).
	size     int64
	modified time.Time
	edit     int // the unsaved state it read (docs.Source.Edit)
	// View is the version of the display copy at /doc/{id}?view={view} in
	// which a dynamic XFA form is drawn as its page and legacy signature
	// appearances show their result; 0 for none. It is carried over while
	// a new run is in progress.
	View int `json:"view"`
	// XFA describes the document's dynamic XFA form; nil when it has none.
	XFA *XFAInfo `json:"xfa"`
}

// EncryptionInfo describes an encrypted document's protection.
type EncryptionInfo struct {
	// Locked is set while the user has not given the document's open
	// password (the document status is then StatusLocked).
	Locked bool `json:"locked"`
	// Method is the cipher ("AES-256", "AES-128", "RC4 128-bit"…).
	Method string `json:"method"`
	// OpenPassword is set when the document needs a password to open.
	OpenPassword bool `json:"openPassword"`
	// Owner is set when the permissions password was given (or the
	// document restricts nothing): Perms do not apply then.
	Owner bool           `json:"owner"`
	Perms pdfcrypt.Perms `json:"perms"`
}

// StatusLocked is the status of a document waiting for its open password.
const StatusLocked = "locked"

// reason is the message of a refusal for the user; "" for none.
func reason(err error) string {
	if err == nil {
		return ""
	}
	return signError(err).Message
}

func encryptionInfo(h *pdfcrypt.Handler) *EncryptionInfo {
	if h == nil {
		return nil
	}
	return &EncryptionInfo{Method: h.Method(), OpenPassword: h.OpenPassword, Owner: h.Owner, Perms: h.Perms}
}

// XFAInfo describes a dynamic XFA form: a form laid out by the viewer,
// whose file holds a placeholder page until it is first signed.
type XFAInfo struct {
	// Rendered is set when the file's page shows the form (it was signed).
	Rendered bool `json:"rendered"`
	// Problem says why Refulgo eSign cannot draw the form, when it cannot.
	Problem string `json:"problem"`
}

// EmptyField is an unsigned signature field.
type EmptyField struct {
	Name string `json:"name"`
	// Label is how the field is shown: an XFA form's caption for it, else
	// its name.
	Label string     `json:"label"`
	Page  *int       `json:"page"` // nil for invisible fields
	Rect  [4]float64 `json:"rect"`
	// Initials are initials boxes prepared for its signer (its other
	// widgets), filled with their initials when they sign it.
	Initials []pdfsig.PageRect `json:"initials"`
	// Lock is what signing it locks (its /Lock), if anything.
	Lock *pdfsig.Lock `json:"lock"`
}

// ValidationService validates open documents in the background and streams
// the results as events.
type ValidationService struct {
	Docs  *docs.Registry
	Trust *trust.Store
	State *appstate.Store
	// Fetcher checks revocation online (shared, so its cache is too).
	Fetcher *revocation.Fetcher

	mu   sync.Mutex
	runN int // last run number
	rev  int // last DocValidation.Rev
	runs map[string]*docRun
}

type docRun struct {
	cancel context.CancelFunc
	state  DocValidation
	// inputs the run validated with; validated is false for runs that only
	// summarized the fields (unchecked or unsigned documents).
	inputs    validate.Inputs
	validated bool
}

// ServiceStartup reruns validations whose inputs change: settings that affect
// validation, or the trust anchors.
func (s *ValidationService) ServiceStartup(context.Context, application.ServiceOptions) error {
	s.State.Subscribe(func(_, _ appstate.Settings) { s.rerunStale() })
	s.Trust.Subscribe(s.rerunStale)
	return nil
}

// inputs are the current settings and trust generation results depend on.
func (s *ValidationService) inputs() validate.Inputs {
	st := s.State.Settings()
	return validate.Inputs{
		Options: validate.Options{
			Profile: st.ValidationProfile,
			// The switch belongs to the standard profile only.
			RequireTimestamp: st.RequireTimestamp && st.ValidationProfile == validate.ProfileStandard,
			CurrentTime:      st.ValidationTime == appstate.ValidationTimeNow,
			Online:           st.CheckRevocationOnline,
		},
		TrustGeneration: s.Trust.Generation(),
	}
}

// rerunStale reruns every validated document whose inputs changed.
func (s *ValidationService) rerunStale() {
	cur := s.inputs()
	s.mu.Lock()
	var stale []string
	for id, r := range s.runs {
		if r.validated && r.inputs != cur {
			stale = append(stale, id)
		}
	}
	s.mu.Unlock()
	for _, id := range stale {
		if m, ok := s.Docs.Get(id); ok {
			s.start(*m, true)
		}
	}
}

// Validate starts (or restarts) validation of an open document, as the
// user asked: unreachable authorities are retried.
func (s *ValidationService) Validate(id string) error {
	m, ok := s.Docs.Get(id)
	if !ok {
		return errNotOpen
	}
	if s.Fetcher != nil {
		s.Fetcher.ClearFailures()
	}
	s.start(*m, true)
	return nil
}

// open publishes a newly opened document's state: its fields, then, when
// verify is set and it is signed, the validation results.
func (s *ValidationService) open(m docs.Meta, verify bool) {
	if s.Results(m.ID) == nil {
		s.start(m, verify)
	}
}

// Results returns the latest run for a document, or nil if it has not been
// validated.
func (s *ValidationService) Results(id string) *DocValidation {
	s.mu.Lock()
	defer s.mu.Unlock()
	r := s.runs[id]
	if r == nil {
		return nil
	}
	v := r.state
	v.Signatures = slices.Clone(v.Signatures)
	return &v
}

// forget stops validating a closed document and drops its results.
func (s *ValidationService) forget(id string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if r := s.runs[id]; r != nil {
		r.cancel()
		delete(s.runs, id)
	}
}

// certificate finds a certificate shown in a document's results.
func (s *ValidationService) certificate(docID, sha256 string) *x509.Certificate {
	s.mu.Lock()
	defer s.mu.Unlock()
	r := s.runs[docID]
	if r == nil {
		return nil
	}
	for _, sig := range r.state.Signatures {
		for i, c := range sig.Chain {
			if c.SHA256 == sha256 {
				return sig.Certs[i]
			}
		}
	}
	return nil
}

func (s *ValidationService) start(m docs.Meta, verify bool) {
	ctx, cancel := context.WithCancel(context.Background())
	inputs := s.inputs()
	s.mu.Lock()
	if s.runs == nil {
		s.runs = map[string]*docRun{}
	}
	prev := DocValidation{}
	if r := s.runs[m.ID]; r != nil {
		r.cancel()
		prev = r.state
	}
	s.runN++
	run := s.runN
	view := prev.View
	if prev.XFA == nil && prev.edit != s.Docs.StateOf(m.ID).Edit {
		// The document changed: shown as it is now until this run makes its
		// copy (an XFA form's comes quickly, and its placeholder page must
		// not show meanwhile).
		view = 0
	}
	s.runs[m.ID] = &docRun{cancel: cancel, inputs: inputs, state: DocValidation{
		DocID: m.ID, Run: run, Status: validate.Checking, Signatures: []validate.Signature{}, Profile: inputs.Profile,
		// Kept until this run knows better, so the viewer does not flip back.
		View: view, SignedCount: prev.SignedCount, EmptyFields: prev.EmptyFields, Revisions: prev.Revisions, XFA: prev.XFA,
		CanAddValidationData: prev.CanAddValidationData,
		NotAnnotatable:       prev.NotAnnotatable,
		NotFillable:          prev.NotFillable,
		NotSignable:          prev.NotSignable,
		NotEditable:          prev.NotEditable,
		NotRecognizable:      prev.NotRecognizable,
		NotDesignable:        prev.NotDesignable,
		NotPrintable:         prev.NotPrintable,
		NotProtectable:       prev.NotProtectable,
		NotUnsignable:        prev.NotUnsignable,
		Encryption:           prev.Encryption,
	}}
	s.mu.Unlock()
	s.update(m.ID, run, func(*DocValidation) {}) // announce the new run

	go func() {
		defer cancel()
		defer func() {
			// The PDF and CMS parsers panic on some malformed input; a
			// crafted file must not take the app down.
			if v := recover(); v != nil {
				slog.Error("validation panic", "panic", fmt.Sprint(v), "stack", string(debug.Stack()))
				s.finish(m.ID, run, validate.Unknown, fmt.Errorf("could not validate the document: %v", v))
			}
		}()
		// The document as it is now: unsaved changes made in memory too.
		f, err := s.Docs.Current(m.ID)
		if err != nil {
			s.finish(m.ID, run, validate.Unknown, err)
			return
		}
		defer f.Close()
		// Read as digitorus/pdf decrypts it: an encryption pdfcrypt cannot
		// reproduce (cryptErr) refuses changes only, its signatures are
		// still verified.
		rdr, err := pdfread.Reader(f, f.Size)
		var crypt *pdfcrypt.Handler
		var cryptErr error
		if err == nil {
			if crypt, cryptErr = pdfread.Crypt(rdr); errors.Is(cryptErr, pdfread.ErrLocked) {
				err = cryptErr
			}
		}
		if errors.Is(err, pdfread.ErrLocked) {
			// Nothing more to read until the user gives its password
			// (DocumentService.Unlock starts a new run).
			s.update(m.ID, run, func(v *DocValidation) {
				v.Encryption = &EncryptionInfo{Locked: true, OpenPassword: true}
				v.SignedCount, v.EmptyFields, v.Revisions, v.CanAddValidationData = 0, []EmptyField{}, []pdfsig.Revision{}, false
				locked := pages.ErrLocked.Error()
				v.NotEditable, v.NotRecognizable, v.NotAnnotatable, v.NotFillable, v.NotDesignable, v.NotSignable, v.NotProtectable, v.NotUnsignable = locked, locked, locked, locked, locked, locked, locked, locked
				v.NotPrintable = ""
			})
			s.finish(m.ID, run, StatusLocked, nil)
			return
		}
		if err != nil {
			s.finish(m.ID, run, validate.Unknown, fmt.Errorf("could not read the document structure: %w", err))
			return
		}
		fields := pdfsig.ReadWith(rdr, f, f.Size)
		signed, empty := pdfsig.Summary(fields)
		canAdd := signed > 0 && !rdr.IsEncrypted() && changes.PolicyOf(fields).Allows(changes.DSS, "")
		var annotErr, fillErr, designErr, editErr, protectErr, unsignErr, ocrErr, printErr error
		var encryption *EncryptionInfo
		if cryptErr != nil {
			// Read only: every change (and print, which writes nothing but
			// opens it as the tools do) refused.
			e := pages.ErrEncrypted
			annotErr, fillErr, designErr, editErr, protectErr, unsignErr, ocrErr, printErr = e, e, e, e, e, e, e, e
			encryption = &EncryptionInfo{Perms: pdfcrypt.Stated(rdr)}
		} else {
			annotErr = annots.CanAnnotate(fields, crypt)
			fillErr = forms.CanFill(rdr, fields)
			designErr = forms.CanDesign(rdr, fields)
			editErr = pages.CheckFields(rdr, fields)
			protectErr = pages.CheckRewrite(rdr, fields)
			unsignErr = pages.CheckUnsign(rdr, fields)
			ocrErr = pages.CheckRecognize(rdr, fields)
			printErr = printRefusal(crypt)
			encryption = encryptionInfo(crypt)
		}
		s.update(m.ID, run, func(v *DocValidation) {
			v.Encryption = encryption
			v.NotProtectable = reason(protectErr)
			v.NotUnsignable = reason(unsignErr)
			v.NotEditable = reason(editErr)
			v.NotRecognizable = reason(ocrErr)
			v.NotPrintable = reason(printErr)
			v.SignedCount, v.EmptyFields, v.CanAddValidationData = signed, emptyFields(empty), canAdd
			v.NotAnnotatable = reason(annotErr)
			v.NotFillable = reason(fillErr)
			v.NotDesignable = reason(designErr)
			v.size, v.modified, v.edit = f.Size, f.Modified, f.Edit
		})
		// A dynamic XFA form not drawn yet is shown, and printed, drawn
		// (drawing it takes a moment: after the summary).
		xfaInfo, xfaTail := s.xfaView(f, f.Size)
		s.update(m.ID, run, func(v *DocValidation) {
			v.XFA = xfaInfo
			v.NotSignable = ""
			if rdr.IsEncrypted() {
				v.NotSignable = sign.ErrEncrypted.Error()
			}
			if xfaInfo != nil {
				v.NotAnnotatable = annots.ErrXFA.Error()
				if xfaInfo.Problem != "" && crypt == nil {
					v.NotSignable = sign.UnshownXFA(xfaInfo.Problem).Error()
				}
			}
			s.Docs.SetPrintCopy(m.ID, f.Edit, xfaTail)
			if xfaTail != nil {
				v.View = viewVersion(f.Size, f.Edit, "xfa")
				s.Docs.SetView(m.ID, f.Edit, v.View, xfaTail)
			}
		})
		// Then the revisions (a scan of the file), each of which can be shown
		// as it was.
		revs := pdfsig.History(f, f.Size, fields)
		ends := make([]int64, len(revs))
		for i, r := range revs {
			ends[i] = r.End
		}
		s.update(m.ID, run, func(v *DocValidation) {
			// Only while this run is current: a superseded run must not
			// replace a newer run's revisions.
			s.Docs.SetRevisions(m.ID, ends)
			v.Revisions = revs
		})
		switch {
		case signed == 0:
			s.finish(m.ID, run, validate.Unsigned, nil)
			return
		case !verify:
			s.finish(m.ID, run, validate.Unchecked, nil)
			return
		}
		s.mu.Lock()
		if r := s.runs[m.ID]; r != nil && r.state.Run == run {
			r.validated = true
		}
		s.mu.Unlock()

		sigs, err := validate.Document(ctx, f, f.Size, s.Trust, inputs.Options, s.Fetcher, func(sig validate.Signature) {
			s.update(m.ID, run, func(v *DocValidation) { v.Signatures = append(v.Signatures, sig) })
		})
		if ctx.Err() != nil {
			return // superseded or closed
		}
		view, tail := s.makeView(f, f.Size, f.Edit, sigs, xfaTail)
		s.update(m.ID, run, func(v *DocValidation) {
			s.Docs.SetView(m.ID, f.Edit, view, tail) // only while this run is current, as its revisions
			v.View = view
			// The finished list carries what depends on every signature (how
			// long each stays verifiable).
			v.Signatures = sigs
			v.UnsignedChanges = validate.UnsignedChanges(sigs)
			if v.CanAddValidationData {
				v.RenewBy = validate.RenewBy(sigs, time.Now())
			}
		})
		status := validate.DocumentStatus(sigs)
		if err != nil {
			status = validate.Unknown
		}
		s.finish(m.ID, run, status, err)
	}()
}

// finish ends a run with the document status.
func (s *ValidationService) finish(id string, run int, status string, err error) {
	s.update(id, run, func(v *DocValidation) {
		v.Done, v.Status, v.Error = true, status, ""
		if err != nil {
			v.Error = err.Error()
		}
	})
}

func emptyFields(fs []pdfsig.Field) []EmptyField {
	out := make([]EmptyField, 0, len(fs))
	for _, f := range fs {
		e := EmptyField{Name: f.Name, Label: f.Label(), Rect: f.Rect, Initials: []pdfsig.PageRect{}, Lock: f.FieldLock}
		for _, p := range f.Prepared {
			e.Initials = append(e.Initials, p.PageRect)
		}
		if f.Page > 0 {
			p := f.Page
			e.Page = &p
		}
		out = append(out, e)
	}
	return out
}

// xfaView describes a document's dynamic XFA form, and makes the display
// copy that draws it as the page when the file does not (the tail to show
// after the file); nil and nil without one.
func (s *ValidationService) xfaView(f io.ReaderAt, size int64) (*XFAInfo, []byte) {
	form, tail, err := xfa.DisplayCopy(f, size)
	if form == nil {
		return nil, nil
	}
	info := &XFAInfo{Rendered: form.Rendered(), Problem: form.Unshown()}
	if err != nil {
		info.Problem = err.Error()
		log.Printf("XFA display copy not made: %v", err)
	}
	return info, tail
}

// viewVersion is a display copy's version from what it shows.
func viewVersion(parts ...any) int {
	h := fnv.New32a()
	fmt.Fprint(h, parts...)
	return int(h.Sum32()&0x7fffffff) | 1
}

// makeView makes a display copy in which legacy layered signature
// appearances show their result (a check or a cross instead of the "?" the
// file holds), as Acrobat displays them; unknown signatures keep the "?".
// It goes over xfaTail, the XFA form drawn as its page, when there is one.
// It returns the copy's version, which only changes when the glyphs do, so
// a recheck with the same results does not make the viewer reload, and its
// tail (docs.Registry.SetView); 0 and nil mean no copy.
func (s *ValidationService) makeView(f io.ReaderAt, size int64, edit int, sigs []validate.Signature, xfaTail []byte) (version int, tail []byte) {
	var glyphs []appearance.Glyph
	shows := []any{size, edit} // what the copy shows, for its version
	if xfaTail != nil {
		shows = append(shows, "xfa")
	}
	for _, sig := range sigs {
		if sig.Layers != nil && sig.Status != validate.Unknown {
			g := appearance.Glyph{Layers: sig.Layers, Valid: sig.Status == validate.Valid}
			glyphs = append(glyphs, g)
			shows = append(shows, "|", g.Layers.N1.Ptr.GetID(), g.Layers.N4 != nil, g.Valid)
		}
	}
	if len(glyphs) > 0 {
		var err error
		base, baseSize := f, size
		if xfaTail != nil {
			base, baseSize = pdfwrite.Concat(f, size, xfaTail), size+int64(len(xfaTail))
		}
		if tail, err = appearance.Patch(base, baseSize, glyphs); err != nil {
			log.Printf("signature appearance display copy not made: %v", err)
		}
	}
	if xfaTail != nil {
		tail = append(slices.Clip(xfaTail), tail...)
	}
	if tail == nil {
		return 0, nil
	}
	return viewVersion(shows...), tail
}

// update applies fn if run is still the document's current run, then
// announces the new state.
func (s *ValidationService) update(id string, run int, fn func(*DocValidation)) {
	s.mu.Lock()
	r := s.runs[id]
	if r == nil || r.state.Run != run {
		s.mu.Unlock()
		return
	}
	fn(&r.state)
	s.rev++
	r.state.Rev = s.rev
	v := r.state
	v.Signatures = slices.Clone(v.Signatures)
	s.mu.Unlock()
	emit(EventValidationChanged, v)
}

func emit(name string, data any) {
	if app := application.Get(); app != nil {
		app.Event.Emit(name, data)
	}
}
