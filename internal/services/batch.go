package services

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/Refulgo/esign-app/internal/forms"
	"github.com/Refulgo/esign-app/internal/history"
	"github.com/Refulgo/esign-app/internal/sign"
	"github.com/wailsapp/wails/v3/pkg/application"
)

// BatchRequest signs several documents with one identity, placed
// automatically.
type BatchRequest struct {
	Paths      []string `json:"paths"`
	IdentityID string   `json:"identityId"`
	// Placement is where each signature goes: the first empty signature
	// field when asked and there is one, else a box in a corner of the
	// first or last page.
	Placement sign.Placement `json:"placement"`
	Reason    string         `json:"reason"`
	Location  string         `json:"location"`
	Contact   string         `json:"contact"`
	Timestamp bool           `json:"timestamp"`
	Drawing   bool           `json:"drawing"`
	// DrawingScale, EmbedValidationData and ValidationDataInSignature are
	// as in SignRequest.
	DrawingScale              float64 `json:"drawingScale"`
	EmbedValidationData       bool    `json:"embedValidationData"`
	ValidationDataInSignature bool    `json:"validationDataInSignature"`
	// Initials and InitialsCorner are as in SignRequest.
	Initials       bool   `json:"initials"`
	InitialsCorner string `json:"initialsCorner"`
	// LockFilled is as in SignRequest.
	LockFilled bool `json:"lockFilled"`
	// OutDir is where the signed copies go; "" puts each next to its
	// document.
	OutDir string `json:"outDir"`
}

func (r BatchRequest) options() signOptions {
	return signOptions{r.Reason, r.Location, r.Contact, r.Timestamp, r.Drawing, r.DrawingScale, r.Initials, r.InitialsCorner, nil}
}

// BatchItem is the outcome for one document: its signed copy, or why there
// is none.
type BatchItem struct {
	Path    string     `json:"path"`
	Out     string     `json:"out,omitempty"`
	LTV     bool       `json:"ltv"`
	Missing []string   `json:"missing"`
	Error   *SignError `json:"error,omitempty"`
}

// BatchResult lists the outcomes; Error is set when nothing could be
// signed (the identity did not open).
type BatchResult struct {
	Items     []BatchItem `json:"items"`
	Cancelled bool        `json:"cancelled"`
	Error     *SignError  `json:"error,omitempty"`
	// NotRecorded: as SignResult's, for any of the documents.
	NotRecorded bool `json:"notRecorded,omitempty"`
}

// ChooseDocuments asks for the PDFs to sign; nil when the user cancels.
func (s *SigningService) ChooseDocuments() ([]string, error) {
	return chooseDocuments("Choose Documents to Sign")
}

// ChooseFolder asks where to save signed copies; "" when the user cancels.
func (s *SigningService) ChooseFolder() (string, error) {
	return chooseFolder("Save Signed Copies In", "")
}

// chooseDocuments asks for PDFs; nil when the user cancels.
func chooseDocuments(title string) ([]string, error) {
	return application.Get().Dialog.OpenFileWithOptions(&application.OpenFileDialogOptions{
		CanChooseFiles:          true,
		AllowsMultipleSelection: true,
		Title:                   title,
		Filters:                 []application.FileFilter{{DisplayName: "PDF documents", Pattern: "*.pdf"}},
	}).PromptForMultipleSelection()
}

// chooseFolder asks for a folder, starting in dir; "" when the user
// cancels.
func chooseFolder(title, dir string) (string, error) {
	return application.Get().Dialog.OpenFileWithOptions(&application.OpenFileDialogOptions{
		CanChooseDirectories: true,
		CanCreateDirectories: true,
		Directory:            dir,
		Title:                title,
	}).PromptForSingleSelection()
}

// CancelBatch stops a batch after the document being signed.
func (s *SigningService) CancelBatch() { s.cancel.Store(true) }

// SignBatch signs each document with the identity, opened once (a .p12's
// password is asked once; macOS asks a token's PIN as it needs), and saves
// "<name>.signed.pdf" copies. One document failing does not stop the
// others.
func (s *SigningService) SignBatch(req BatchRequest, secret string) BatchResult {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.cancel.Store(false)
	var res BatchResult
	if len(req.Paths) == 0 {
		res.Error = signError(errors.New("no documents to sign"))
		return res
	}
	id, done, err := s.openIdentity(req.IdentityID, secret)
	if err != nil {
		res.Error = signError(err)
		logSigning("sign-batch", "", res.Error, err)
		return res
	}
	defer done()
	o := req.options()
	base, err := s.baseRequest(id, o)
	if err != nil {
		res.Error = signError(err)
		return res
	}
	base.Auto = &req.Placement
	base.RevocationInSignature = req.ValidationDataInSignature

	rec := s.historyEntry(history.ActionSignBatch, req.IdentityID, id)
	taken := map[string]bool{} // outputs of this batch
	for i, path := range req.Paths {
		if s.cancel.Load() {
			res.Cancelled = true
			break
		}
		item := BatchItem{Path: path}
		progress := func(step string) { s.emit(SigningProgress{Step: step, Index: i + 1, Total: len(req.Paths)}) }
		err := func() error {
			f, size, err := openSized(path)
			if err != nil {
				return err
			}
			defer f.Close()
			item.Out = signedName(path, req.OutDir, taken)
			sreq := base
			if req.LockFilled {
				if sreq.LockFields, err = forms.Filled(f, size); err != nil {
					return err
				}
			}
			var doc *history.Entry
			if rec != nil {
				e := *rec
				e.Document = filepath.Base(path)
				doc = &e
			}
			item.LTV, item.Missing, err = s.signFile(f, size, sreq, req.EmbedValidationData, item.Out, doc, progress)
			return err
		}()
		if err != nil {
			item.Out, item.Error = "", signError(err)
		}
		logSigning("sign-batch", path, item.Error, err)
		if item.Out != "" {
			s.Documents.written.add(item.Out)
		}
		res.Items = append(res.Items, item)
		if errors.Is(err, sign.ErrCancelled) {
			// The PIN dialog was dismissed: stop rather than ask again.
			res.Cancelled = true
			break
		}
	}
	if len(res.Items) > 0 {
		s.rememberPrefs(o)
		res.NotRecorded = s.notRecorded()
	}
	return res
}

// signedName is "<name>.signed.pdf" in dir (or next to path), numbered
// when that file exists or this batch already wrote it: a batch never
// replaces a file.
func signedName(path, dir string, taken map[string]bool) string {
	if dir == "" {
		dir = filepath.Dir(path)
	}
	return freeName(dir, filepath.Base(path), "signed", taken)
}

// freeName is "<name>.what.pdf" in dir, numbered ("what-2"…) when that
// file exists or taken has it, and adds it to taken: a new file never
// replaces one.
func freeName(dir, name, what string, taken map[string]bool) string {
	for n := 1; ; n++ {
		w := what
		if n > 1 {
			w += fmt.Sprintf("-%d", n)
		}
		out := filepath.Join(dir, copyName(name, w, ".pdf"))
		if _, err := os.Lstat(out); errors.Is(err, os.ErrNotExist) && !taken[out] {
			taken[out] = true
			return out
		}
	}
}

// copyName names a file made from the document name: "<base>.what<ext>".
func copyName(name, what, ext string) string {
	return strings.TrimSuffix(name, filepath.Ext(name)) + "." + what + ext
}
