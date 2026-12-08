package services

import (
	"bytes"
	"errors"
	"log/slog"
	"os"
	"path/filepath"
	"slices"
	"time"

	"github.com/Refulgo/esign-app/internal/appstate"
	"github.com/Refulgo/esign-app/internal/eutl"
	"github.com/Refulgo/esign-app/internal/fsutil"
	"github.com/Refulgo/esign-app/internal/history"
	"github.com/Refulgo/esign-app/internal/sign"
	"github.com/Refulgo/esign-app/internal/validate"
	"github.com/Refulgo/esign-app/internal/vault"
	"github.com/wailsapp/wails/v3/pkg/application"
)

// EventHistoryChanged tells the Settings screen the signing history changed.
const EventHistoryChanged = "history:changed"

func init() {
	application.RegisterEvent[application.Void](EventHistoryChanged)
}

// HistoryService shows the signing history: what was signed, when and with
// which certificate.
type HistoryService struct {
	History *history.Store
	Queue   *OpenQueue
}

// HistoryPage is one page of the history.
type HistoryPage struct {
	Entries []history.Entry `json:"entries"`
	// Total is how many entries there are in all.
	Total int `json:"total"`
	// Problem says why the history cannot be read or recorded, or "".
	Problem string `json:"problem"`
}

// Page returns up to limit entries from offset, newest first.
func (s *HistoryService) Page(offset, limit int) HistoryPage {
	entries, total, problem := s.History.Page(offset, limit)
	return HistoryPage{Entries: entries, Total: total, Problem: historyProblem(problem)}
}

// historyProblem explains a history.Store.Problem to the user.
func historyProblem(err error) string {
	switch {
	case err == nil:
		return ""
	case errors.Is(err, vault.ErrLocked):
		return "The signing history is locked: the keychain did not give the app its key. New signatures are not recorded. Quit and reopen the app, and allow access when macOS asks."
	case errors.Is(err, vault.ErrDamaged):
		return "An earlier signing history could not be opened with this Mac's key. It was set aside in the app's data folder as history.json.unreadable-…, and a new history was started."
	}
	return "The signing history could not be saved. New signatures may not be recorded."
}

// Remove deletes one entry.
func (s *HistoryService) Remove(id string) error {
	if err := s.History.Remove(id); err != nil {
		return err
	}
	historyChanged()
	return nil
}

// Clear deletes the whole history.
func (s *HistoryService) Clear() error {
	if err := s.History.Clear(); err != nil {
		return err
	}
	historyChanged()
	return nil
}

// ExportCSV saves the history as a CSV file where the user chooses; false
// when the dialog was dismissed.
func (s *HistoryService) ExportCSV() (bool, error) {
	home, _ := os.UserHomeDir()
	out, err := saveDialog("Export Signing History", filepath.Join(home, "Documents"), "Signing history.csv", "CSV files", "*.csv")
	if err != nil || out == "" {
		return false, err
	}
	var buf bytes.Buffer
	if err := s.History.CSV(&buf); err != nil {
		return false, err
	}
	if err := fsutil.WriteAtomicFrom(out, &buf, 0o644); err != nil {
		return false, err
	}
	slog.Info("export-history", "file", filepath.Base(out))
	return true, nil
}

// errOutputGone is an entry whose file was moved or deleted since.
var errOutputGone = errors.New("the file is no longer where it was saved")

// output is the file entry id wrote, while it still exists.
func (s *HistoryService) output(id string) (string, error) {
	e, ok := s.History.Get(id)
	if !ok || e.Output == "" {
		return "", errors.New("no such entry")
	}
	if st, err := os.Stat(e.Output); err != nil || !st.Mode().IsRegular() {
		return "", errOutputGone
	}
	return e.Output, nil
}

// Reveal shows the file an entry wrote in Finder.
func (s *HistoryService) Reveal(id string) error {
	path, err := s.output(id)
	if err != nil {
		return err
	}
	return application.Get().Env.OpenFileManager(path, true)
}

// Open opens the file an entry wrote in a tab.
func (s *HistoryService) Open(id string) error {
	path, err := s.output(id)
	if err != nil {
		return err
	}
	s.Queue.Request("", path)
	return nil
}

func historyChanged() {
	if app := application.Get(); app != nil {
		app.Event.Emit(EventHistoryChanged)
	}
}

// recording reports whether the history is kept.
func recording(h *history.Store, st *appstate.Store) bool {
	return h != nil && st.Settings().KeepSigningHistory
}

// historyEntry starts the history entry of signatures made with id (its
// certificate's details, worked out once for a batch), or nil when the
// history is not kept. signFile completes and records it; a failure to
// record does not undo the signature.
func (s *SigningService) historyEntry(action, identityID string, id sign.Identity) *history.Entry {
	if !recording(s.History, s.State) {
		return nil
	}
	e := &history.Entry{Action: action, Source: identitySource(identityID)}
	if c := id.Cert; c != nil {
		e.Signer, e.Issuer, e.Serial = eutl.DisplayName(c), validate.IssuerName(c), validate.Serial(c)
		e.Fingerprint = eutl.Fingerprint(c)
		e.Qualified = sign.Qualification(c, s.Trust, time.Now())
	}
	return e
}

// recordValidationData adds validation data (and a document timestamp,
// when res has one) written to out to the history.
func (s *SigningService) recordValidationData(doc, out string, res LTVResult) {
	if !recording(s.History, s.State) {
		return
	}
	e := history.Entry{
		Action: history.ActionValidationData, Document: doc, Output: out,
		LTV: len(res.Signatures) > 0 && !slices.ContainsFunc(res.Signatures, func(s sign.SigEvidence) bool { return len(s.Missing) > 0 }),
	}
	if res.TimestampTime != nil {
		e.Action, e.Timestamp = history.ActionDocumentTimestamp, res.TimestampTime
		if res.Timestamp != nil && len(res.Timestamp.Missing) > 0 {
			e.LTV = false
		}
	}
	s.addHistory(e)
}

// addHistory records e. A failure is logged and kept as the history's
// Problem, which the result (notRecorded) and Settings show; the
// signature itself stands.
func (s *SigningService) addHistory(e history.Entry) {
	had := s.History.Problem() != nil
	if err := s.History.Add(e); err != nil {
		slog.Warn("history", "err", err)
		if had {
			return // Settings shows the problem already
		}
	}
	historyChanged()
}

// notRecorded reports, after an operation, that the history is kept but
// could not record it: its Problem is set until a write succeeds.
func (s *SigningService) notRecorded() bool {
	return recording(s.History, s.State) && s.History.Problem() != nil
}
