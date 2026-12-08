// Package services holds the thin Wails services the frontend calls. Logic
// lives in the other internal packages; these only adapt it to bindings,
// dialogs and events.
package services

import (
	"bytes"
	"errors"
	"log/slog"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"

	"github.com/Refulgo/esign-app/internal/appstate"
	"github.com/Refulgo/esign-app/internal/docs"
	"github.com/Refulgo/esign-app/internal/fsutil"
	"github.com/Refulgo/esign-app/internal/macos"
	"github.com/Refulgo/esign-app/internal/pdfcrypt"
	"github.com/Refulgo/esign-app/internal/pdfread"
	"github.com/Refulgo/esign-app/internal/printing"
	"github.com/wailsapp/wails/v3/pkg/application"
)

// Event names. Payload types are registered in init so the binding generator
// emits typed TypeScript for them.
const (
	EventOpenRequest = "doc:open-request"
	EventMenuCommand = "menu:command"
	// EventEdited carries a document's DocState whenever its unsaved state
	// changes (an edit made in memory, a save, a discard).
	EventEdited = "doc:edited"
)

// DocState is how the viewer loads a document (docs.State), for DocID.
type DocState struct {
	DocID string `json:"docId"`
	docs.State
}

// OpenRequest asks the frontend to open files (Finder, drag and drop, the
// command line, a Services menu item), with what to do with them.
type OpenRequest struct {
	Paths []string `json:"paths"`
	// Intent is "" (open), IntentSign (sign them) or IntentVerify (show
	// their signatures).
	Intent string `json:"intent"`
}

// What an open request asks for besides opening (OpenRequest.Intent).
const (
	IntentSign   = "sign"
	IntentVerify = "verify"
)

func init() {
	application.RegisterEvent[OpenRequest](EventOpenRequest)
	application.RegisterEvent[string](EventMenuCommand)
	application.RegisterEvent[DocState](EventEdited)
}

// OpenQueue delivers open requests to the frontend. Requests that arrive
// before the frontend is listening (a cold start from Finder) are held until
// it calls DocumentService.TakePendingOpens.
type OpenQueue struct {
	mu      sync.Mutex
	ready   bool
	pending []OpenRequest
}

// Request asks to open paths with intent (IntentSign, IntentVerify, or ""
// to open them).
func (q *OpenQueue) Request(intent string, paths ...string) {
	paths = slices.DeleteFunc(slices.Clone(paths), func(p string) bool { return p == "" })
	if len(paths) > 0 {
		q.send(OpenRequest{Paths: paths, Intent: intent})
	}
}

func (q *OpenQueue) send(r OpenRequest) {
	q.mu.Lock()
	if !q.ready {
		q.pending = append(q.pending, r)
		q.mu.Unlock()
		return
	}
	q.mu.Unlock()
	application.Get().Event.Emit(EventOpenRequest, r)
}

func (q *OpenQueue) take() []OpenRequest {
	q.mu.Lock()
	defer q.mu.Unlock()
	q.ready = true
	p := q.pending
	q.pending = nil
	return p
}

// DocumentService opens, closes, prints and saves documents.
type DocumentService struct {
	Docs       *docs.Registry
	State      *appstate.Store
	Queue      *OpenQueue
	Validation *ValidationService
	Forms      *FormService // told when a tab closes

	// writing is held while a document's file is written here, so the
	// write is not taken for another app's (CheckDisk).
	writing sync.Mutex
	// written are the new files written here (signed copies of a batch,
	// split parts), which RevealFile, ShareFile and EmailFile may act on.
	written writtenFiles
}

// writtenFiles is a set of paths of files the app wrote.
type writtenFiles struct {
	mu    sync.Mutex
	paths map[string]bool
}

func (w *writtenFiles) add(path string) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.paths == nil {
		w.paths = map[string]bool{}
	}
	w.paths[path] = true
}

// check refuses a path the app did not write.
func (w *writtenFiles) check(path string) error {
	w.mu.Lock()
	defer w.mu.Unlock()
	if !w.paths[path] {
		return errors.New("not a file Refulgo eSign wrote")
	}
	return nil
}

var errNotOpen = errors.New("document is not open")

// errNoPrint refuses printing a document whose permissions do not allow it
// (printRefusal).
var errNoPrint = errors.New("The document's permissions don't allow printing it. Enter its permissions password to print it.")

// printRefusal says why a document with this encryption (nil for none) may
// not be printed, or nil.
func printRefusal(h *pdfcrypt.Handler) error {
	if h.Allowed().Print == pdfcrypt.PrintNone {
		return errNoPrint
	}
	return nil
}

// OpenDialog asks for a PDF. It returns nil when the user cancels.
func (s *DocumentService) OpenDialog() (*docs.Meta, error) {
	path, err := application.Get().Dialog.OpenFileWithOptions(&application.OpenFileDialogOptions{
		CanChooseFiles: true,
		Title:          "Open PDF",
		Filters:        []application.FileFilter{{DisplayName: "PDF documents", Pattern: "*.pdf"}},
	}).PromptForSingleSelection()
	if err != nil || path == "" {
		return nil, err
	}
	return s.Open(path)
}

// Open registers path, records it in the recent files and starts reading its
// signature fields (and validating them, when the settings say so).
func (s *DocumentService) Open(path string) (*docs.Meta, error) {
	return s.openWith(path)
}

// openWith is Open with the passwords of the document known already (a
// copy protected here), given before it is first read.
func (s *DocumentService) openWith(path string, passwords ...string) (*docs.Meta, error) {
	m, err := s.Docs.Open(path, holderTab)
	if err != nil {
		return nil, err
	}
	// Its passwords, and those kept for its protection (a copy of a
	// document unlocked), are kept for it.
	if f, err := s.Docs.Current(m.ID); err == nil {
		defer f.Close()
		pdfread.Keep(m.ID, f, f.Size, passwords...)
	}
	_ = s.State.RecordOpen(m.Path)
	s.Validation.open(*m, s.State.Settings().VerifyOnOpen)
	return m, nil
}

func (s *DocumentService) Close(id string) {
	s.Validation.forget(id)
	if s.Forms != nil {
		s.Forms.forget(id)
	}
	s.Docs.Close(id, holderTab)
}

// The holders of open documents (docs.Registry.Open): a tab, and the
// organizer's inserted documents (PagesService.AddSource).
const (
	holderTab       = "tab"
	holderOrganizer = "organizer"
)

// TakePendingOpens returns files opened before the frontend was ready and
// switches the queue to deliver later requests as events.
func (s *DocumentService) TakePendingOpens() []OpenRequest {
	return s.Queue.take()
}

// SaveCopyResult says what "Save a Copy" did: nothing (cancelled), a copy
// of the file, or, when the document had unsaved changes, Save As: Doc is
// the document, which now stands for the new file.
type SaveCopyResult struct {
	Saved bool       `json:"saved"`
	Doc   *docs.Meta `json:"doc"`
}

// SaveCopy writes the document as shown to a location the user picks.
// Unsaved changes are written there (Save As): the document then stands
// for the new file, and its own file is left as it was. Without any, the
// file as opened is copied (held open: even when another app has replaced
// it since).
func (s *DocumentService) SaveCopy(id string) (SaveCopyResult, error) {
	m, ok := s.Docs.Get(id)
	if !ok {
		return SaveCopyResult{}, errNotOpen
	}
	edited := s.Docs.Edit(id) != nil
	title := "Save a Copy"
	if edited {
		title = "Save As"
	}
	dest, err := saveDialog(title, filepath.Dir(m.Path), m.Name, "PDF documents", "*.pdf")
	if err != nil || dest == "" {
		return SaveCopyResult{}, err
	}
	if filepath.Clean(dest) == filepath.Clean(m.Path) || fsutil.SameFile(dest, m.Path) {
		if !edited {
			return SaveCopyResult{Saved: true}, nil // nothing to do onto itself
		}
		ok, err := s.Save(id)
		return SaveCopyResult{Saved: ok}, err
	}
	if other, open := s.Docs.Find(dest); open && other != id {
		return SaveCopyResult{}, errors.New("that file is open in another tab: close it first")
	}
	s.writing.Lock()
	defer s.writing.Unlock()
	version, err := s.writeShown(id, dest)
	if err != nil {
		slog.Error("save copy", "file", filepath.Base(dest), "err", err)
		return SaveCopyResult{}, err
	}
	if !edited {
		return SaveCopyResult{Saved: true}, nil
	}
	if err := s.Docs.SavedAs(id, dest, version); err != nil {
		return SaveCopyResult{}, err
	}
	slog.Info("save as", "file", filepath.Base(dest))
	_ = s.State.RecordOpen(dest)
	s.changed(id)
	moved, _ := s.Docs.Get(id)
	doc := *moved
	return SaveCopyResult{Saved: true, Doc: &doc}, nil
}

// writeShown writes the document as it is now (its unsaved state, else
// the file held open) to dest, and returns the version written.
func (s *DocumentService) writeShown(id, dest string) (docs.Version, error) {
	data, version, err := s.Docs.BytesAt(id)
	if err != nil {
		return version, err
	}
	return version, fsutil.WriteAtomicFrom(dest, bytes.NewReader(data), 0o644)
}

// DocState is the document's DocState (its unsaved state), for a view
// mounted after the last EventEdited.
func (s *DocumentService) DocState(id string) DocState {
	return DocState{id, s.Docs.StateOf(id)}
}

// editIf makes data the document's unsaved state (see
// docs.Registry.SetEdit) while it is still at version v (read with
// Docs.BytesAt), else returns docs.ErrChanged: a change made meanwhile is
// kept. Its signature fields and revisions are read again, and the
// frontend told.
func (s *DocumentService) editIf(id string, v docs.Version, data []byte) error {
	_, err := s.editAt(id, v, data)
	return err
}

// retryChanged runs edit, and once more when the document changed while it
// was being made (docs.ErrChanged): edit reads the document again.
func retryChanged(edit func() error) error {
	err := edit()
	if errors.Is(err, docs.ErrChanged) {
		err = edit()
	}
	return err
}

// editAt is editIf, returning the document's new version. A nil data
// drops the unsaved state.
func (s *DocumentService) editAt(id string, v docs.Version, data []byte) (docs.Version, error) {
	nv, err := s.Docs.SetEditIf(id, v, data)
	if err != nil {
		return nv, err
	}
	s.changed(id)
	return nv, nil
}

func (s *DocumentService) changed(id string) {
	if m, ok := s.Docs.Get(id); ok {
		// The document is another now: its fields, revisions and
		// refusals are read again.
		s.Validation.start(*m, s.State.Settings().VerifyOnOpen)
	}
	s.emitState(id)
}

// emitState tells the frontend the document's DocState.
func (s *DocumentService) emitState(id string) {
	if app := application.Get(); app != nil {
		app.Event.Emit(EventEdited, s.DocState(id))
	}
}

// Save writes the document's unsaved changes into its file, in place. It
// returns false when there was nothing to save.
func (s *DocumentService) Save(id string) (bool, error) {
	s.writing.Lock()
	defer s.writing.Unlock()
	m, ok := s.Docs.Get(id)
	if !ok {
		return false, errNotOpen
	}
	if s.Docs.Edit(id) == nil {
		return false, nil
	}
	if err := s.writeOver(id, m.Path, "save"); err != nil {
		return false, err
	}
	return true, nil
}

// writeOver writes the document as it is now over its file at path (with
// the file's permissions), which it is then read from. Called with
// s.writing held.
func (s *DocumentService) writeOver(id, path, what string) error {
	data, version, err := s.Docs.BytesAt(id)
	if err != nil {
		return err
	}
	perm := os.FileMode(0o644)
	if st, err := os.Stat(path); err == nil {
		perm = st.Mode().Perm()
	}
	if err := fsutil.WriteAtomicFrom(path, bytes.NewReader(data), perm); err != nil {
		slog.Error(what, "file", filepath.Base(path), "err", err)
		return err
	}
	slog.Info(what, "file", filepath.Base(path))
	s.Docs.Saved(id, version)
	s.changed(id)
	return nil
}

// canKeep reports whether the document as shown can still be written over
// its file after this change on disk: an unsaved state, or the file as it
// was (still held).
func (s *DocumentService) canKeep(id, change string) bool {
	return change != docs.DiskModified || s.Docs.Edit(id) != nil
}

// DiskChange is an open document whose file changed on disk since it was
// opened or saved here (another app saved it, moved or deleted it).
type DiskChange struct {
	DocID string `json:"docId"`
	// Change is replaced, modified (changed in place) or missing (moved or
	// deleted).
	Change string `json:"change"`
	// Stamp names the file's state now: the same change is not asked about
	// twice.
	Stamp string `json:"stamp"`
	// CanKeep is set when the document as shown here can still be written
	// over the file (its unsaved state, or the file as it was).
	CanKeep bool `json:"canKeep"`
	// Unsaved counts its unsaved changes (lost by reloading).
	Unsaved int `json:"unsaved"`
}

// CheckDisk returns the documents among ids whose file changed on disk.
func (s *DocumentService) CheckDisk(ids []string) []DiskChange {
	if !s.writing.TryLock() {
		return nil // a save is being written: asked again later
	}
	defer s.writing.Unlock()
	out := []DiskChange{}
	for _, id := range ids {
		change, stamp := s.Docs.Disk(id)
		if change == docs.DiskSame {
			continue
		}
		out = append(out, DiskChange{
			DocID: id, Change: change, Stamp: stamp,
			CanKeep: s.canKeep(id, change),
			Unsaved: s.Docs.Unsaved(id),
		})
	}
	return out
}

// ReloadFromDisk shows the document as its file is now, dropping its
// unsaved changes.
func (s *DocumentService) ReloadFromDisk(id string) error {
	m, ok := s.Docs.Get(id)
	if !ok {
		return errNotOpen
	}
	if err := s.Docs.Reload(id); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return errors.New("the file is no longer there: it was moved or deleted")
		}
		return err
	}
	slog.Info("reload", "file", filepath.Base(m.Path))
	s.changed(id)
	return nil
}

// KeepOpened writes the document as shown here (with its unsaved changes)
// over its file, which another app changed, moved or deleted.
func (s *DocumentService) KeepOpened(id string) error {
	s.writing.Lock()
	defer s.writing.Unlock()
	m, ok := s.Docs.Get(id)
	if !ok {
		return errNotOpen
	}
	if change, _ := s.Docs.Disk(id); !s.canKeep(id, change) {
		return errors.New("the file was changed in place: the version shown here is no longer available, reload it instead")
	}
	return s.writeOver(id, m.Path, "keep opened")
}

// Revert drops the document's unsaved changes made in memory.
func (s *DocumentService) Revert(id string) {
	if data := s.Docs.Edit(id); data != nil {
		s.Docs.SetEdit(id, nil)
		s.changed(id)
	}
}

// SaveAttachment writes an embedded file's bytes to a location the user picks.
func (s *DocumentService) SaveAttachment(name string, data []byte) (bool, error) {
	dest, err := saveDialog("Save Attachment", "", name, "", "")
	if err != nil || dest == "" {
		return false, err
	}
	return true, os.WriteFile(dest, data, 0o644)
}

// Print opens the print dialog for a document: as the viewer shows it when
// it draws a dynamic XFA form as the page, else as it is now (its unsaved
// state, or the file as opened, even when replaced on disk since).
func (s *DocumentService) Print(id string) error {
	m, ok := s.Docs.Get(id)
	if !ok {
		return errNotOpen
	}
	data, err := s.Docs.PrintCopy(id)
	if err != nil {
		return err
	}
	if data == nil {
		if data, err = s.Docs.Bytes(id); err != nil {
			return err
		}
	}
	rdr, h, err := pdfread.Open(bytes.NewReader(data), int64(len(data)))
	if err != nil {
		return err
	}
	if err := printRefusal(h); err != nil {
		return err
	}
	return printing.PrintPDFData(data, strings.TrimSuffix(m.Name, filepath.Ext(m.Name)), pdfread.PasswordsFor(rdr)...)
}

// Share shows the share menu for the document's file below the rectangle
// r of the window (the button that asked). Unsaved changes are not in the
// file: they are refused.
func (s *DocumentService) Share(id string, r macos.Rect) error {
	path, err := s.savedFile(id)
	if err != nil {
		return err
	}
	return macos.Share(path, r)
}

// Email starts a Mail message with the document's file attached (see
// Share).
func (s *DocumentService) Email(id string) error {
	path, err := s.savedFile(id)
	if err != nil {
		return err
	}
	return macos.Email(path)
}

// RevealFile shows a file written here (see written) in Finder.
func (s *DocumentService) RevealFile(path string) error {
	if err := s.written.check(path); err != nil {
		return err
	}
	return application.Get().Env.OpenFileManager(path, true)
}

// ShareFile shows the share menu for a file written here, below the
// rectangle r of the window.
func (s *DocumentService) ShareFile(path string, r macos.Rect) error {
	if err := s.written.check(path); err != nil {
		return err
	}
	return macos.Share(path, r)
}

// EmailFile starts a Mail message with a file written here attached.
func (s *DocumentService) EmailFile(path string) error {
	if err := s.written.check(path); err != nil {
		return err
	}
	return macos.Email(path)
}

// Sharing refuses a document whose file is not what the tab shows.
var (
	errUnsavedShare = errors.New("save your changes first: the file does not have them yet")
	errDiskShare    = errors.New("the file changed on disk since it was opened: reload it or keep the version shown first")
)

// savedFile is the document's file, when it has no unsaved changes and is
// still the file shown.
func (s *DocumentService) savedFile(id string) (string, error) {
	m, ok := s.Docs.Get(id)
	if !ok {
		return "", errNotOpen
	}
	if s.Docs.Unsaved(id) > 0 {
		return "", errUnsavedShare
	}
	if change, _ := s.Docs.Disk(id); change != docs.DiskSame {
		return "", errDiskShare
	}
	return m.Path, nil
}

// Reveal shows the document in Finder.
func (s *DocumentService) Reveal(id string) error {
	m, ok := s.Docs.Get(id)
	if !ok {
		return errNotOpen
	}
	return application.Get().Env.OpenFileManager(m.Path, true)
}

func saveDialog(title, dir, filename, filterName, pattern string) (string, error) {
	opts := &application.SaveFileDialogOptions{
		Title:                title,
		Directory:            dir,
		Filename:             filename,
		CanCreateDirectories: true,
	}
	if pattern != "" {
		opts.Filters = []application.FileFilter{{DisplayName: filterName, Pattern: pattern}}
	}
	return application.Get().Dialog.SaveFileWithOptions(opts).PromptForSingleSelection()
}
