package services

import (
	"bytes"
	"hash/fnv"
	"slices"
	"sync"
	"time"

	"github.com/Refulgo/esign-app/internal/annots"
	"github.com/Refulgo/esign-app/internal/appstate"
	"github.com/Refulgo/esign-app/internal/docs"
	"github.com/Refulgo/esign-app/internal/pdfread"
	"github.com/Refulgo/esign-app/internal/pdfsig"
	"github.com/wailsapp/wails/v3/pkg/application"
)

// AnnotationService lists a document's annotations and saves changes to
// them (new highlights, comments and drawings, edits, deletions) as a new
// copy. Until then, the changes are shown over the file as a draft.
type AnnotationService struct {
	Docs      *docs.Registry
	State     *appstate.Store
	Documents *DocumentService

	mu sync.Mutex // one save at a time

	quit       sync.Mutex
	quitAnyway bool // the user chose to quit without saving
}

// EventQuitBlocked asks the frontend to confirm quitting while documents
// have unsaved annotation changes; it carries their count.
const EventQuitBlocked = "app:quit-blocked"

func init() {
	application.RegisterEvent[int](EventQuitBlocked)
}

// SetUnsaved records how many unsaved annotation changes a document has
// (0 when saved, discarded or closed), for ShouldQuit and the document's
// DocState.
func (s *AnnotationService) SetUnsaved(docID string, changes int) {
	s.Docs.SetUnsaved(docID, changes)
	if s.Documents != nil {
		s.Documents.emitState(docID)
	}
}

// Unsaved is the number of unsaved annotation changes of a document.
func (s *AnnotationService) Unsaved(docID string) int {
	return s.Docs.Unsaved(docID)
}

// ShouldQuit lets the app quit unless documents have unsaved annotation
// changes: then it asks the frontend to confirm (EventQuitBlocked) and
// refuses. It runs on the main thread, so it cannot wait for an answer.
func (s *AnnotationService) ShouldQuit() bool {
	s.quit.Lock()
	anyway := s.quitAnyway
	s.quit.Unlock()
	n := s.Docs.Unsaved("")
	if n == 0 || anyway {
		return true
	}
	if app := application.Get(); app != nil {
		app.Event.Emit(EventQuitBlocked, n)
	}
	return false
}

// QuitDiscarding quits, dropping the unsaved annotation changes.
func (s *AnnotationService) QuitDiscarding() {
	s.quit.Lock()
	s.quitAnyway = true
	s.quit.Unlock()
	if app := application.Get(); app != nil {
		app.Quit()
	}
}

// List returns the document's annotations.
func (s *AnnotationService) List(docID string) ([]annots.Annot, error) {
	f, err := s.Docs.Current(docID)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return annots.List(f, f.Size)
}

// Preview shows the draft's changes over the document, at
// /doc/{id}?draft={version}, and returns the version (0, and nothing
// shown, for an empty draft). The draft is written as it would be saved,
// so what is shown is what will be saved.
func (s *AnnotationService) Preview(docID string, draft annots.Draft) (int, error) {
	if _, ok := s.Docs.Get(docID); !ok {
		return 0, errNotOpen
	}
	if draft.Empty() {
		s.Discard(docID)
		return 0, nil
	}
	// Previews may finish out of order (a large document, quick changes):
	// only the latest one asked for is shown.
	seq := s.Docs.BeginDraft(docID)

	f, err := s.Docs.Current(docID)
	if err != nil {
		return 0, err
	}
	defer f.Close()
	tail, err := annots.Apply(f, f.Size, draft, s.State.Settings().AnnotationAuthor, time.Now())
	if err != nil {
		return 0, err
	}
	h := fnv.New32a()
	h.Write(tail)
	version := int(h.Sum32()>>1) + 1
	if !s.Docs.SetDraftIf(docID, seq, version, tail) {
		return 0, nil // a newer preview was asked for meanwhile
	}
	return version, nil
}

// Discard drops the document's draft.
func (s *AnnotationService) Discard(docID string) {
	s.Docs.SetDraft(docID, 0, nil) // supersedes any preview still running
}

// ChooseOutput asks where to save the annotated copy, next to the document
// as "<name>.annotated.pdf" by default. "" means the user cancelled.
func (s *AnnotationService) ChooseOutput(docID string) (string, error) {
	return chooseCopy(s.Docs, docID, "Save Annotated Document", func(name string) string { return copyName(name, "annotated", ".pdf") })
}

// AnnotationsRequest saves a draft to a new copy.
type AnnotationsRequest struct {
	DocID   string       `json:"docId"`
	Draft   annots.Draft `json:"draft"`
	OutPath string       `json:"outPath"`
}

// AnnotationsResult is the saved copy (opened in a tab), or why there is
// none.
type AnnotationsResult struct {
	Doc   *docs.Meta `json:"doc"`
	Error *SignError `json:"error"`
}

// Save writes the document with the draft's changes to req.OutPath (a new
// copy), opens it and drops the draft.
func (s *AnnotationService) Save(req AnnotationsRequest) AnnotationsResult {
	s.mu.Lock()
	defer s.mu.Unlock()
	var res AnnotationsResult
	err := func() error {
		f, size, err := source(s.Docs, req.DocID, req.OutPath)
		if err != nil {
			return err
		}
		defer f.Close()
		tail, err := annots.Apply(f, size, req.Draft, s.State.Settings().AnnotationAuthor, time.Now())
		if err != nil {
			return err
		}
		if err := writeCopy(req.OutPath, f, size, tail); err != nil {
			return err
		}
		res.Doc, err = s.Documents.Open(req.OutPath)
		return err
	}()
	if err != nil {
		res.Error = signError(err)
	} else {
		s.Docs.SetDraft(req.DocID, 0, nil)
	}
	logSigning("save-annotations", req.OutPath, res.Error, err)
	return res
}

// Commit makes the draft's changes part of the document's unsaved state
// (kept in memory until DocumentService.Save writes them into the file),
// and drops the draft. Only for documents without signatures: a signed
// document's annotations are saved as a new copy (Save).
func (s *AnnotationService) Commit(docID string, draft annots.Draft) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if draft.Empty() {
		return nil
	}
	data, version, err := s.Docs.BytesAt(docID)
	if err != nil {
		return err
	}
	r := bytes.NewReader(data)
	rdr, err := pdfread.Reader(r, int64(len(data)))
	if err != nil {
		return err
	}
	if signed, _ := pdfsig.Summary(pdfsig.ReadWith(rdr, r, int64(len(data)))); signed > 0 {
		return &annots.Refusal{Reason: "Annotations on a signed document are saved as a new copy."}
	}
	tail, err := annots.Apply(r, int64(len(data)), draft, s.State.Settings().AnnotationAuthor, time.Now())
	if err != nil {
		return err
	}
	return s.Documents.editIf(docID, version, slices.Concat(data, tail))
}
