package services

import (
	"slices"

	"github.com/Refulgo/esign-app/internal/appstate"
	"github.com/Refulgo/esign-app/internal/docs"
	"github.com/Refulgo/esign-app/internal/ocr"
	"github.com/Refulgo/esign-app/internal/pages"
	"github.com/Refulgo/esign-app/internal/pdfread"
	"github.com/wailsapp/wails/v3/pkg/application"
)

// OCRService makes scanned pages searchable (internal/ocr), in the
// document's unsaved state.
type OCRService struct {
	Docs      *docs.Registry
	State     *appstate.Store
	Documents *DocumentService

	jobs jobs
}

// EventOCRProgress reports the pages recognized so far.
const EventOCRProgress = "ocr:progress"

// OCRProgress is the progress of a document's text recognition.
type OCRProgress struct {
	DocID string `json:"docId"`
	Done  int    `json:"done"`
	Total int    `json:"total"`
}

func init() {
	application.RegisterEvent[OCRProgress](EventOCRProgress)
}

// OCRRequest recognizes the text of a document's pages without text (or
// all of them).
type OCRRequest struct {
	DocID    string   `json:"docId"`
	AllPages bool     `json:"allPages"`
	Langs    []string `json:"langs"`
}

// OCRResult is how many pages got text, or why none did.
type OCRResult struct {
	Pages int        `json:"pages"`
	Error *SignError `json:"error,omitempty"`
}

// Available reports whether text recognition works here (macOS).
func (s *OCRService) Available() bool { return ocr.Available }

// Languages are the languages text recognition supports, in Vision's codes.
func (s *OCRService) Languages() []string { return ocr.Languages() }

// PagesWithoutText lists the document's pages (from 0) that show no text.
func (s *OCRService) PagesWithoutText(docID string) ([]int, error) {
	f, err := s.Docs.Current(docID)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	rdr, err := pdfread.Reader(f, f.Size)
	if err != nil {
		return nil, err
	}
	out := ocr.TextlessPages(rdr)
	if out == nil {
		out = []int{}
	}
	return out, nil
}

// Cancel stops the document's text recognition.
func (s *OCRService) Cancel(docID string) { s.jobs.cancel(docID) }

// Recognize recognizes the text and adds it to the document's unsaved
// state, kept in memory until DocumentService.Save writes it into the
// file. It emits EventOCRProgress as pages are done; the languages are
// remembered.
func (s *OCRService) Recognize(req OCRRequest) OCRResult {
	ctx, done, ok := s.jobs.start(req.DocID)
	if !ok {
		return OCRResult{Error: signError(errBusy)}
	}
	defer done()

	if st := s.State.Settings(); !slices.Equal(st.OCRLanguages, req.Langs) {
		st.OCRLanguages = req.Langs
		s.State.SetSettings(st) // a preference
	}
	var res OCRResult
	err := func() error {
		data, version, err := s.Docs.BytesAt(req.DocID)
		if err != nil {
			return err
		}
		tail, n, err := ocr.Run(ctx, data, ocr.Options{All: req.AllPages, Langs: req.Langs}, func(done, total int) {
			if app := application.Get(); app != nil {
				app.Event.Emit(EventOCRProgress, OCRProgress{req.DocID, done, total})
			}
		})
		if err != nil {
			return err
		}
		res.Pages = n
		return s.Documents.editIf(req.DocID, version, slices.Concat(data, tail))
	}()
	if err != nil {
		res.Error = signError(err)
	}
	logSigning("recognize-text", "", res.Error, err)
	return res
}

// errBusy refuses a second recognition of a document while one runs.
var errBusy = &pages.Refusal{Reason: "Text recognition is already running for this document."}
