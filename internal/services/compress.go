package services

import (
	"bytes"

	"github.com/Refulgo/esign-app/internal/compress"
	"github.com/Refulgo/esign-app/internal/docs"
	"github.com/Refulgo/esign-app/internal/fsutil"
	"github.com/Refulgo/esign-app/internal/pages"
	"github.com/Refulgo/esign-app/internal/quartz"
	"github.com/wailsapp/wails/v3/pkg/application"
)

// CompressService makes smaller copies of documents: images recompressed
// in Go (internal/compress), or a macOS Quartz filter (internal/quartz).
type CompressService struct {
	Docs      *docs.Registry
	Documents *DocumentService

	jobs jobs
}

// EventCompressProgress reports the images handled so far.
const EventCompressProgress = "compress:progress"

// CompressProgress is the progress of a document's compression.
type CompressProgress struct {
	DocID string `json:"docId"`
	Done  int    `json:"done"`
	Total int    `json:"total"`
}

func init() {
	application.RegisterEvent[CompressProgress](EventCompressProgress)
}

// Compression methods.
const (
	MethodImages = "images"
	MethodQuartz = "quartz"
)

// CompressMethods are what this Mac offers: the image presets, and the
// Quartz filters when they are available.
type CompressMethods struct {
	Quartz  bool            `json:"quartz"`
	Filters []quartz.Filter `json:"filters"`
}

// CompressRequest makes a smaller copy of DocID at OutPath: with Method
// images, at Preset (high, medium, small); with quartz, through the
// Filter at that path (one of Methods' filters).
type CompressRequest struct {
	DocID   string `json:"docId"`
	OutPath string `json:"outPath"`
	Method  string `json:"method"`
	Preset  string `json:"preset"`
	Filter  string `json:"filter"`
}

// CompressResult is the copy, opened in a tab, and the sizes before and
// after; or why there is none.
type CompressResult struct {
	Doc    *docs.Meta `json:"doc,omitempty"`
	Before int64      `json:"before"`
	After  int64      `json:"after"`
	Error  *SignError `json:"error,omitempty"`
}

var (
	errCompressBusy    = &pages.Refusal{Reason: "This document is already being compressed."}
	errNoFilter        = &pages.Refusal{Reason: "Choose one of the Quartz filters listed."}
	errQuartzEncrypted = &pages.Refusal{Reason: "A Quartz filter would remove the document's password protection: compress its images instead."}
)

// Methods lists what Compress can do here.
func (s *CompressService) Methods() CompressMethods {
	m := CompressMethods{Quartz: quartz.Available, Filters: []quartz.Filter{}}
	if quartz.Available {
		m.Filters = quartz.Filters()
	}
	return m
}

// ChooseOutput asks where to save the smaller copy, next to the document
// as "<name>.compressed.pdf" by default. "" means cancelled.
func (s *CompressService) ChooseOutput(docID string) (string, error) {
	return chooseCopy(s.Docs, docID, "Save Compressed Copy", func(name string) string { return copyName(name, "compressed", ".pdf") })
}

// Cancel stops the document's compression.
func (s *CompressService) Cancel(docID string) { s.jobs.cancel(docID) }

// Compress writes a smaller copy of the document as it is now (unsaved
// changes included) and opens it. Signed documents and dynamic XFA forms
// are refused (the copy is written anew); the copy keeps the document's
// protection with the images method, and the Quartz filters refuse
// protected documents (PDFKit writes the copy without it).
func (s *CompressService) Compress(req CompressRequest) CompressResult {
	ctx, done, ok := s.jobs.start(req.DocID)
	if !ok {
		return CompressResult{Error: signError(errCompressBusy)}
	}
	defer done()

	var res CompressResult
	err := func() error {
		m, ok := s.Docs.Get(req.DocID)
		if !ok {
			return errNotOpen
		}
		if err := checkOut(s.Docs, req.OutPath, m.Path); err != nil {
			return err
		}
		data, err := s.Docs.Bytes(req.DocID)
		if err != nil {
			return err
		}
		res.Before = int64(len(data))
		var out []byte
		switch req.Method {
		case MethodQuartz:
			out, err = quartzCopy(data, req.Filter)
		default:
			// compress.Images checks as every rewrite does.
			out, err = compress.Images(ctx, bytesSource(data), req.Preset, func(done, total int) {
				if app := application.Get(); app != nil {
					app.Event.Emit(EventCompressProgress, CompressProgress{req.DocID, done, total})
				}
			})
		}
		if err != nil {
			return err
		}
		res.After = int64(len(out))
		return fsutil.WriteAtomicFrom(req.OutPath, bytes.NewReader(out), 0o644)
	}()
	if err == nil {
		// The copy keeps the document's protection: the passwords kept for
		// it open the copy.
		res.Doc, err = s.Documents.openWith(req.OutPath)
	}
	if err != nil {
		res.Error = signError(err)
	}
	logSigning("compress", req.OutPath, res.Error, err)
	return res
}

// quartzCopy applies the Quartz filter at path to data, after the checks
// every rewrite makes; refused for protected documents.
func quartzCopy(data []byte, path string) ([]byte, error) {
	rdr, _, err := pages.Open(bytes.NewReader(data), int64(len(data)))
	if err != nil {
		return nil, err
	}
	if err := pages.CheckWith(rdr, bytes.NewReader(data), int64(len(data))); err != nil {
		return nil, err
	}
	switch {
	case rdr.IsEncrypted():
		return nil, errQuartzEncrypted
	case !quartz.Allowed(path):
		return nil, errNoFilter
	}
	return quartz.Apply(data, path)
}
