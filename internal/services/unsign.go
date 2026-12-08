package services

import (
	"bytes"

	"github.com/Refulgo/esign-app/internal/fsutil"
	"github.com/Refulgo/esign-app/internal/pages"
)

// UnsignRequest asks for a copy of a document without its signatures,
// written to OutPath.
type UnsignRequest struct {
	DocID   string `json:"docId"`
	OutPath string `json:"outPath"`
}

// ChooseUnsignOutput asks where to save the copy without signatures, next
// to the document as "<name>.unsigned.pdf" by default. "" means cancelled.
func (s *DocumentService) ChooseUnsignOutput(docID string) (string, error) {
	return chooseCopy(s.Docs, docID, "Save Copy Without Signatures", func(name string) string { return copyName(name, "unsigned", ".pdf") })
}

// Unsign writes a copy of the document as it is now with its signatures
// drawn into the pages and removed (pages.Unsign), and opens it. The copy
// keeps the document's protection, so the passwords kept for it open it.
func (s *DocumentService) Unsign(req UnsignRequest) PagesResult {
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
		doc, err := pages.Unsign(bytesSource(data))
		if err != nil {
			return err
		}
		return fsutil.WriteAtomicFrom(req.OutPath, bytes.NewReader(doc), 0o644)
	}()
	var res PagesResult
	if err == nil {
		res.Doc, err = s.openWith(req.OutPath)
	}
	if err != nil {
		res.Error = signError(err)
	}
	logSigning("unsign", req.OutPath, res.Error, err)
	return res
}
