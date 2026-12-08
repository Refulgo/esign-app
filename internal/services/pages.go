package services

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"path/filepath"
	"strings"
	"sync"

	"github.com/Refulgo/esign-app/internal/docs"
	"github.com/Refulgo/esign-app/internal/fsutil"
	"github.com/Refulgo/esign-app/internal/pages"
)

// PagesService organizes, merges and splits documents (internal/pages):
// organizing changes the document's unsaved state, the others write new
// files.
type PagesService struct {
	Docs      *docs.Registry
	Documents *DocumentService

	mu sync.Mutex // one write at a time
}

// PagesResult is the outcome of writing a new document: the document,
// opened in a tab, or why it failed.
type PagesResult struct {
	Doc   *docs.Meta `json:"doc,omitempty"`
	Error *SignError `json:"error,omitempty"`
}

// SplitResult lists the files a split wrote.
type SplitResult struct {
	Paths []string   `json:"paths"`
	Error *SignError `json:"error,omitempty"`
}

// PageItem is a page of the document being organized: page Page (from 0)
// of the open document DocID, turned clockwise by Rotate degrees more.
type PageItem struct {
	DocID  string `json:"docId"`
	Page   int    `json:"page"`
	Rotate int    `json:"rotate"`
}

// OrganizeRequest lists the pages to extract, in order: of DocID, or of
// others (added with AddSource), written to OutPath.
type OrganizeRequest struct {
	DocID   string     `json:"docId"`
	Pages   []PageItem `json:"pages"`
	OutPath string     `json:"outPath"`
}

// MergeRequest writes the documents at Paths, one after the other.
type MergeRequest struct {
	Paths   []string `json:"paths"`
	OutPath string   `json:"outPath"`
}

// SplitRequest writes a document per range of pages of DocID into Folder.
type SplitRequest struct {
	DocID  string        `json:"docId"`
	Ranges []pages.Range `json:"ranges"`
	Folder string        `json:"folder"`
}

// ChooseDocuments asks for PDFs to merge or insert; nil when cancelled.
func (s *PagesService) ChooseDocuments(title string) ([]string, error) {
	if title == "" {
		title = "Choose Documents"
	}
	return chooseDocuments(title)
}

// ChooseFolder asks where to save the parts of a split; "" when cancelled.
func (s *PagesService) ChooseFolder(docID string) (string, error) {
	m, ok := s.Docs.Get(docID)
	if !ok {
		return "", errNotOpen
	}
	return chooseFolder("Save the Parts In", filepath.Dir(m.Path))
}

// ChooseOutput asks where to save pages extracted, next to the document
// as "<name>.pages.pdf". "" means cancelled.
func (s *PagesService) ChooseOutput(docID string) (string, error) {
	return chooseCopy(s.Docs, docID, "Save Extracted Pages", func(name string) string { return copyName(name, "pages", ".pdf") })
}

// ChooseMergeOutput asks where to save documents merged, next to the first
// as "<name>.merged.pdf". "" means cancelled.
func (s *PagesService) ChooseMergeOutput(first string) (string, error) {
	return saveDialog("Save Merged Document", filepath.Dir(first), copyName(filepath.Base(first), "merged", ".pdf"), "PDF documents", "*.pdf")
}

// Check says why a file cannot be organized, merged or split ("" when it
// can).
func (s *PagesService) Check(path string) string {
	f, size, err := openSized(path)
	if err != nil {
		return capitalize(err.Error())
	}
	defer f.Close()
	if err := pages.Check(f, size); err != nil {
		return signError(err).Message
	}
	return ""
}

// AddSource makes a file's pages readable at /doc/{id} without a tab, for
// inserting them; ReleaseSource forgets it.
func (s *PagesService) AddSource(path string) (*docs.Meta, error) {
	if reason := s.Check(path); reason != "" {
		return nil, errors.New(reason)
	}
	return s.Docs.Open(path, holderOrganizer)
}

// ReleaseSource lets go of a file AddSource registered (a tab showing it
// keeps it open).
func (s *PagesService) ReleaseSource(id string) {
	s.Docs.Close(id, holderOrganizer)
}

// ParseRanges reads page ranges such as "1-3, 5, 8-" for a document of n
// pages.
func (s *PagesService) ParseRanges(text string, n int) ([]pages.Range, error) {
	return pages.ParseRanges(text, n)
}

// Organize makes the pages listed the document's unsaved state, kept in
// memory until DocumentService.Save writes it into the file.
func (s *PagesService) Organize(docID string, items []PageItem) *SignError {
	s.mu.Lock()
	defer s.mu.Unlock()
	doc, version, err := s.assemble(docID, items)
	if err == nil {
		err = s.Documents.editIf(docID, version, doc)
	}
	var res *SignError
	if err != nil {
		res = signError(err)
	}
	logSigning("organize-pages", docName(s.Docs, docID), res, err)
	return res
}

// Extract writes the pages listed to a new document (OutPath) and opens
// it.
func (s *PagesService) Extract(req OrganizeRequest) PagesResult {
	s.mu.Lock()
	defer s.mu.Unlock()
	err := func() error {
		m, ok := s.Docs.Get(req.DocID)
		if !ok {
			return errNotOpen
		}
		if err := checkOut(s.Docs, req.OutPath, m.Path); err != nil {
			return err
		}
		doc, _, err := s.assemble(req.DocID, req.Pages)
		if err != nil {
			return err
		}
		return fsutil.WriteAtomicFrom(req.OutPath, bytes.NewReader(doc), 0o644)
	}()
	return s.result("extract-pages", req.OutPath, err)
}

// docName is the file name of open document id, "" when it is not open.
func docName(reg *docs.Registry, id string) string {
	if m, ok := reg.Get(id); ok {
		return m.Name
	}
	return ""
}

// assemble makes the document of the pages listed, from the open
// documents as they are now (docID's first), and returns the version of
// docID read.
func (s *PagesService) assemble(docID string, items []PageItem) ([]byte, docs.Version, error) {
	data, version, err := s.Docs.BytesAt(docID)
	if err != nil {
		return nil, version, err
	}
	index := map[string]int{docID: 0}
	srcs := []pages.Source{bytesSource(data)}
	refs := make([]pages.PageRef, len(items))
	for i, p := range items {
		n, ok := index[p.DocID]
		if !ok {
			b, err := s.Docs.Bytes(p.DocID)
			if err != nil {
				return nil, version, err
			}
			n = len(srcs)
			index[p.DocID] = n
			srcs = append(srcs, bytesSource(b))
		}
		refs[i] = pages.PageRef{Src: n, Page: p.Page, Rotate: p.Rotate}
	}
	doc, err := pages.Organize(srcs, refs)
	return doc, version, err
}

func bytesSource(b []byte) pages.Source {
	return pages.Source{R: bytes.NewReader(b), Size: int64(len(b))}
}

// Merge writes the documents one after the other and opens the result.
func (s *PagesService) Merge(req MergeRequest) PagesResult {
	s.mu.Lock()
	defer s.mu.Unlock()
	err := func() error {
		if err := checkOut(s.Docs, req.OutPath, req.Paths...); err != nil {
			return err
		}
		return s.write(req.Paths, req.OutPath, pages.Merge)
	}()
	return s.result("merge-documents", req.OutPath, err)
}

func (s *PagesService) result(what, out string, err error) PagesResult {
	var res PagesResult
	if err == nil {
		res.Doc, err = s.Documents.Open(out)
	}
	if err != nil {
		res.Error = signError(err)
	}
	logSigning(what, out, res.Error, err)
	return res
}

// write reads the documents at paths, makes the new document and writes
// it to out.
func (s *PagesService) write(paths []string, out string, build func([]pages.Source) ([]byte, error)) error {
	srcs, closeAll, err := s.openSources(paths)
	if err != nil {
		return err
	}
	defer closeAll()
	doc, err := build(srcs)
	if err != nil {
		return err
	}
	return fsutil.WriteAtomicFrom(out, bytes.NewReader(doc), 0o644)
}

// openSources reads the documents at paths: an open one as it is now
// (docs.Registry.Current: with its unsaved changes), else the file. Each
// is named for its bookmark.
func (s *PagesService) openSources(paths []string) ([]pages.Source, func(), error) {
	var files []io.Closer
	closeAll := func() {
		for _, f := range files {
			f.Close()
		}
	}
	var srcs []pages.Source
	for _, p := range paths {
		var src pages.Source
		if id, ok := s.Docs.Find(p); ok {
			cur, err := s.Docs.Current(id)
			if err != nil {
				closeAll()
				return nil, nil, err
			}
			files = append(files, cur)
			src = pages.Source{R: cur, Size: cur.Size}
		} else {
			f, size, err := openSized(p)
			if err != nil {
				closeAll()
				return nil, nil, err
			}
			files = append(files, f)
			src = pages.Source{R: f, Size: size}
		}
		src.Name = strings.TrimSuffix(filepath.Base(p), filepath.Ext(p))
		srcs = append(srcs, src)
	}
	return srcs, closeAll, nil
}

// Split writes "<name>.part-N.pdf" files into the folder, never replacing
// one.
func (s *PagesService) Split(req SplitRequest) SplitResult {
	s.mu.Lock()
	defer s.mu.Unlock()
	var res SplitResult
	err := func() error {
		m, ok := s.Docs.Get(req.DocID)
		if !ok {
			return errNotOpen
		}
		if req.Folder == "" {
			return errors.New("no folder chosen")
		}
		f, err := s.Docs.Current(req.DocID)
		if err != nil {
			return err
		}
		defer f.Close()
		parts, err := pages.Split(pages.Source{R: f, Size: f.Size}, req.Ranges)
		if err != nil {
			return err
		}
		taken := map[string]bool{}
		for i, part := range parts {
			out := freeName(req.Folder, m.Name, fmt.Sprintf("part-%d", i+1), taken)
			if err := fsutil.WriteAtomicFrom(out, bytes.NewReader(part), 0o644); err != nil {
				return err
			}
			res.Paths = append(res.Paths, out)
			s.Documents.written.add(out)
		}
		return nil
	}()
	if err != nil {
		res.Error = signError(err)
	}
	logSigning("split-document", req.Folder, res.Error, err)
	return res
}
