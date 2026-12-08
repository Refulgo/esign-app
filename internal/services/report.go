package services

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/Refulgo/esign-app/internal/docs"
	"github.com/Refulgo/esign-app/internal/fsutil"
	"github.com/Refulgo/esign-app/internal/product"
	"github.com/Refulgo/esign-app/internal/report"
	"github.com/Refulgo/esign-app/internal/validate"
)

var (
	errNotValidated        = errors.New("the signatures have not been checked yet")
	errChangedSinceChecked = errors.New("the file changed since its signatures were checked: check them again, then export")
)

// ExportReport asks where to save a verification report of an open
// document's latest validation, as format "pdf" or "json", and writes it.
// It reports false when the user cancelled.
func (s *ValidationService) ExportReport(docID, format string) (bool, error) {
	m, ok := s.Docs.Get(docID)
	if !ok {
		return false, errNotOpen
	}
	r, modified, err := s.report(m)
	if err != nil {
		return false, err
	}
	ext, filter, encode := ".pdf", "PDF documents", func(r report.Report) ([]byte, error) { return report.PDF(r), nil }
	if format == "json" {
		ext, filter, encode = ".json", "JSON files", report.JSON
	}
	out, err := saveDialog("Export Verification Report", filepath.Dir(m.Path), copyName(m.Name, "verification", ext), filter, "*"+ext)
	if err != nil || out == "" {
		return false, err
	}
	// Hashed only if still the file the results are about (it may have
	// changed while the save dialog was open).
	if r.Document.SHA256, err = hashUnchanged(m.Path, r.Document.Size, modified); err != nil {
		return false, err
	}
	data, err := encode(r)
	if err != nil {
		return false, err
	}
	if err := fsutil.WriteAtomicFrom(out, bytes.NewReader(data), 0o644); err != nil {
		return false, err
	}
	slog.Info("export-report", "file", filepath.Base(out), "format", format)
	return true, nil
}

// report is the report of a document's latest finished validation, with
// the settings it ran with, and the modification time of the file it read
// (the file's hash is left to the caller). The file must not have changed
// since.
func (s *ValidationService) report(m *docs.Meta) (report.Report, time.Time, error) {
	s.mu.Lock()
	run := s.runs[m.ID]
	if run == nil || !run.state.Done || (!run.validated && run.state.Status != validate.Unsigned) {
		s.mu.Unlock()
		return report.Report{}, time.Time{}, errNotValidated
	}
	state, in := run.state, run.inputs
	s.mu.Unlock()
	if st, err := os.Stat(m.Path); err != nil || !sameStamp(st, state.size, state.modified) {
		return report.Report{}, time.Time{}, errChangedSinceChecked
	}

	r := report.Report{
		App: product.Name, Version: product.Version, Generated: time.Now(),
		Document:   report.Document{Name: m.Name, Size: state.size},
		Settings:   report.Settings{Profile: in.Profile, RequireTimestamp: in.RequireTimestamp, CurrentTime: in.CurrentTime, OnlineRevocation: in.Online},
		Status:     state.Status,
		Signatures: state.Signatures,
		Revisions:  state.Revisions,
	}
	if eu := s.Trust.EU(); eu != nil {
		t := eu.CheckedAt
		r.TrustListsUpdated = &t
	}
	for _, f := range state.EmptyFields {
		r.EmptyFields = append(r.EmptyFields, f.Label)
	}
	return r, state.modified, nil
}

// sameStamp reports whether st is the file a run read (its size and
// modification time).
func sameStamp(st os.FileInfo, size int64, modified time.Time) bool {
	return st.Size() == size && st.ModTime().Equal(modified)
}

// hashUnchanged is the SHA-256 of the file at path, provided it is still
// (before and after reading it) the one with that size and time.
func hashUnchanged(path string, size int64, modified time.Time) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	unchanged := func() bool { st, err := f.Stat(); return err == nil && sameStamp(st, size, modified) }
	if !unchanged() {
		return "", errChangedSinceChecked
	}
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	if !unchanged() {
		return "", errChangedSinceChecked
	}
	return strings.ToUpper(hex.EncodeToString(h.Sum(nil))), nil
}
