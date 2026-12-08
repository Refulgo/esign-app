// Package fsutil holds small file helpers shared by the state packages.
package fsutil

import (
	"bytes"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
)

// SameFile reports whether a and b both exist and are the same file.
func SameFile(a, b string) bool {
	sa, err1 := os.Stat(a)
	sb, err2 := os.Stat(b)
	return err1 == nil && err2 == nil && os.SameFile(sa, sb)
}

// WriteFileAtomic writes b to path through a temporary file and a rename, so
// a crash never leaves a half-written file behind. The file is private to
// the user (0600).
func WriteFileAtomic(path string, b []byte) error {
	return WriteAtomicFrom(path, bytes.NewReader(b), 0o600)
}

// WriteAtomicFrom writes what r holds to path with permissions perm,
// through a temporary file in the same folder and a rename: a failure never
// leaves path half-written.
func WriteAtomicFrom(path string, r io.Reader, perm os.FileMode) (err error) {
	tmp, err := os.CreateTemp(filepath.Dir(path), ".tmp-*")
	if err != nil {
		return err
	}
	defer func() {
		if err != nil {
			tmp.Close()
			os.Remove(tmp.Name())
		}
	}()
	if _, err = io.Copy(tmp, r); err != nil {
		return err
	}
	if err = tmp.Chmod(perm); err != nil {
		return err
	}
	if err = tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), path)
}

// ReadJSON decodes the file at path into v, leaving v unchanged when the
// file is missing or unreadable, so a corrupt file falls back to defaults
// instead of breaking the app.
func ReadJSON(path string, v any) {
	b, err := os.ReadFile(path)
	if err != nil || !json.Valid(b) {
		return
	}
	_ = json.Unmarshal(b, v)
}

// WriteJSON writes v as JSON to path atomically (0600).
func WriteJSON(path string, v any) error {
	b, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return err
	}
	return WriteFileAtomic(path, b)
}
