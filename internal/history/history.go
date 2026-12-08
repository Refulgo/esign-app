// Package history keeps the signing history: a local record of what was
// signed, when and with which certificate (history.json in the app's private
// folder, sealed by internal/vault). It holds names, paths and certificate
// details only: never the documents' content, a password or a PIN, nor
// where an identity file is.
package history

import (
	"crypto/rand"
	"encoding/csv"
	"encoding/hex"
	"errors"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"sync"
	"time"

	"github.com/Refulgo/esign-app/internal/vault"
)

// keep is how many entries are kept, the newest.
const keep = 1000

// Actions an entry records.
const (
	ActionSign              = "sign"               // one document signed
	ActionSignBatch         = "sign-batch"         // one document of several signed at once
	ActionValidationData    = "validation-data"    // validation data added to its signatures
	ActionDocumentTimestamp = "document-timestamp" // validation data and a document timestamp
)

// Entry is one thing done to a document. Signer details are empty for
// validation data and document timestamps, which no identity makes.
type Entry struct {
	ID     string    `json:"id"`
	At     time.Time `json:"at"`
	Action string    `json:"action"`
	// Document is the source document's file name; Output is the file
	// written (full path).
	Document string `json:"document"`
	Output   string `json:"output"`

	// The certificate signed with.
	Signer      string `json:"signer,omitempty"`
	Issuer      string `json:"issuer,omitempty"`
	Serial      string `json:"serial,omitempty"`
	Fingerprint string `json:"fingerprint,omitempty"` // SHA-256 of the certificate, hex
	// Source is where the identity was: keychain (tokens included) or
	// p12.
	Source string `json:"source,omitempty"`
	// Qualified is the eIDAS level the signature had when made (qes,
	// qeseal, qc), or "".
	Qualified string `json:"qualified,omitempty"`

	// The signature.
	Field   string `json:"field,omitempty"`
	Certify int    `json:"certify,omitempty"` // DocMDP P 1–3; 0 an approval signature
	Locked  bool   `json:"locked,omitempty"`
	// Timestamp is the trusted time of the signature's timestamp, or of
	// the document timestamp added.
	Timestamp *time.Time `json:"timestamp,omitempty"`
	LTV       bool       `json:"ltv"`
}

// Store is safe for concurrent use. The file is read once; every change
// is written through.
type Store struct {
	path  string
	vault *vault.Vault
	mu    sync.Mutex
	list  []Entry // newest first; nil until read
	// problem is why the history could not be read or last written; nil
	// once a write succeeds.
	problem error
}

// Problem reports why the history could not be read or the last entry
// not recorded (vault.ErrLocked: the keychain did not give the key;
// vault.ErrDamaged: an earlier history did not open with the key and was
// set aside), or nil.
func (s *Store) Problem() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.read()
	return s.problem
}

// Open keeps the history in dir (history.json), sealed with v (nil:
// plain).
func Open(dir string, v *vault.Vault) *Store {
	return &Store{path: filepath.Join(dir, "history.json"), vault: v}
}

// List returns the entries, newest first. A missing or unreadable file is
// an empty history.
func (s *Store) List() []Entry {
	s.mu.Lock()
	defer s.mu.Unlock()
	return slices.Clone(s.read())
}

// Page returns up to limit entries from offset, newest first, how many
// there are in all, and the history's Problem.
func (s *Store) Page(offset, limit int) ([]Entry, int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	list := s.read()
	offset = min(max(offset, 0), len(list))
	end := min(offset+max(limit, 0), len(list))
	return slices.Clone(list[offset:end]), len(list), s.problem
}

// Add records e (its ID and time filled in when empty) at the top.
func (s *Store) Add(e Entry) error {
	if e.ID == "" {
		e.ID = newID()
	}
	if e.At.IsZero() {
		e.At = time.Now()
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	list := slices.Insert(slices.Clone(s.read()), 0, e)
	if len(list) > keep {
		list = list[:keep]
	}
	return s.write(list)
}

// Get returns the entry with that ID.
func (s *Store) Get(id string) (Entry, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, e := range s.read() {
		if e.ID == id {
			return e, true
		}
	}
	return Entry{}, false
}

// Remove deletes the entry with that ID; an unknown ID is not an error.
func (s *Store) Remove(id string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	i := slices.IndexFunc(s.read(), func(e Entry) bool { return e.ID == id })
	if i < 0 {
		return nil
	}
	return s.write(slices.Delete(slices.Clone(s.list), i, i+1))
}

// Clear deletes the history.
func (s *Store) Clear() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := os.Remove(s.path); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	s.list, s.problem = []Entry{}, nil
	return nil
}

// CSV writes the history as CSV, newest first, with a header row.
func (s *Store) CSV(w io.Writer) error {
	cw := csv.NewWriter(w)
	cw.Write([]string{"Date", "Action", "Document", "Output", "Signer", "Issuer", "Serial", "SHA-256 fingerprint", "Source", "Qualified", "Field", "Certification", "Locked", "Timestamp", "LTV"})
	for _, e := range s.List() {
		ts := ""
		if e.Timestamp != nil {
			ts = e.Timestamp.Format(time.RFC3339)
		}
		certify := ""
		if e.Certify > 0 {
			certify = "P" + strconv.Itoa(e.Certify)
		}
		cw.Write([]string{
			e.At.Format(time.RFC3339), e.Action, safe(e.Document), safe(e.Output), safe(e.Signer), safe(e.Issuer), e.Serial, e.Fingerprint,
			e.Source, e.Qualified, safe(e.Field), certify, yes(e.Locked), ts, yes(e.LTV),
		})
	}
	cw.Flush()
	return cw.Error()
}

// safe keeps a spreadsheet from reading a value as a formula (a file or
// certificate name starting with =, +, - or @).
func safe(v string) string {
	if v != "" && (v[0] == '=' || v[0] == '+' || v[0] == '-' || v[0] == '@' || v[0] == '\t' || v[0] == '\r') {
		return "'" + v
	}
	return v
}

func yes(b bool) string {
	if b {
		return "yes"
	}
	return "no"
}

// read returns the entries, read from the file the first time; called
// with s.mu held. Callers copy before changing it.
func (s *Store) read() []Entry {
	if s.list == nil {
		s.problem = s.vault.ReadJSON(s.path, &s.list)
		if errors.Is(s.problem, vault.ErrDamaged) {
			// Kept for the key that may still open it; a new history starts.
			s.problem = errors.Join(s.problem, vault.SetAside(s.path))
		}
		if s.list == nil {
			s.list = []Entry{}
		}
	}
	return s.list
}

// write saves list and keeps it once the file has it; called with s.mu held.
func (s *Store) write(list []Entry) error {
	if err := s.vault.WriteJSON(s.path, list); err != nil {
		s.problem = err
		return err
	}
	s.list, s.problem = list, nil
	return nil
}

func newID() string {
	var b [12]byte
	rand.Read(b[:])
	return hex.EncodeToString(b[:])
}
