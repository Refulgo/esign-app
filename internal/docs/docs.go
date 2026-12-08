// Package docs keeps the registry of open documents and serves their bytes to
// the webview over the asset route /doc/{id}. Ids are random, so the frontend
// can only read files the user explicitly opened.
package docs

import (
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/Refulgo/esign-app/internal/pdfread"
	"github.com/Refulgo/esign-app/internal/pdfwrite"
)

// Meta describes an open document.
type Meta struct {
	ID       string    `json:"id"`
	Name     string    `json:"name"`
	Path     string    `json:"path"`
	Size     int64     `json:"size"`
	Modified time.Time `json:"modified"`
}

// ErrNotPDF is returned when a file does not start with a PDF header.
var ErrNotPDF = errors.New("not a PDF file")

// Registry is safe for concurrent use.
type Registry struct {
	mu   sync.RWMutex
	byID map[string]*Meta
	// holders are who holds each document open (a tab, the organizer…):
	// it is forgotten when the last lets go.
	holders map[string]map[string]bool
	views   map[string]view
	// drafts are unsaved annotation changes shown over the file (SetDraft);
	// draftSeq numbers the writes to them (BeginDraft); unsaved counts the
	// changes not saved yet (SetUnsaved).
	drafts   map[string]view
	draftSeq map[string]uint64
	unsaved  map[string]int
	// revisions are the offsets an open document may be served up to
	// (/doc/{id}?upto=N): where its revisions end.
	revisions map[string][]int64
	// prints are tails printed after the document (SetPrintCopy).
	prints map[string][]byte
	// edits are documents changed in memory and not saved yet (SetEdit):
	// they stand for the file everywhere until saved or discarded; gens
	// count the saves made in place, so the viewer reloads the file.
	edits   map[string]edit
	gens    map[string]int
	editSeq int
	// files hold each document's file open, as it was opened or last saved:
	// what it shows is read from them, so a file another app replaces is
	// noticed (Disk) and the document shown stays readable meanwhile.
	files map[string]*os.File
}

// edit is a document's unsaved state: the whole document, and how many
// changes made it.
type edit struct {
	version int
	data    []byte
	changes int
}

// view is a display copy of a document: the file followed by tail.
type view struct {
	version int
	tail    []byte
}

func NewRegistry() *Registry {
	return &Registry{byID: map[string]*Meta{}, holders: map[string]map[string]bool{}, views: map[string]view{}, drafts: map[string]view{}, draftSeq: map[string]uint64{}, unsaved: map[string]int{}, revisions: map[string][]int64{}, prints: map[string][]byte{}, edits: map[string]edit{}, gens: map[string]int{}, files: map[string]*os.File{}}
}

// SetRevisions lets an open document be served as it was at each of its
// revisions: its first N bytes, for each N in ends, at /doc/{id}?upto=N.
func (r *Registry) SetRevisions(id string, ends []int64) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if _, ok := r.byID[id]; ok {
		r.revisions[id] = slices.Clone(ends)
	}
}

// SetView makes a display copy of an open document, the document followed
// by tail (an incremental update), served at /doc/{id}?view={version}. It
// is made over a state of the document (edit: the Source.Edit read), and
// stored only while that is still its state (a change drops it). Only the
// viewer reads it; everything else uses the document alone. A nil tail
// removes the copy.
func (r *Registry) SetView(id string, edit, version int, tail []byte) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if _, ok := r.byID[id]; !ok || tail == nil {
		delete(r.views, id)
		return
	}
	if edit == r.edits[id].version {
		r.views[id] = view{version, tail}
	}
}

// SetPrintCopy makes printing an open document print the document followed
// by tail (an XFA form drawn as its page) instead of the document alone;
// made over a state of the document, as SetView. A nil tail removes it.
func (r *Registry) SetPrintCopy(id string, edit int, tail []byte) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if _, ok := r.byID[id]; !ok || tail == nil {
		delete(r.prints, id)
		return
	}
	if edit == r.edits[id].version {
		r.prints[id] = tail
	}
}

// PrintCopy returns the bytes to print for an open document: the document
// and its print tail, when it has one (nil when it has none).
func (r *Registry) PrintCopy(id string) ([]byte, error) {
	r.mu.RLock()
	tail := r.prints[id]
	r.mu.RUnlock()
	if tail == nil {
		return nil, nil
	}
	data, _, err := r.BytesAt(id)
	if err != nil {
		return nil, err
	}
	return slices.Concat(data, tail), nil
}

// SetDraft makes a draft copy of an open document, the file followed by
// tail (unsaved changes to its annotations), served at
// /doc/{id}?draft={version}. A nil tail removes it.
func (r *Registry) SetDraft(id string, version int, tail []byte) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.draftSeq[id]++ // supersedes drafts still being made (BeginDraft)
	r.setDraft(id, version, tail)
}

// BeginDraft starts making a draft of the document, to be stored with
// SetDraftIf: any SetDraft or BeginDraft meanwhile supersedes it.
func (r *Registry) BeginDraft(id string) uint64 {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.draftSeq[id]++
	return r.draftSeq[id]
}

// SetDraftIf stores the draft begun as seq (see SetDraft) unless it was
// superseded since, and reports whether it was stored.
func (r *Registry) SetDraftIf(id string, seq uint64, version int, tail []byte) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.draftSeq[id] != seq {
		return false
	}
	r.setDraft(id, version, tail)
	return true
}

func (r *Registry) setDraft(id string, version int, tail []byte) {
	if _, ok := r.byID[id]; !ok || tail == nil {
		delete(r.drafts, id)
		return
	}
	r.drafts[id] = view{version, tail}
}

// SetUnsaved records how many unsaved changes an open document has (0 when
// none); closing it forgets them.
func (r *Registry) SetUnsaved(id string, changes int) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if _, ok := r.byID[id]; !ok || changes <= 0 {
		delete(r.unsaved, id)
		return
	}
	r.unsaved[id] = changes
}

// Unsaved is the number of unsaved changes of document id (those
// SetUnsaved recorded and the edits made in memory), or with id "", of
// every open document.
func (r *Registry) Unsaved(id string) int {
	r.mu.RLock()
	defer r.mu.RUnlock()
	if id != "" {
		return r.unsaved[id] + r.edits[id].changes
	}
	n := 0
	for _, c := range r.unsaved {
		n += c
	}
	for _, e := range r.edits {
		n += e.changes
	}
	return n
}

// SetEdit makes data (a whole document) the unsaved state of document id,
// one more change; until saved (Saved) or discarded (SetEdit with nil), it
// stands for the file: Current reads it and /doc/{id}?edit={version}
// serves it. The document's draft, made over the previous state, is
// dropped. It returns the version (0 when cleared).
func (r *Registry) SetEdit(id string, data []byte) int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.setEdit(id, data)
}

// Version names a document's state as it is: every edit, save and revert
// gives another (or the one it had before the edit reverted).
type Version struct{ edit, gen int }

// ErrChanged refuses an edit made from a state of the document that is no
// longer its own.
var ErrChanged = errors.New("the document changed meanwhile, so nothing was applied: try again")

// BytesAt is Bytes, and the Version of the state read (a save in place
// while the file is read makes SetEditIf refuse).
func (r *Registry) BytesAt(id string) ([]byte, Version, error) {
	r.mu.RLock()
	f := r.files[id]
	e := r.edits[id]
	v := Version{e.version, r.gens[id]}
	r.mu.RUnlock()
	switch {
	case f == nil:
		return nil, v, errors.New("the document is not open")
	case e.data != nil:
		return e.data, v, nil
	}
	data, err := readAll(f)
	return data, v, err
}

// SetEditIf is SetEdit while document id is still at version v (read with
// BytesAt), else ErrChanged: an edit made meanwhile is never overwritten.
// It returns the document's new version.
func (r *Registry) SetEditIf(id string, v Version, data []byte) (Version, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if (Version{r.edits[id].version, r.gens[id]}) != v {
		return v, ErrChanged
	}
	return Version{r.setEdit(id, data), r.gens[id]}, nil
}

func (r *Registry) setEdit(id string, data []byte) int {
	if _, ok := r.byID[id]; !ok {
		return 0
	}
	r.draftSeq[id]++
	delete(r.drafts, id)
	// Made over the state replaced.
	delete(r.views, id)
	delete(r.prints, id)
	if data == nil {
		delete(r.edits, id)
		return 0
	}
	r.editSeq++
	r.edits[id] = edit{version: r.editSeq, data: data, changes: r.edits[id].changes + 1}
	return r.editSeq
}

// Edit returns document id's unsaved state (nil when it has none).
func (r *Registry) Edit(id string) []byte {
	r.mu.RLock()
	defer r.mu.RUnlock()
	return r.edits[id].data
}

// State is what the viewer loads a document by: its unsaved state's
// version (0 for none) and the saves made in place since it was opened.
type State struct {
	Edit int `json:"edit"`
	Gen  int `json:"gen"`
	// Changes are the edits not saved yet; Unsaved adds the changes
	// SetUnsaved recorded (annotations not in the unsaved state yet).
	Changes int `json:"changes"`
	Unsaved int `json:"unsaved"`
}

// StateOf returns document id's State.
func (r *Registry) StateOf(id string) State {
	r.mu.RLock()
	defer r.mu.RUnlock()
	e := r.edits[id]
	return State{Edit: e.version, Gen: r.gens[id], Changes: e.changes, Unsaved: e.changes + r.unsaved[id]}
}

// Saved records that document id's unsaved state at version v (BytesAt)
// was written to its file: the file is the document again, as it is now on
// disk. A change made since stays, unsaved.
func (r *Registry) Saved(id string, v Version) {
	m, ok := r.Get(id)
	if !ok {
		return
	}
	f, _ := os.Open(m.Path) // nil on error: the file held stays
	r.reopen(id, f, &v)
}

// reopen makes f (unless nil) the file document id is read from and drops
// what was shown of the earlier one (views, print copy, revisions, drafts),
// and its unsaved state: always when saved is nil (Reload), else only
// while it is still the version saved. False when the document is closed.
func (r *Registry) reopen(id string, f *os.File, saved *Version) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	m, ok := r.byID[id]
	if !ok {
		if f != nil {
			f.Close()
		}
		return false
	}
	if f != nil {
		r.setFile(id, m, f)
	}
	r.gens[id]++
	delete(r.views, id)
	delete(r.prints, id)
	delete(r.revisions, id)
	if saved != nil && (Version{r.edits[id].version, r.gens[id] - 1}) != *saved {
		return true
	}
	delete(r.edits, id)
	if saved == nil {
		delete(r.unsaved, id)
	}
	r.draftSeq[id]++
	delete(r.drafts, id)
	return true
}

// SavedAs records that document id's unsaved state at version v was
// written to the file at path, which the document stands for from now on
// (Save As): as Saved, under its new name. It refuses a path another open
// document has.
func (r *Registry) SavedAs(id, path string, v Version) error {
	abs, err := filepath.Abs(path)
	if err != nil {
		return err
	}
	r.mu.Lock()
	m, ok := r.byID[id]
	if !ok {
		r.mu.Unlock()
		return errors.New("the document is not open")
	}
	for _, x := range r.byID {
		if x.ID != id && x.Path == abs {
			r.mu.Unlock()
			return errors.New("that file is open in another tab")
		}
	}
	m.Path, m.Name = abs, filepath.Base(abs)
	r.mu.Unlock()
	r.Saved(id, v)
	return nil
}

// setFile makes f the file document id (m) is read from, closing the one
// held before. Called with r.mu held.
func (r *Registry) setFile(id string, m *Meta, f *os.File) {
	if old := r.files[id]; old != nil && old != f {
		old.Close()
	}
	r.files[id] = f
	if st, err := f.Stat(); err == nil {
		m.Size, m.Modified = st.Size(), st.ModTime()
	}
}

// readAll reads a whole file through ReadAt (the file is shared).
func readAll(f *os.File) ([]byte, error) {
	st, err := f.Stat()
	if err != nil {
		return nil, err
	}
	b := make([]byte, st.Size())
	if _, err := f.ReadAt(b, 0); err != nil && !errors.Is(err, io.EOF) {
		return nil, err
	}
	return b, nil
}

// What became of an open document's file on disk (Disk).
const (
	DiskSame     = ""         // as opened or last saved
	DiskReplaced = "replaced" // another file in its place (another app saved it); the one shown is still readable
	DiskModified = "modified" // changed in place: what was shown is gone
	DiskMissing  = "missing"  // moved or deleted; the one shown is still readable
)

// Disk reports what became of document id's file since it was opened or
// last saved here, and a stamp of the file now (to tell one change from
// the next).
func (r *Registry) Disk(id string) (change, stamp string) {
	r.mu.RLock()
	m, ok := r.byID[id]
	f := r.files[id]
	var size int64
	var mod time.Time
	path := ""
	if ok {
		size, mod, path = m.Size, m.Modified, m.Path
	}
	r.mu.RUnlock()
	if !ok || f == nil {
		return DiskSame, ""
	}
	st, err := os.Stat(path)
	if err != nil {
		return DiskMissing, "missing"
	}
	stamp = fmt.Sprintf("%d-%d", st.Size(), st.ModTime().UnixNano())
	held, err := f.Stat()
	switch {
	case err != nil:
		return DiskModified, stamp
	case !os.SameFile(st, held):
		return DiskReplaced, stamp
	case st.Size() != size || !st.ModTime().Equal(mod):
		return DiskModified, stamp
	}
	return DiskSame, ""
}

// Reload makes document id what its file is now, dropping its unsaved
// state, as Saved does after a save.
func (r *Registry) Reload(id string) error {
	m, ok := r.Get(id)
	if !ok {
		return errors.New("the document is not open")
	}
	if err := checkPDFHeader(m.Path); err != nil {
		return err
	}
	f, err := os.Open(m.Path)
	if err != nil {
		return err
	}
	if !r.reopen(id, f, nil) {
		return errors.New("the document is not open")
	}
	return nil
}

// Source is a document as it is now: its unsaved state, else its file.
type Source struct {
	io.ReaderAt
	Size     int64
	Modified time.Time
	// Edit is the unsaved state read (its version; 0 for the file).
	Edit int
}

// Close releases the source (the file it reads is held by the registry).
func (s *Source) Close() error { return nil }

// Current opens document id as it is now: its unsaved state (SetEdit),
// else its file. Close it after use.
func (r *Registry) Current(id string) (*Source, error) {
	r.mu.RLock()
	f := r.files[id]
	e := r.edits[id]
	r.mu.RUnlock()
	if f == nil {
		return nil, errors.New("the document is not open")
	}
	if e.data != nil {
		return &Source{ReaderAt: bytes.NewReader(e.data), Size: int64(len(e.data)), Modified: time.Now(), Edit: e.version}, nil
	}
	st, err := f.Stat()
	if err != nil {
		return nil, err
	}
	// The held file is shared: it stays open after this read.
	return &Source{ReaderAt: f, Size: st.Size(), Modified: st.ModTime()}, nil
}

// Bytes reads document id as it is now (see Current) into memory. The
// unsaved state is shared, not copied: never change it.
func (r *Registry) Bytes(id string) ([]byte, error) {
	data, _, err := r.BytesAt(id)
	return data, err
}

// Open registers path for holder (a tab, the organizer…) and returns its
// metadata. A path already open returns the existing entry, now held by
// holder too.
func (r *Registry) Open(path, holder string) (*Meta, error) {
	abs, err := filepath.Abs(path)
	if err != nil {
		return nil, err
	}
	st, err := os.Stat(abs)
	if err != nil {
		return nil, err
	}
	if !st.Mode().IsRegular() {
		return nil, fmt.Errorf("%s is not a file", abs)
	}
	if err := checkPDFHeader(abs); err != nil {
		return nil, err
	}

	r.mu.Lock()
	defer r.mu.Unlock()
	var m *Meta
	for _, x := range r.byID {
		if x.Path == abs {
			m = x
			break
		}
	}
	if m == nil {
		f, err := os.Open(abs)
		if err != nil {
			return nil, err
		}
		m = &Meta{ID: newID(), Name: filepath.Base(abs), Path: abs}
		r.byID[m.ID] = m
		r.holders[m.ID] = map[string]bool{}
		r.setFile(m.ID, m, f)
	}
	r.holders[m.ID][holder] = true
	return m, nil
}

// Find returns the id of the open document of the file at path.
func (r *Registry) Find(path string) (string, bool) {
	abs, err := filepath.Abs(path)
	if err != nil {
		return "", false
	}
	r.mu.RLock()
	open := make([]*Meta, 0, len(r.byID))
	for _, m := range r.byID {
		if m.Path == abs {
			r.mu.RUnlock()
			return m.ID, true
		}
		open = append(open, m)
	}
	r.mu.RUnlock()
	// The same file under another path: stat outside the lock.
	st, err := os.Stat(abs)
	if err != nil {
		return "", false
	}
	for _, m := range open {
		if o, err := os.Stat(m.Path); err == nil && os.SameFile(st, o) {
			return m.ID, true
		}
	}
	return "", false
}

func (r *Registry) Get(id string) (*Meta, bool) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	m, ok := r.byID[id]
	return m, ok
}

// Close lets go of holder's hold on document id: it is forgotten once
// nobody holds it.
func (r *Registry) Close(id, holder string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	delete(r.holders[id], holder)
	if len(r.holders[id]) > 0 {
		return
	}
	delete(r.holders, id)
	delete(r.byID, id)
	delete(r.views, id)
	delete(r.drafts, id)
	delete(r.draftSeq, id)
	delete(r.unsaved, id)
	delete(r.revisions, id)
	delete(r.prints, id)
	delete(r.edits, id)
	delete(r.gens, id)
	if f := r.files[id]; f != nil {
		f.Close()
		delete(r.files, id)
	}
	pdfread.Drop(id) // the passwords the user gave for it
}

// Middleware serves /doc/{id} and passes every other request to next.
func (r *Registry) Middleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		id, ok := strings.CutPrefix(req.URL.Path, "/doc/")
		if !ok {
			next.ServeHTTP(w, req)
			return
		}
		r.serve(w, req, id)
	})
}

func (r *Registry) serve(w http.ResponseWriter, req *http.Request, id string) {
	m, ok := r.Get(id)
	if !ok {
		http.NotFound(w, req)
		return
	}
	q := req.URL.Query()
	// The unsaved state asked for must be the current one: a document
	// changing under a load (range requests) would mix two documents.
	if version := r.StateOf(id).Edit; q.Get("edit") != strconv.Itoa(version) && (q.Get("edit") != "" || version != 0) {
		http.Error(w, "document changed", http.StatusGone)
		return
	}
	var tail []byte
	var upto int64 // the revision's end; 0 for the whole file (no revision ends at 0)
	if v := q.Get("upto"); v != "" {
		n, err := strconv.ParseInt(v, 10, 64)
		r.mu.RLock()
		ok := err == nil && n > 0 && slices.Contains(r.revisions[id], n)
		r.mu.RUnlock()
		if !ok {
			http.Error(w, "not a revision of the document", http.StatusBadRequest)
			return
		}
		upto = n
	} else if v, d := q.Get("view"), q.Get("draft"); v != "" || d != "" {
		r.mu.RLock()
		cur, ok := r.views[id]
		if d != "" {
			cur, ok = r.drafts[id]
			v = d
		}
		r.mu.RUnlock()
		if !ok || strconv.Itoa(cur.version) != v {
			http.Error(w, "view superseded", http.StatusGone)
			return
		}
		tail = cur.tail
	}
	src, err := r.Current(id)
	if err != nil {
		http.Error(w, "document unavailable", http.StatusGone)
		return
	}
	defer src.Close()
	w.Header().Set("Content-Type", "application/pdf")
	w.Header().Set("Cache-Control", "no-store")
	body := io.NewSectionReader(src, 0, src.Size)
	switch {
	case upto > src.Size:
		http.Error(w, "document changed", http.StatusGone)
		return
	case upto > 0:
		body = io.NewSectionReader(src, 0, upto)
	case tail != nil:
		body = io.NewSectionReader(pdfwrite.Concat(src, src.Size, tail), 0, src.Size+int64(len(tail)))
	}
	http.ServeContent(w, req, m.Name, src.Modified, body) // handles Range requests
}

// checkPDFHeader looks for "%PDF-" in the first KiB, as PDF readers do.
func checkPDFHeader(path string) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	head := make([]byte, 1024)
	n, err := io.ReadFull(f, head)
	if err != nil && !errors.Is(err, io.ErrUnexpectedEOF) && !errors.Is(err, io.EOF) {
		return err
	}
	if !bytes.Contains(head[:n], []byte("%PDF-")) {
		return ErrNotPDF
	}
	return nil
}

func newID() string {
	b := make([]byte, 16)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}
