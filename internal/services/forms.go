package services

import (
	"bytes"
	"log/slog"
	"maps"
	"path/filepath"
	"slices"
	"sync"

	"github.com/Refulgo/esign-app/internal/docs"
	"github.com/Refulgo/esign-app/internal/forms"
)

// FormService fills a document's form in. Values become part of the
// document's unsaved state (kept in memory until DocumentService.Save
// writes them into its file), signed or not: filling a form in is a change
// the signatures allow, where they allow it.
//
// The form's fields can also be added and removed (Change), on unsigned
// documents.
//
// Fills and field changes made one after the other stay at most two
// updates (the fields, then the values): each is applied, with the earlier
// ones, to the document as it was before the first, while the document is
// still as the last one left it.
type FormService struct {
	Docs      *docs.Registry
	Documents *DocumentService

	mu    sync.Mutex
	fills map[string]*formFill
}

// formFill is the fills and field changes made to a document since its
// last other change.
type formFill struct {
	base       []byte // the document before them
	baseEdited bool   // base is an unsaved state, not the file
	design     forms.Design
	values     map[string]string
	made       docs.Version // the document's version they left
}

// Fields returns the document's fillable form fields.
func (s *FormService) Fields(docID string) ([]forms.Field, error) {
	f, err := s.Docs.Current(docID)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return forms.List(f, f.Size)
}

// Fill gives the named fields these values (see forms.Field.Value).
func (s *FormService) Fill(docID string, values map[string]string) error {
	if len(values) == 0 {
		return nil
	}
	return s.edit(docID, "fill form", func(f *formFill) {
		maps.Copy(f.values, values)
	})
}

// Change adds and removes form fields (not on signed documents).
func (s *FormService) Change(docID string, d forms.Design) error {
	if d.Empty() {
		return nil
	}
	return s.edit(docID, "change form", func(f *formFill) {
		for _, name := range d.Remove {
			delete(f.values, name)
			// A field added since is not added after all.
			added := slices.ContainsFunc(f.design.Add, func(n forms.NewField) bool { return n.Name == name })
			f.design.Add = slices.DeleteFunc(f.design.Add, func(n forms.NewField) bool { return n.Name == name })
			if !added && !slices.Contains(f.design.Remove, name) {
				f.design.Remove = append(f.design.Remove, name)
			}
		}
		f.design.Add = append(f.design.Add, d.Add...)
	})
}

// forget drops what is kept of the document's fills (its tab closed).
func (s *FormService) forget(docID string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.fills, docID)
}

// edit applies change to the document's fills and field changes, and makes
// the result its unsaved state.
func (s *FormService) edit(docID, what string, change func(*formFill)) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	m, ok := s.Docs.Get(docID)
	if !ok {
		return errNotOpen
	}
	if err := retryChanged(func() error { return s.apply(docID, change) }); err != nil {
		slog.Warn(what, "file", filepath.Base(m.Path), "err", signError(err).Code)
		return err
	}
	slog.Info(what, "file", filepath.Base(m.Path))
	return nil
}

func (s *FormService) apply(docID string, change func(*formFill)) error {
	data, version, err := s.Docs.BytesAt(docID)
	if err != nil {
		return err
	}
	cur := s.fills[docID]
	fresh := cur == nil || cur.made != version
	if fresh {
		// Another change since (or none yet): they start from here.
		cur = &formFill{base: data, baseEdited: s.Docs.Edit(docID) != nil}
	}
	next := &formFill{base: cur.base, baseEdited: cur.baseEdited, values: maps.Clone(cur.values), design: forms.Design{
		Add: slices.Clone(cur.design.Add), Remove: slices.Clone(cur.design.Remove),
	}}
	if next.values == nil {
		next.values = map[string]string{}
	}
	change(next)
	doc := next.base
	if !next.design.Empty() {
		tail, err := forms.Change(bytes.NewReader(doc), int64(len(doc)), next.design)
		if err != nil {
			return err
		}
		doc = slices.Concat(doc, tail)
	}
	tail, err := forms.Apply(bytes.NewReader(doc), int64(len(doc)), next.values)
	if err != nil {
		return err
	}
	var state []byte
	switch {
	case tail != nil:
		state = slices.Concat(doc, tail)
	case len(doc) > len(next.base):
		state = doc
	case fresh:
		return nil // nothing to change
	case next.baseEdited:
		state = next.base // every change was undone
	}
	if s.fills == nil {
		s.fills = map[string]*formFill{}
	}
	made, err := s.Documents.editAt(docID, version, state)
	if err != nil {
		return err
	}
	next.made = made
	s.fills[docID] = next
	return nil
}
