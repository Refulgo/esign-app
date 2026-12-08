package services

import (
	"bytes"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/Refulgo/esign-app/internal/docs"
	"github.com/Refulgo/esign-app/internal/fsutil"
	"github.com/Refulgo/esign-app/internal/testutil"
)

// A copy is of the file as shown, even after another app replaced it;
// sharing that tab is refused.
func TestWriteShown(t *testing.T) {
	dir := t.TempDir()
	src := filepath.Join(dir, "a.pdf")
	shown := testutil.BlankPDF()
	if err := os.WriteFile(src, shown, 0o644); err != nil {
		t.Fatal(err)
	}
	s := &DocumentService{Docs: docs.NewRegistry()}
	m, err := s.Docs.Open(src, holderTab)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.savedFile(m.ID); err != nil {
		t.Fatal(err)
	}
	if err := fsutil.WriteAtomicFrom(src, strings.NewReader("%PDF-other"), 0o644); err != nil {
		t.Fatal(err)
	}
	dst := filepath.Join(dir, "b.pdf")
	if _, err := s.writeShown(m.ID, dst); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(dst); !bytes.Equal(b, shown) {
		t.Fatalf("copy: %d bytes", len(b))
	}
	if _, err := s.savedFile(m.ID); err != errDiskShare {
		t.Fatalf("share after replace: %v", err)
	}
}

// Requests keep what they ask for and all their files (the frontend
// signs several as a batch); empty paths are dropped.
func TestOpenQueueIntents(t *testing.T) {
	q := &OpenQueue{}
	q.Request(IntentSign, "/a.pdf", "/b.pdf")
	q.Request(IntentVerify, "/c.pdf")
	q.Request("", "", "/d.pdf")
	q.Request("", "")
	got := q.take()
	want := []OpenRequest{
		{Paths: []string{"/a.pdf", "/b.pdf"}, Intent: IntentSign},
		{Paths: []string{"/c.pdf"}, Intent: IntentVerify},
		{Paths: []string{"/d.pdf"}},
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("got %+v\nwant %+v", got, want)
	}
}
