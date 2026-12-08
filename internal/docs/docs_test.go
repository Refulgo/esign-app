package docs

import (
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"testing"
)

const minimalPDF = "%PDF-1.4\n1 0 obj<<>>endobj\ntrailer<<>>\n%%EOF\n"

func writeFile(t *testing.T, name, content string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func serve(r *Registry, path string, header http.Header) *httptest.ResponseRecorder {
	next := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(299) })
	req := httptest.NewRequest(http.MethodGet, path, nil)
	for k, v := range header {
		req.Header[k] = v
	}
	rec := httptest.NewRecorder()
	r.Middleware(next).ServeHTTP(rec, req)
	return rec
}

func TestOpenServeClose(t *testing.T) {
	r := NewRegistry()
	p := writeFile(t, "a.pdf", minimalPDF)

	m, err := r.Open(p, "test")
	if err != nil {
		t.Fatal(err)
	}
	if m.Name != "a.pdf" || m.Size != int64(len(minimalPDF)) || len(m.ID) != 32 {
		t.Fatalf("unexpected meta %+v", m)
	}

	again, err := r.Open(p, "test")
	if err != nil || again.ID != m.ID {
		t.Fatalf("reopening should return the same entry, got %v %v", again, err)
	}

	rec := serve(r, "/doc/"+m.ID, nil)
	if rec.Code != http.StatusOK || rec.Body.String() != minimalPDF {
		t.Fatalf("GET: code %d body %q", rec.Code, rec.Body.String())
	}
	if ct := rec.Header().Get("Content-Type"); ct != "application/pdf" {
		t.Fatalf("content type %q", ct)
	}

	rec = serve(r, "/doc/"+m.ID, http.Header{"Range": {"bytes=0-3"}})
	if rec.Code != http.StatusPartialContent || rec.Body.String() != "%PDF" {
		t.Fatalf("Range: code %d body %q", rec.Code, rec.Body.String())
	}

	r.Close(m.ID, "test")
	if rec := serve(r, "/doc/"+m.ID, nil); rec.Code != http.StatusNotFound {
		t.Fatalf("after close: code %d", rec.Code)
	}
}

func TestOnlyRegisteredIDsAreServed(t *testing.T) {
	r := NewRegistry()
	p := writeFile(t, "a.pdf", minimalPDF)
	for _, path := range []string{"/doc/unknown", "/doc/" + p, "/doc/../../etc/passwd", "/doc/"} {
		if rec := serve(r, path, nil); rec.Code != http.StatusNotFound {
			t.Errorf("%s: code %d, want 404", path, rec.Code)
		}
	}
}

func TestOtherPathsPassThrough(t *testing.T) {
	if rec := serve(NewRegistry(), "/index.html", nil); rec.Code != 299 {
		t.Fatalf("code %d, want pass-through", rec.Code)
	}
}

func TestRejectsNonPDF(t *testing.T) {
	r := NewRegistry()
	if _, err := r.Open(writeFile(t, "a.pdf", "hello"), "test"); !errors.Is(err, ErrNotPDF) {
		t.Fatalf("err %v, want ErrNotPDF", err)
	}
	if _, err := r.Open(t.TempDir(), "test"); err == nil {
		t.Fatal("opening a directory should fail")
	}
}

// A file deleted, or replaced by another app, still shows as it was
// opened, and Disk tells what became of it.
func TestFileChangedOnDisk(t *testing.T) {
	r := NewRegistry()
	p := writeFile(t, "a.pdf", minimalPDF)
	m, _ := r.Open(p, "test")
	if c, _ := r.Disk(m.ID); c != DiskSame {
		t.Fatalf("fresh: %q", c)
	}
	os.Remove(p)
	if rec := serve(r, "/doc/"+m.ID, nil); rec.Code != http.StatusOK || rec.Body.String() != minimalPDF {
		t.Fatalf("deleted: code %d", rec.Code)
	}
	if c, _ := r.Disk(m.ID); c != DiskMissing {
		t.Fatalf("deleted: %q", c)
	}

	// Another app saves it (a new file in its place).
	other := minimalPDF + "% other app\n"
	if err := os.WriteFile(p, []byte(other), 0o600); err != nil {
		t.Fatal(err)
	}
	if c, stamp := r.Disk(m.ID); c != DiskReplaced || stamp == "" {
		t.Fatalf("replaced: %q %q", c, stamp)
	}
	if b, _ := r.Bytes(m.ID); string(b) != minimalPDF {
		t.Fatal("the version shown changed")
	}
	r.SetEdit(m.ID, []byte(minimalPDF+"% mine\n"))
	if err := r.Reload(m.ID); err != nil {
		t.Fatal(err)
	}
	if b, _ := r.Bytes(m.ID); string(b) != other || r.Edit(m.ID) != nil {
		t.Fatalf("reloaded: %q", b)
	}
	if c, _ := r.Disk(m.ID); c != DiskSame {
		t.Fatalf("after reload: %q", c)
	}
}

func TestViewCopy(t *testing.T) {
	r := NewRegistry()
	m, err := r.Open(writeFile(t, "a.pdf", "%PDF-1.7 original"), "test")
	if err != nil {
		t.Fatal(err)
	}
	if rec := serve(r, "/doc/"+m.ID+"?view=1", nil); rec.Code != http.StatusGone {
		t.Fatalf("missing view: %d", rec.Code)
	}
	r.SetView(m.ID, 0, 3, []byte(" + update"))
	if rec := serve(r, "/doc/"+m.ID+"?view=3", nil); rec.Code != 200 || rec.Body.String() != "%PDF-1.7 original + update" {
		t.Fatalf("view: %d %q", rec.Code, rec.Body.String())
	}
	// Ranges across the file/tail boundary.
	if rec := serve(r, "/doc/"+m.ID+"?view=3", http.Header{"Range": {"bytes=9-19"}}); rec.Code != 206 || rec.Body.String() != "original + " {
		t.Fatalf("range: %d %q", rec.Code, rec.Body.String())
	}
	r.SetView(m.ID, 0, 0, nil)
	if rec := serve(r, "/doc/"+m.ID+"?view=3", nil); rec.Code != http.StatusGone {
		t.Fatalf("cleared view: %d", rec.Code)
	}
	r.SetView(m.ID, 0, 3, []byte(" + update"))
	if rec := serve(r, "/doc/"+m.ID+"?view=3", nil); rec.Code != 200 {
		t.Fatalf("view: %d %q", rec.Code, rec.Body.String())
	}
	if rec := serve(r, "/doc/"+m.ID+"?view=2", nil); rec.Code != http.StatusGone {
		t.Fatalf("stale view: %d", rec.Code)
	}
	if rec := serve(r, "/doc/"+m.ID, nil); rec.Body.String() != "%PDF-1.7 original" {
		t.Fatalf("original: %q", rec.Body.String())
	}
	// A view is shown only over the state it was made over.
	edit := r.SetEdit(m.ID, []byte("%PDF-1.7 edited"))
	q := "/doc/" + m.ID + "?edit=" + strconv.Itoa(edit) + "&view=3"
	if rec := serve(r, q, nil); rec.Code != http.StatusGone {
		t.Fatalf("view over another state: %d", rec.Code)
	}
	r.SetView(m.ID, 0, 3, []byte(" + update")) // made over the file
	if rec := serve(r, q, nil); rec.Code != http.StatusGone {
		t.Fatalf("view over the file, with an edit: %d", rec.Code)
	}
	r.SetView(m.ID, edit, 3, []byte(" + update"))
	if rec := serve(r, q, nil); rec.Code != 200 || rec.Body.String() != "%PDF-1.7 edited + update" {
		t.Fatalf("view over the edit: %d %q", rec.Code, rec.Body.String())
	}
	r.SetPrintCopy(m.ID, edit, []byte(" + print"))
	if b, _ := r.PrintCopy(m.ID); string(b) != "%PDF-1.7 edited + print" {
		t.Fatalf("print copy: %q", b)
	}
	r.SetEdit(m.ID, nil)
	if b, _ := r.PrintCopy(m.ID); b != nil {
		t.Fatalf("print copy of a state gone: %q", b)
	}
	r.Close(m.ID, "test")
	r.SetView(m.ID, 0, 4, []byte("x")) // ignored after close
	if rec := serve(r, "/doc/"+m.ID+"?view=4", nil); rec.Code != http.StatusNotFound {
		t.Fatalf("after close: %d", rec.Code)
	}
}

func TestFind(t *testing.T) {
	r := NewRegistry()
	p := writeFile(t, "a.pdf", minimalPDF)
	if isOpen(r, p) {
		t.Fatal("open before Open")
	}
	m, _ := r.Open(p, "test")
	link := filepath.Join(t.TempDir(), "link.pdf")
	os.Symlink(p, link)
	if !isOpen(r, p) || !isOpen(r, link) || isOpen(r, filepath.Join(filepath.Dir(p), "b.pdf")) {
		t.Fatal("Find")
	}
	r.Close(m.ID, "test")
	if isOpen(r, p) {
		t.Fatal("open after Close")
	}
}

// A document is served as it was signed only up to the offsets registered
// for it.
func TestUpTo(t *testing.T) {
	r := NewRegistry()
	p := writeFile(t, "a.pdf", minimalPDF+"% later revision\n%%EOF\n")
	m, err := r.Open(p, "test")
	if err != nil {
		t.Fatal(err)
	}
	n := int64(len(minimalPDF))
	if rec := serve(r, "/doc/"+m.ID+"?upto=10", nil); rec.Code != http.StatusBadRequest {
		t.Fatalf("unregistered offset: code %d", rec.Code)
	}
	r.SetRevisions(m.ID, []int64{n})
	if rec := serve(r, "/doc/"+m.ID+"?upto=10", nil); rec.Code != http.StatusBadRequest {
		t.Fatalf("other offset: code %d", rec.Code)
	}
	rec := serve(r, "/doc/"+m.ID+"?upto="+strconv.FormatInt(n, 10), nil)
	if rec.Code != http.StatusOK || rec.Body.String() != minimalPDF {
		t.Fatalf("upto: code %d body %q", rec.Code, rec.Body.String())
	}
}

// An unsaved state stands for the file until saved, and only the current
// one is served.
func TestEdit(t *testing.T) {
	r := NewRegistry()
	p := writeFile(t, "a.pdf", minimalPDF)
	m, err := r.Open(p, "test")
	if err != nil {
		t.Fatal(err)
	}
	edited := minimalPDF + "% edited\n"
	v := r.SetEdit(m.ID, []byte(edited))
	if rec := serve(r, fmt.Sprintf("/doc/%s?edit=%d", m.ID, v), nil); rec.Code != http.StatusOK || rec.Body.String() != edited {
		t.Fatalf("edit: code %d body %q", rec.Code, rec.Body.String())
	}
	if rec := serve(r, "/doc/"+m.ID, nil); rec.Code != http.StatusGone {
		t.Fatalf("file while edited: code %d", rec.Code)
	}
	src, err := r.Current(m.ID)
	if err != nil || src.Size != int64(len(edited)) {
		t.Fatalf("current %+v %v", src, err)
	}
	r.SetEdit(m.ID, []byte(edited+"% again\n"))
	if got := r.StateOf(m.ID); got.Changes != 2 || r.Unsaved(m.ID) != 2 {
		t.Fatalf("state %+v", got)
	}
	if rec := serve(r, fmt.Sprintf("/doc/%s?edit=%d", m.ID, v), nil); rec.Code != http.StatusGone {
		t.Fatalf("superseded edit: code %d", rec.Code)
	}
	_, version, _ := r.BytesAt(m.ID)
	if err := os.WriteFile(p, []byte(edited), 0o644); err != nil {
		t.Fatal(err)
	}
	r.Saved(m.ID, version)
	if got := r.StateOf(m.ID); got.Edit != 0 || got.Gen != 1 || r.Unsaved(m.ID) != 0 {
		t.Fatalf("after save %+v", got)
	}
	if rec := serve(r, "/doc/"+m.ID+"?gen=1", nil); rec.Code != http.StatusOK || rec.Body.String() != edited {
		t.Fatalf("saved: code %d body %q", rec.Code, rec.Body.String())
	}
	if m.Size != int64(len(edited)) {
		t.Errorf("meta size %d", m.Size)
	}
}

// An edit made from a state that changed meanwhile is refused.
func TestSetEditIf(t *testing.T) {
	r := NewRegistry()
	m, err := r.Open(writeFile(t, "a.pdf", minimalPDF), "test")
	if err != nil {
		t.Fatal(err)
	}
	data, v, err := r.BytesAt(m.ID)
	if err != nil || string(data) != minimalPDF {
		t.Fatal(string(data), err)
	}
	r.SetEdit(m.ID, []byte(minimalPDF+"% other\n")) // meanwhile
	if _, err := r.SetEditIf(m.ID, v, []byte(minimalPDF+"% mine\n")); !errors.Is(err, ErrChanged) {
		t.Errorf("stale edit: %v", err)
	}
	if got := string(r.Edit(m.ID)); got != minimalPDF+"% other\n" {
		t.Errorf("state %q", got)
	}
	_, v, _ = r.BytesAt(m.ID)
	if _, err := r.SetEditIf(m.ID, v, []byte(minimalPDF+"% mine\n")); err != nil {
		t.Error(err)
	}
	if id, ok := r.Find(m.Path); !ok || id != m.ID {
		t.Errorf("find %q %v", id, ok)
	}
}

// Save As: the unsaved state written elsewhere becomes the document's
// file, and its own file is left alone.
func TestSavedAs(t *testing.T) {
	r := NewRegistry()
	orig := writeFile(t, "a.pdf", minimalPDF)
	other := writeFile(t, "b.pdf", minimalPDF)
	m, err := r.Open(orig, "test")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := r.Open(other, "test"); err != nil {
		t.Fatal(err)
	}
	r.SetEdit(m.ID, []byte(minimalPDF+"% mine\n"))
	data, v, _ := r.BytesAt(m.ID)
	if err := r.SavedAs(m.ID, other, v); err == nil {
		t.Fatal("saved over a document open in another tab")
	}
	dest := filepath.Join(t.TempDir(), "c.pdf")
	if err := os.WriteFile(dest, data, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := r.SavedAs(m.ID, dest, v); err != nil {
		t.Fatal(err)
	}
	got, _ := r.Get(m.ID)
	if got.Path != dest || got.Name != "c.pdf" || r.Edit(m.ID) != nil || got.Size != int64(len(data)) {
		t.Fatalf("after save as: %+v, edit %v", got, r.Edit(m.ID) != nil)
	}
	if b, _ := os.ReadFile(orig); string(b) != minimalPDF {
		t.Fatal("the original file changed")
	}
}

// A document stays open while anyone holds it.
func TestHolders(t *testing.T) {
	r := NewRegistry()
	p := writeFile(t, "a.pdf", minimalPDF)
	m, err := r.Open(p, "organizer")
	if err != nil {
		t.Fatal(err)
	}
	if again, _ := r.Open(p, "tab"); again.ID != m.ID {
		t.Fatal("a second entry for the same file")
	}
	r.Close(m.ID, "organizer")
	if _, ok := r.Get(m.ID); !ok {
		t.Fatal("closed while a tab holds it")
	}
	r.Close(m.ID, "tab")
	if _, ok := r.Get(m.ID); ok {
		t.Fatal("still open")
	}
}

func isOpen(r *Registry, path string) bool {
	_, ok := r.Find(path)
	return ok
}
