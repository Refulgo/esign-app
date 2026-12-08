package appstate

import (
	"bytes"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/Refulgo/esign-app/internal/pdfwrite"
	"github.com/Refulgo/esign-app/internal/vault"
)

func newStore(t *testing.T) *Store {
	t.Helper()
	s, err := Open(t.TempDir(), nil)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func touch(t *testing.T, dir, name string) string {
	t.Helper()
	p := filepath.Join(dir, name)
	if err := os.WriteFile(p, []byte("%PDF-1.4"), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestSettingsRoundTripAndDefaults(t *testing.T) {
	s := newStore(t)
	if got := s.Settings(); !reflect.DeepEqual(got, DefaultSettings()) {
		t.Fatalf("defaults: %+v", got)
	}
	want := Settings{VerifyOnOpen: false, RequireTimestamp: true}
	if err := s.SetSettings(want); err != nil {
		t.Fatal(err)
	}
	if got := s.Settings(); !reflect.DeepEqual(got, want) {
		t.Fatalf("round trip: %+v", got)
	}
}

func TestCorruptFilesFallBackToDefaults(t *testing.T) {
	s := newStore(t)
	os.WriteFile(filepath.Join(s.Dir(), "settings.json"), []byte("{not json"), 0o600)
	os.WriteFile(filepath.Join(s.PrivateDir(), "recent.json"), []byte("[{"), 0o600)
	if got := s.Settings(); !reflect.DeepEqual(got, DefaultSettings()) {
		t.Fatalf("settings: %+v", got)
	}
	if got := s.Recent(); len(got) != 0 {
		t.Fatalf("recent: %+v", got)
	}
}

func TestRecentOrderDedupeCapAndPrune(t *testing.T) {
	s := newStore(t)
	files := t.TempDir()
	a, b := touch(t, files, "a.pdf"), touch(t, files, "b.pdf")

	s.RecordOpen(a)
	s.RecordOpen(b)
	s.RecordOpen(a)
	got := s.Recent()
	if len(got) != 2 || got[0].Path != a || got[1].Path != b {
		t.Fatalf("order/dedupe: %+v", got)
	}

	for i := 0; i < maxRecent+5; i++ {
		s.RecordOpen(touch(t, files, fmt.Sprintf("f%d.pdf", i)))
	}
	if got := s.Recent(); len(got) != maxRecent {
		t.Fatalf("cap: %d entries", len(got))
	}

	os.Remove(filepath.Join(files, fmt.Sprintf("f%d.pdf", maxRecent+4)))
	if got := s.Recent(); len(got) != maxRecent-1 {
		t.Fatalf("prune: %d entries", len(got))
	}
}

func TestThumbnails(t *testing.T) {
	sealed, err := Open(t.TempDir(), vault.New(func() ([]byte, error) { return bytes.Repeat([]byte{3}, 32), nil }))
	if err != nil {
		t.Fatal(err)
	}
	for name, s := range map[string]*Store{"plain": newStore(t), "sealed": sealed} {
		t.Run(name, func(t *testing.T) { testThumbnails(t, s) })
	}
}

func testThumbnails(t *testing.T, s *Store) {
	p := touch(t, t.TempDir(), "a.pdf")
	s.RecordOpen(p)
	if err := s.SaveThumbnail(p, []byte("not a png")); err == nil {
		t.Fatal("non-PNG accepted")
	}
	png := []byte("\x89PNG\r\n\x1a\nrest")
	if err := s.SaveThumbnail(p, png); err != nil {
		t.Fatal(err)
	}
	r := s.Recent()[0]
	if !r.HasThumb || r.ThumbKey != ThumbKey(p) {
		t.Fatalf("recent entry: %+v", r)
	}

	h := s.ThumbMiddleware(http.NotFoundHandler())
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/thumb/"+r.ThumbKey+".png", nil))
	if rec.Code != http.StatusOK || rec.Body.String() != string(png) {
		t.Fatalf("serve: %d", rec.Code)
	}
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/thumb/../settings.json", nil))
	if rec.Code != http.StatusNotFound {
		t.Fatalf("traversal: %d", rec.Code)
	}
}

func TestClearRecent(t *testing.T) {
	s := newStore(t)
	p := touch(t, t.TempDir(), "a.pdf")
	s.RecordOpen(p)
	if err := s.SaveThumbnail(p, []byte("\x89PNG\r\n\x1a\nrest")); err != nil {
		t.Fatal(err)
	}
	if err := s.ClearRecent(); err != nil {
		t.Fatal(err)
	}
	if got := s.Recent(); len(got) != 0 {
		t.Fatalf("recent: %+v", got)
	}
	if _, err := os.Stat(s.thumbPath(p)); !os.IsNotExist(err) {
		t.Fatalf("thumbnail kept: %v", err)
	}
	if _, err := os.Stat(p); err != nil {
		t.Fatalf("the file itself was touched: %v", err)
	}
}

func TestSignature(t *testing.T) {
	s := newStore(t)
	if s.Signature() != nil {
		t.Fatal("a signature before one was drawn")
	}
	sig := &pdfwrite.Drawing{Width: 500, Height: 200, Strokes: [][][2]float64{{{10, 10}, {20, 30}}, {{40, 40}}}}
	if err := s.SetSignature(sig); err != nil {
		t.Fatal(err)
	}
	if got := s.Signature(); !reflect.DeepEqual(got, sig) {
		t.Fatalf("round trip: %+v", got)
	}
	for name, bad := range map[string]*pdfwrite.Drawing{
		"empty":       {Width: 500, Height: 200},
		"outside":     {Width: 500, Height: 200, Strokes: [][][2]float64{{{600, 10}}}},
		"no pad size": {Strokes: [][][2]float64{{{0, 0}}}},
	} {
		if s.SetSignature(bad) == nil {
			t.Errorf("%s accepted", name)
		}
	}
	if err := s.SetSignature(nil); err != nil || s.Signature() != nil {
		t.Fatalf("remove: %v", err)
	}
	if err := s.SetSignature(nil); err != nil {
		t.Fatalf("remove twice: %v", err)
	}
}

// Settings, the recent list and the handwritten signature are the user's
// alone.
func TestFilesArePrivate(t *testing.T) {
	s := newStore(t)
	if err := s.SetSettings(DefaultSettings()); err != nil {
		t.Fatal(err)
	}
	s.RecordOpen(touch(t, t.TempDir(), "a.pdf"))
	if err := s.SetSignature(&pdfwrite.Drawing{Width: 10, Height: 10, Strokes: [][][2]float64{{{1, 1}}}}); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"settings.json", "private/recent.json", "signature.json"} {
		st, err := os.Stat(filepath.Join(s.Dir(), name))
		if err != nil || st.Mode().Perm() != 0o600 {
			t.Errorf("%s: %v %v", name, st.Mode().Perm(), err)
		}
	}
}

func TestThumbNames(t *testing.T) {
	h := newStore(t).ThumbMiddleware(http.NotFoundHandler())
	for _, p := range []string{"/thumb/../settings.json", "/thumb/a/b.png", `/thumb/..\x.png`, "/thumb/" + strings.Repeat("g", 64) + ".png"} {
		req := httptest.NewRequest(http.MethodGet, "/thumb/x.png", nil)
		req.URL.Path = p
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusNotFound {
			t.Errorf("%s: %d", p, rec.Code)
		}
	}
}
