package update

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestNewer(t *testing.T) {
	for _, c := range []struct {
		a, b string
		want bool
	}{
		{"1.6.0", "1.5.0", true},
		{"1.5.0", "1.5.0", false},
		{"1.4.9", "1.5.0", false},
		{"2.0", "1.99.99", true},
		{"v1.10.0", "1.9.0", true},
		{"1.5.1-beta", "1.5.0", true},
	} {
		got, err := Newer(c.a, c.b)
		if err != nil || got != c.want {
			t.Errorf("Newer(%q, %q) = %v, %v", c.a, c.b, got, err)
		}
	}
	for _, bad := range []string{"", "1.x", "1.2.3.4", "-1"} {
		if _, err := Newer(bad, "1.0.0"); err == nil {
			t.Errorf("Newer(%q) accepted", bad)
		}
	}
}

// server serves the feed rel at /updates.json and image at /Refulgo-eSign.dmg.
func server(t *testing.T, rel func(base string) Release, image []byte) (*httptest.Server, *Client) {
	t.Helper()
	var srv *httptest.Server
	srv = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/updates.json":
			if !strings.HasPrefix(r.Header.Get("User-Agent"), "Refulgo-eSign/") {
				http.Error(w, "agent", http.StatusForbidden)
				return
			}
			json.NewEncoder(w).Encode(rel(srv.URL))
		case "/Refulgo-eSign.dmg":
			w.Write(image)
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(srv.Close)
	return srv, &Client{HTTP: srv.Client(), Agent: "Refulgo-eSign/1.5.0", System: "14.0"}
}

func release(image []byte) func(string) Release {
	sum := sha256.Sum256(image)
	return func(base string) Release {
		return Release{Version: "1.6.0", URL: base + "/Refulgo-eSign.dmg", SHA256: hex.EncodeToString(sum[:]), Size: int64(len(image)), MinimumSystem: "13.0"}
	}
}

func TestCheck(t *testing.T) {
	image := []byte("disk image")
	srv, c := server(t, release(image), image)
	ctx := context.Background()
	r, err := c.Check(ctx, srv.URL+"/updates.json", "1.5.0")
	if err != nil || r == nil || r.Version != "1.6.0" {
		t.Fatalf("Check = %+v, %v", r, err)
	}
	for _, cur := range []string{"1.6.0", "1.7.0"} {
		if r, err := c.Check(ctx, srv.URL+"/updates.json", cur); err != nil || r != nil {
			t.Errorf("Check from %s = %+v, %v", cur, r, err)
		}
	}
	c.System = "12.7"
	if r, err := c.Check(ctx, srv.URL+"/updates.json", "1.5.0"); err != nil || r != nil {
		t.Errorf("Check on an older system = %+v, %v", r, err)
	}
	if _, err := c.Check(ctx, strings.Replace(srv.URL, "https:", "http:", 1)+"/updates.json", "1.5.0"); !errors.Is(err, ErrInsecure) {
		t.Errorf("http feed: %v", err)
	}
}

func TestCheckRefusesBadFeeds(t *testing.T) {
	image := []byte("disk image")
	for name, edit := range map[string]func(*Release){
		"http image": func(r *Release) { r.URL = strings.Replace(r.URL, "https:", "http:", 1) },
		"not a dmg":  func(r *Release) { r.URL = strings.TrimSuffix(r.URL, ".dmg") + ".zip" },
		"no sum":     func(r *Release) { r.SHA256 = "" },
		"no size":    func(r *Release) { r.Size = 0 },
		"huge":       func(r *Release) { r.Size = maxImage + 1 },
		"version":    func(r *Release) { r.Version = "next" },
	} {
		base := release(image)
		srv, c := server(t, func(u string) Release { r := base(u); edit(&r); return r }, image)
		if r, err := c.Check(context.Background(), srv.URL+"/updates.json", "1.5.0"); err == nil {
			t.Errorf("%s: accepted %+v", name, r)
		}
	}
}

func TestDownload(t *testing.T) {
	image := []byte(strings.Repeat("disk image ", 50000))
	srv, c := server(t, release(image), image)
	r, err := c.Check(context.Background(), srv.URL+"/updates.json", "1.5.0")
	if err != nil || r == nil {
		t.Fatal(r, err)
	}
	dir := t.TempDir()
	var last int64
	out, err := c.Download(context.Background(), *r, dir, func(got, total int64) { last = got })
	if err != nil {
		t.Fatal(err)
	}
	if filepath.Base(out) != "Refulgo-eSign.dmg" || last != int64(len(image)) {
		t.Fatalf("out %s, progress %d", out, last)
	}
	if b, _ := os.ReadFile(out); string(b) != string(image) {
		t.Fatal("content differs")
	}
	// Again: a new name, the first file kept.
	out2, err := c.Download(context.Background(), *r, dir, nil)
	if err != nil || filepath.Base(out2) != "Refulgo-eSign-2.dmg" {
		t.Fatalf("second download %s, %v", out2, err)
	}
	onlyImages(t, dir, 2)
}

func TestDownloadMismatch(t *testing.T) {
	image := []byte("disk image")
	for name, edit := range map[string]func(*Release){
		"checksum": func(r *Release) { r.SHA256 = strings.Repeat("00", 32) },
		"larger":   func(r *Release) { r.Size-- },
		"smaller":  func(r *Release) { r.Size++ },
	} {
		srv, c := server(t, release(image), image)
		r := release(image)(srv.URL)
		edit(&r)
		dir := t.TempDir()
		_, err := c.Download(context.Background(), r, dir, nil)
		if !errors.Is(err, ErrChecksum) && !errors.Is(err, ErrTooLarge) {
			t.Errorf("%s: %v", name, err)
		}
		onlyImages(t, dir, 0)
	}
}

// onlyImages checks dir holds n files, no partial download among them.
func onlyImages(t *testing.T, dir string, n int) {
	t.Helper()
	ents, _ := os.ReadDir(dir)
	if len(ents) != n {
		var names []string
		for _, e := range ents {
			names = append(names, e.Name())
		}
		t.Fatalf("dir holds %v, want %d images", names, n)
	}
}

func TestDownloadVerify(t *testing.T) {
	image := []byte("disk image")
	srv, c := server(t, release(image), image)
	r := release(image)(srv.URL)
	dir := t.TempDir()
	c.Verify = func(string) error { return errors.New("not signed") }
	if _, err := c.Download(context.Background(), r, dir, nil); !errors.Is(err, ErrUnsigned) {
		t.Fatalf("refused image: %v", err)
	}
	onlyImages(t, dir, 0)
	c.Verify = func(p string) error {
		if b, _ := os.ReadFile(p); string(b) != string(image) {
			return errors.New("not the image")
		}
		return nil
	}
	if _, err := c.Download(context.Background(), r, dir, nil); err != nil {
		t.Fatal(err)
	}
	onlyImages(t, dir, 1)
}

func TestCheckEmptyFeed(t *testing.T) {
	srv, c := server(t, func(string) Release { return Release{} }, nil)
	if r, err := c.Check(context.Background(), srv.URL+"/updates.json", "1.0.0"); err != nil || r != nil {
		t.Fatalf("empty feed: %+v, %v", r, err)
	}
}

// No release carries a feed yet: GitHub answers 404, which is no update,
// not an error. Other failures still are.
func TestCheckNoFeedYet(t *testing.T) {
	status := http.StatusNotFound
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(status) }))
	defer srv.Close()
	c := &Client{HTTP: srv.Client(), Agent: "Refulgo-eSign/1.5.0"}
	if r, err := c.Check(context.Background(), srv.URL+"/updates.json", "1.0.0"); err != nil || r != nil {
		t.Fatalf("404: %+v, %v", r, err)
	}
	status = http.StatusInternalServerError
	if _, err := c.Check(context.Background(), srv.URL+"/updates.json", "1.0.0"); err == nil {
		t.Fatal("500 taken for no update")
	}
}
