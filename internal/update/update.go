// Package update checks the app's release feed for a newer version and
// downloads its disk image. The feed (updates.json, product.UpdateFeedURL)
// describes the latest release:
//
//	{"version": "1.6.0", "url": "https://…/Refulgo-eSign-1.6.0.dmg",
//	 "sha256": "…", "size": 12345678, "appSize": 98765432, "minimumSystem": "13.0",
//	 "releasedAt": "2027-01-10T00:00:00Z", "notes": "…"}
//
// Everything is fetched over https; the image must match the feed's size
// and SHA-256, and Client.Verify (its code signature) before it is placed.
// Nothing about the user or the machine is sent but the app's version, in
// the User-Agent.
package update

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

const (
	maxFeed = 1 << 20
	// maxImage bounds the disk image, whatever the feed says.
	maxImage = 1 << 30
	// feedTimeout bounds a feed request.
	feedTimeout = 15 * time.Second
)

var (
	ErrInsecure = errors.New("updates are only fetched over https")
	// errNotFound is a 404: for the feed, nothing released yet.
	errNotFound = errors.New("the server answered 404 (not found)")
	ErrChecksum = errors.New("the download does not match the release's checksum")
	ErrTooLarge = errors.New("the download is larger than the release says")
	// ErrUnsigned is an image Client.Verify refused.
	ErrUnsigned = errors.New("the download is not signed by this app's developer")
	errFeed     = errors.New("the release feed is not readable")
)

// Release is the feed's latest release.
type Release struct {
	Version string `json:"version"`
	URL     string `json:"url"`
	SHA256  string `json:"sha256"`
	Size    int64  `json:"size"`
	// AppSize is the installed app's size in bytes (informational; 0 when
	// the feed leaves it out).
	AppSize       int64     `json:"appSize,omitempty"`
	MinimumSystem string    `json:"minimumSystem,omitempty"`
	ReleasedAt    time.Time `json:"releasedAt,omitzero"`
	Notes         string    `json:"notes,omitempty"`
}

// Client fetches the feed and the image; Agent is sent as User-Agent.
type Client struct {
	HTTP  *http.Client // nil: a client following https redirects only
	Agent string
	// System is the running macOS version ("" when unknown: not checked
	// against MinimumSystem). SystemVersion gives it.
	System string
	// Verify, when set, checks a downloaded image before it is placed
	// (its code signature); its refusal is ErrUnsigned.
	Verify func(path string) error
}

// defaultHTTP follows https redirects only.
var defaultHTTP = &http.Client{CheckRedirect: httpsOnly}

func (c *Client) http() *http.Client {
	if c.HTTP != nil {
		return c.HTTP
	}
	return defaultHTTP
}

// httpsOnly refuses a redirect away from https.
func httpsOnly(req *http.Request, via []*http.Request) error {
	if req.URL.Scheme != "https" {
		return ErrInsecure
	}
	if len(via) >= 10 {
		return errors.New("too many redirects")
	}
	return nil
}

func (c *Client) get(ctx context.Context, u string) (*http.Response, error) {
	if !isHTTPS(u) {
		return nil, ErrInsecure
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", c.Agent)
	resp, err := c.http().Do(req)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode == http.StatusNotFound {
		resp.Body.Close()
		return nil, errNotFound
	}
	if resp.StatusCode != http.StatusOK {
		resp.Body.Close()
		return nil, fmt.Errorf("the server answered %d", resp.StatusCode)
	}
	return resp, nil
}

func isHTTPS(u string) bool {
	p, err := url.Parse(u)
	return err == nil && p.Scheme == "https" && p.Host != ""
}

// Check reads the feed at feedURL and returns its release when it is newer
// than current and runs on this system; nil when there is none.
func (c *Client) Check(ctx context.Context, feedURL, current string) (*Release, error) {
	ctx, cancel := context.WithTimeout(ctx, feedTimeout)
	defer cancel()
	resp, err := c.get(ctx, feedURL)
	if errors.Is(err, errNotFound) {
		// No release carries a feed yet (GitHub's latest/download answers
		// 404 until one does).
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(io.LimitReader(resp.Body, maxFeed+1))
	if err != nil {
		return nil, err
	}
	if len(b) > maxFeed {
		return nil, fmt.Errorf("%w: too large", errFeed)
	}
	var r Release
	if err := json.Unmarshal(b, &r); err != nil {
		return nil, fmt.Errorf("%w: %v", errFeed, err)
	}
	if r.Version == "" {
		return nil, nil // an empty feed ({}): nothing released yet
	}
	if _, err := r.valid(); err != nil {
		return nil, err
	}
	newer, err := Newer(r.Version, current)
	if err != nil || !newer {
		return nil, err
	}
	if r.MinimumSystem != "" && c.System != "" {
		if older, err := Newer(r.MinimumSystem, c.System); err == nil && older {
			return nil, nil // needs a newer macOS than this one
		}
	}
	return &r, nil
}

// valid checks the feed's release and returns the image's file name.
func (r Release) valid() (string, error) {
	u, err := url.Parse(r.URL)
	if err != nil || u.Scheme != "https" || u.Host == "" {
		return "", ErrInsecure
	}
	sum, err := hex.DecodeString(r.SHA256)
	switch {
	case !strings.EqualFold(path.Ext(u.Path), ".dmg"):
		return "", fmt.Errorf("%w: the download is not a disk image", errFeed)
	case err != nil || len(sum) != sha256.Size:
		return "", fmt.Errorf("%w: no SHA-256 checksum", errFeed)
	case r.Size <= 0 || r.Size > maxImage:
		return "", fmt.Errorf("%w: no size, or too large", errFeed)
	}
	if _, err := parse(r.Version); err != nil {
		return "", fmt.Errorf("%w: %v", errFeed, err)
	}
	return path.Base(u.Path), nil
}

// Newer reports whether version a is above b (MAJOR.MINOR.PATCH, numbers;
// missing parts are 0, a "v" prefix and a "-suffix" are ignored).
func Newer(a, b string) (bool, error) {
	va, err := parse(a)
	if err != nil {
		return false, err
	}
	vb, err := parse(b)
	if err != nil {
		return false, err
	}
	for i := range va {
		if va[i] != vb[i] {
			return va[i] > vb[i], nil
		}
	}
	return false, nil
}

func parse(v string) ([3]int, error) {
	var out [3]int
	s := strings.TrimPrefix(strings.TrimSpace(v), "v")
	s, _, _ = strings.Cut(s, "-")
	parts := strings.Split(s, ".")
	if s == "" || len(parts) > 3 {
		return out, fmt.Errorf("not a version: %q", v)
	}
	for i, p := range parts {
		n, err := strconv.Atoi(p)
		if err != nil || n < 0 {
			return out, fmt.Errorf("not a version: %q", v)
		}
		out[i] = n
	}
	return out, nil
}

// Download saves the release's disk image in dir, named after the
// download ("Refulgo-eSign-1.6.0.dmg", numbered when that file exists), once
// its size and SHA-256 match the feed's and Verify, when set, accepts it.
// progress is told the bytes received so far. Nothing is left in dir on
// failure.
func (c *Client) Download(ctx context.Context, r Release, dir string, progress func(received, total int64)) (string, error) {
	name, err := r.valid()
	if err != nil {
		return "", err
	}
	resp, err := c.get(ctx, r.URL)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	if resp.ContentLength > r.Size {
		return "", ErrTooLarge
	}
	part, err := os.CreateTemp(dir, ".update-*.part")
	if err != nil {
		return "", err
	}
	defer func() {
		part.Close()
		os.Remove(part.Name()) // the image is linked under its name by then
	}()
	h := sha256.New()
	counted := &counter{total: r.Size, progress: progress}
	got, err := io.Copy(io.MultiWriter(part, h, counted), io.LimitReader(resp.Body, r.Size+1))
	if err != nil {
		return "", err
	}
	if got > r.Size {
		return "", ErrTooLarge
	}
	want, _ := hex.DecodeString(r.SHA256)
	if got != r.Size || !bytes.Equal(h.Sum(nil), want) {
		return "", ErrChecksum
	}
	if err := part.Close(); err != nil {
		return "", err
	}
	if c.Verify != nil {
		if err := c.Verify(part.Name()); err != nil {
			return "", fmt.Errorf("%w: %v", ErrUnsigned, err)
		}
	}
	return place(part.Name(), dir, name)
}

// counter tells progress the bytes written through it.
type counter struct {
	got, total int64
	progress   func(received, total int64)
}

func (c *counter) Write(p []byte) (int, error) {
	c.got += int64(len(p))
	if c.progress != nil {
		c.progress(c.got, c.total)
	}
	return len(p), nil
}

// place links the file at tmp as name in dir (name-2.dmg, … when taken),
// never replacing a file.
func place(tmp, dir, name string) (string, error) {
	name = filepath.Base(filepath.Clean("/" + name))
	ext := filepath.Ext(name)
	stem := strings.TrimSuffix(name, ext)
	for n := 1; n < 1000; n++ {
		out := filepath.Join(dir, name)
		if n > 1 {
			out = filepath.Join(dir, fmt.Sprintf("%s-%d%s", stem, n, ext))
		}
		err := os.Link(tmp, out)
		if err == nil {
			return out, nil
		}
		if !errors.Is(err, os.ErrExist) {
			return "", err
		}
	}
	return "", errors.New("no free name for the download")
}
