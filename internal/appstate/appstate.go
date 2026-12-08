// Package appstate persists settings, recent files and their thumbnails in
// the user's config directory (~/Library/Application Support/Refulgo eSign on macOS).
package appstate

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/Refulgo/esign-app/internal/fsutil"
	"github.com/Refulgo/esign-app/internal/pdfwrite"
	"github.com/Refulgo/esign-app/internal/product"
	"github.com/Refulgo/esign-app/internal/vault"
)

const maxRecent = 20

// Settings the user can change. New fields must have a safe zero value or a
// default in DefaultSettings.
type Settings struct {
	VerifyOnOpen bool `json:"verifyOnOpen"`
	// ValidationProfile is the validation profile: "" (standard),
	// validate.ProfileLenient or validate.ProfileStrict.
	ValidationProfile string `json:"validationProfile"`
	// RequireTimestamp applies to the standard profile only.
	RequireTimestamp bool `json:"requireTimestamp"`
	// CheckRevocationOnline asks certificate authorities (OCSP, CRL) when a
	// signature carries no revocation data of its own.
	CheckRevocationOnline bool `json:"checkRevocationOnline"`
	// ValidationTime is the time signatures without a trusted timestamp are
	// checked at: "" for the signing time the signer claims (Acrobat's
	// default), ValidationTimeNow for the current time.
	ValidationTime string `json:"validationTime"`

	// Signing.
	// TSAURL is the RFC 3161 timestamp server; "" signs without a
	// timestamp. Its password, when it needs one, is in the Keychain.
	TSAURL      string `json:"tsaUrl"`
	TSAUsername string `json:"tsaUsername"`
	// EmbedValidationData adds the certificates' revocation status to a
	// new signature (long-term validation); it contacts the authorities.
	EmbedValidationData bool `json:"embedValidationData"`
	// ValidationDataInSignature puts it inside the signature, as Acrobat
	// does, instead of a DSS update after it (which later updates can
	// renew); off by default.
	ValidationDataInSignature bool   `json:"validationDataInSignature"`
	DefaultReason             string `json:"defaultReason"`
	DefaultLocation           string `json:"defaultLocation"`
	// SignatureScale is the handwritten signature's size in its part of the
	// appearance (pdfwrite.ClampScale), as last used.
	SignatureScale float64 `json:"signatureScale"`
	// P12Files are the .p12/.pfx identities the user added (paths only).
	P12Files []string `json:"p12Files"`
	// InitialsCorner is where initials go on the other pages, as last used
	// (sign.Placement's corners; "" for bottom-right).
	InitialsCorner string `json:"initialsCorner"`
	// KeepSigningHistory records each signature, validation data and
	// document timestamp in the signing history (history.json).
	KeepSigningHistory bool `json:"keepSigningHistory"`

	// Annotations.
	// AnnotationAuthor names the author of new comments; "" for none.
	AnnotationAuthor string `json:"annotationAuthor"`

	// Text recognition.
	// OCRLanguages are the languages text recognition expects, in Vision's
	// codes, as last chosen; none to let it detect them.
	OCRLanguages []string `json:"ocrLanguages"`

	// Updates.
	// CheckForUpdates asks the release feed for a newer version once a
	// day (product.UpdateFeedURL; nothing when it is not set).
	CheckForUpdates bool `json:"checkForUpdates"`

	// Tips.
	// FormsHintDismissed hides the notice that a document has form fields
	// to fill in, once closed: it is shown until then.
	FormsHintDismissed bool `json:"formsHintDismissed"`
}

// ValidationTimeNow checks every signature at the current time.
const ValidationTimeNow = "now"

func DefaultSettings() Settings {
	return Settings{VerifyOnOpen: true, CheckRevocationOnline: true, EmbedValidationData: true, KeepSigningHistory: true, CheckForUpdates: true, SignatureScale: pdfwrite.DefaultScale, P12Files: []string{}}
}

// recentEntry is what recent.json stores.
type recentEntry struct {
	Path     string    `json:"path"`
	Name     string    `json:"name"`
	OpenedAt time.Time `json:"openedAt"`
}

// RecentFile is one entry of the recent-files list, newest first, with its
// thumbnail state worked out when read.
type RecentFile struct {
	recentEntry
	HasThumb bool   `json:"hasThumb"`
	ThumbKey string `json:"thumbKey"`
}

// Store is safe for concurrent use.
type Store struct {
	dir       string
	mu        sync.Mutex
	settings  *Settings // read once, then kept in step with SetSettings
	listeners []func(old, new Settings)
	// private seals the files in PrivateDir (nil: plain).
	private *vault.Vault
}

// PrivateDir holds what says which documents the user worked on: the
// recent files list, its thumbnails and the signing history, sealed by
// the vault. The caller keeps it out of backups.
func (s *Store) PrivateDir() string { return s.path("private") }

// Subscribe calls fn after every SetSettings, outside the store's lock.
func (s *Store) Subscribe(fn func(old, new Settings)) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.listeners = append(s.listeners, fn)
}

// Open uses dir, creating it if needed (pass "" for the default
// location), and seals the private files with v (nil: plain, for tests).
func Open(dir string, v *vault.Vault) (*Store, error) {
	if dir == "" {
		base, err := os.UserConfigDir()
		if err != nil {
			return nil, err
		}
		dir = filepath.Join(base, product.Name)
	}
	if err := os.MkdirAll(filepath.Join(dir, "private", "thumbs"), 0o700); err != nil {
		return nil, err
	}
	return &Store{dir: dir, private: v}, nil
}

func (s *Store) Dir() string { return s.dir }

func (s *Store) Settings() Settings {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.settings == nil {
		v := DefaultSettings()
		fsutil.ReadJSON(s.path("settings.json"), &v)
		s.settings = &v
	}
	return *s.settings
}

func (s *Store) SetSettings(v Settings) error {
	old := s.Settings()
	s.mu.Lock()
	if err := fsutil.WriteJSON(s.path("settings.json"), v); err != nil {
		s.mu.Unlock()
		return err
	}
	s.settings = &v
	listeners := slices.Clone(s.listeners)
	s.mu.Unlock()
	for _, fn := range listeners {
		fn(old, v)
	}
	return nil
}

// Recent returns the list, dropping files that no longer exist.
func (s *Store) Recent() []RecentFile {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []RecentFile
	for _, e := range s.readRecent() {
		if _, err := os.Stat(e.Path); err != nil {
			continue
		}
		_, err := os.Stat(s.thumbPath(e.Path))
		out = append(out, RecentFile{recentEntry: e, HasThumb: err == nil, ThumbKey: ThumbKey(e.Path)})
	}
	return out
}

// RecordOpen moves path to the top of the list (adding it if needed).
func (s *Store) RecordOpen(path string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	list := slices.DeleteFunc(s.readRecent(), func(e recentEntry) bool { return e.Path == path })
	list = slices.Insert(list, 0, recentEntry{Path: path, Name: filepath.Base(path), OpenedAt: time.Now()})
	if len(list) > maxRecent {
		for _, old := range list[maxRecent:] {
			os.Remove(s.thumbPath(old.Path))
		}
		list = list[:maxRecent]
	}
	return s.private.WriteJSON(s.recentPath(), list)
}

// Signature returns the saved handwritten signature (signature.json), or
// nil.
func (s *Store) Signature() *pdfwrite.Drawing { return s.drawing("signature.json") }

// SetSignature saves the handwritten signature; nil removes it.
func (s *Store) SetSignature(v *pdfwrite.Drawing) error { return s.setDrawing("signature.json", v) }

// Initials returns the saved handwritten initials (initials.json), or nil.
func (s *Store) Initials() *pdfwrite.Drawing { return s.drawing("initials.json") }

// SetInitials saves the handwritten initials; nil removes them.
func (s *Store) SetInitials(v *pdfwrite.Drawing) error { return s.setDrawing("initials.json", v) }

func (s *Store) drawing(name string) *pdfwrite.Drawing {
	var v pdfwrite.Drawing
	fsutil.ReadJSON(s.path(name), &v)
	if v.Validate() != nil {
		return nil
	}
	return &v
}

func (s *Store) setDrawing(name string, v *pdfwrite.Drawing) error {
	if v == nil {
		if err := os.Remove(s.path(name)); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
		return nil
	}
	if err := v.Validate(); err != nil {
		return err
	}
	return fsutil.WriteJSON(s.path(name), v)
}

// ClearRecent empties the list and deletes its thumbnails.
func (s *Store) ClearRecent() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, e := range s.readRecent() {
		os.Remove(s.thumbPath(e.Path))
	}
	return s.private.WriteJSON(s.recentPath(), []recentEntry{})
}

// SaveThumbnail stores a PNG preview for path.
func (s *Store) SaveThumbnail(path string, png []byte) error {
	if len(png) < 8 || string(png[1:4]) != "PNG" {
		return errors.New("thumbnail is not a PNG")
	}
	return s.private.Write(s.thumbPath(path), png)
}

// RemoveThumbnail deletes path's preview, if any.
func (s *Store) RemoveThumbnail(path string) {
	os.Remove(s.thumbPath(path))
}

// ThumbMiddleware serves /thumb/{key}.png and passes other requests to next.
func (s *Store) ThumbMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		name, ok := strings.CutPrefix(req.URL.Path, "/thumb/")
		if !ok {
			next.ServeHTTP(w, req)
			return
		}
		// One file name, never a path: no separator, no parent reference.
		if strings.Contains(name, "/") || strings.Contains(name, "\\") || strings.Contains(name, "..") {
			http.NotFound(w, req)
			return
		}
		key := strings.TrimSuffix(name, ".png")
		if len(key) != 64 || strings.Trim(key, "0123456789abcdef") != "" {
			http.NotFound(w, req)
			return
		}
		png, err := s.private.Read(filepath.Join(s.thumbsDir(), name))
		if err != nil {
			http.NotFound(w, req)
			return
		}
		w.Header().Set("Cache-Control", "no-cache")
		w.Header().Set("Content-Type", "image/png")
		http.ServeContent(w, req, "", time.Time{}, bytes.NewReader(png))
	})
}

// ThumbKey is the file name (without .png) used for path's thumbnail.
func ThumbKey(path string) string {
	sum := sha256.Sum256([]byte(path))
	return hex.EncodeToString(sum[:])
}

func (s *Store) thumbPath(path string) string {
	return filepath.Join(s.thumbsDir(), ThumbKey(path)+".png")
}

func (s *Store) thumbsDir() string { return filepath.Join(s.PrivateDir(), "thumbs") }

func (s *Store) recentPath() string { return filepath.Join(s.PrivateDir(), "recent.json") }

func (s *Store) path(name string) string { return filepath.Join(s.dir, name) }

func (s *Store) readRecent() []recentEntry {
	var list []recentEntry
	if err := s.private.ReadJSON(s.recentPath(), &list); errors.Is(err, vault.ErrDamaged) {
		_ = vault.SetAside(s.recentPath()) // a locked one is never replaced
	}
	return list
}
