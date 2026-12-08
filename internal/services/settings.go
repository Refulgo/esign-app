package services

import (
	"errors"
	"fmt"
	"log/slog"
	"os"
	"time"

	"github.com/Refulgo/esign-app/internal/appstate"
	"github.com/Refulgo/esign-app/internal/erase"
	"github.com/Refulgo/esign-app/internal/logging"
	"github.com/Refulgo/esign-app/internal/macos"
	"github.com/Refulgo/esign-app/internal/pdfread"
	"github.com/Refulgo/esign-app/internal/pdfwrite"
	"github.com/Refulgo/esign-app/internal/product"
	"github.com/Refulgo/esign-app/internal/sign/keychain"
	"github.com/Refulgo/esign-app/internal/sketch"
	"github.com/wailsapp/wails/v3/pkg/application"
)

// SettingsService exposes settings and the recent-files list.
type SettingsService struct {
	State *appstate.Store
}

func (s *SettingsService) Get() appstate.Settings {
	return s.State.Settings()
}

// Update saves the settings. Validations they affect rerun by themselves
// (ValidationService subscribes to settings changes).
func (s *SettingsService) Update(v appstate.Settings) error {
	return s.State.SetSettings(v)
}

// DismissFormsHint stops showing the notice that a document has form fields
// to fill in.
func (s *SettingsService) DismissFormsHint() error {
	v := s.State.Settings()
	if v.FormsHintDismissed {
		return nil
	}
	v.FormsHintDismissed = true
	return s.State.SetSettings(v)
}

func (s *SettingsService) Recent() []appstate.RecentFile {
	return s.State.Recent()
}

// Signature returns the saved handwritten signature, or nil.
func (s *SettingsService) Signature() *pdfwrite.Drawing {
	return s.State.Signature()
}

// SetSignature saves the handwritten signature; nil removes it.
func (s *SettingsService) SetSignature(v *pdfwrite.Drawing) error {
	return s.State.SetSignature(v)
}

// Initials returns the saved handwritten initials, or nil.
func (s *SettingsService) Initials() *pdfwrite.Drawing {
	return s.State.Initials()
}

// SetInitials saves the handwritten initials; nil removes them.
func (s *SettingsService) SetInitials(v *pdfwrite.Drawing) error {
	return s.State.SetInitials(v)
}

// EventSketch carries a sketch drawn on an iPhone or iPad
// (SketchFromDevice), traced into a drawing.
const EventSketch = "sketch:received"

func init() {
	application.RegisterEvent[SketchResult](EventSketch)
}

// SketchResult is a drawing traced from a device's sketch, for the pad of
// Kind ("signature" or "initials"), or why there is none: Error is
// "cancelled" (no device chosen), "no-ink" (nothing drawn), "unreadable"
// (not a picture) or "too-complex".
type SketchResult struct {
	Kind    string            `json:"kind"`
	Drawing *pdfwrite.Drawing `json:"drawing,omitempty"`
	Error   string            `json:"error,omitempty"`
}

// SketchFromDevice shows the Continuity Camera menu below r (the button's
// place) to draw the signature or initials (kind, echoed in the result)
// on an iPhone or iPad, for a pad of width × height. It returns at once;
// the drawing comes as an EventSketch, which the pad shows until the user
// saves it.
func (s *SettingsService) SketchFromDevice(kind string, width, height float64, r macos.Rect) error {
	if !(width > 0 && width <= 4000 && height > 0 && height <= 4000) {
		return fmt.Errorf("pad size %v × %v out of range", width, height)
	}
	return macos.SketchMenu(r, func(sk macos.Sketch, err error) {
		res := SketchResult{Kind: kind}
		if err == nil {
			res.Drawing, err = sketch.Trace(sk.Gray, sk.Width, sk.Height, width, height)
		}
		switch {
		case err == nil:
		case errors.Is(err, macos.ErrSketchCancelled):
			res.Error = "cancelled"
		case errors.Is(err, sketch.ErrNoInk):
			res.Error = "no-ink"
		case errors.Is(err, sketch.ErrTooComplex):
			res.Error = "too-complex"
		default: // not a picture, or one Trace cannot read
			res.Error = "unreadable"
		}
		slog.Info("sketch", "kind", kind, "error", res.Error)
		if app := application.Get(); app != nil {
			app.Event.Emit(EventSketch, res)
		}
	})
}

// DefaultViewer says which app opens PDF documents.
type DefaultViewer struct {
	IsDefault bool   `json:"isDefault"` // Refulgo eSign
	App       string `json:"app"`       // the app's name ("" when unknown)
	IsPreview bool   `json:"isPreview"`
}

// DefaultViewer reads which app opens PDF documents.
func (s *SettingsService) DefaultViewer() DefaultViewer {
	id, name := macos.DefaultPDFApp()
	return DefaultViewer{IsDefault: id == product.BundleID, App: name, IsPreview: id == macos.PreviewBundleID}
}

// MakeDefaultViewer makes Refulgo eSign open PDF documents (macOS asks to
// confirm; keeping the current app is no error).
func (s *SettingsService) MakeDefaultViewer() error {
	return setViewer(product.BundleID)
}

// About describes the app for Settings › About: its version, the license
// of its source code and where that code is ("" when not set).
type About struct {
	Version   string `json:"version"`
	License   string `json:"license"`
	SourceURL string `json:"sourceUrl"`
}

// About returns the app's version, license and source code address.
func (s *SettingsService) About() About {
	return About{Version: product.Version, License: product.License, SourceURL: product.SourceURL}
}

// RestorePreview makes Preview open PDF documents again.
func (s *SettingsService) RestorePreview() error {
	return setViewer(macos.PreviewBundleID)
}

func setViewer(bundleID string) error {
	err := macos.SetDefaultPDFApp(bundleID)
	switch {
	case errors.Is(err, macos.ErrKept):
		return nil
	case errors.Is(err, macos.ErrAppNotFound) && bundleID == product.BundleID:
		return errors.New("Refulgo eSign can be made the default app once it is installed (in Applications)")
	}
	return err
}

// ClearRecent empties the recent-files list (the files are left alone).
func (s *SettingsService) ClearRecent() error {
	return s.State.ClearRecent()
}

// SaveThumbnail stores a PNG preview of a recent file's first page. A file
// with an open password gets none (one kept from before is deleted): its
// page would show on the Home screen without the password.
func (s *SettingsService) SaveThumbnail(path string, png []byte) error {
	f, size, err := openSized(path)
	if err != nil {
		return err
	}
	defer f.Close()
	if pdfread.NeedsPassword(f, size) {
		s.State.RemoveThumbnail(path)
		return nil
	}
	return s.State.SaveThumbnail(path, png)
}

// EraseAllDataAndQuit removes everything the app keeps (settings, recent
// files, the handwritten signature, trusted certificates, the EU list cache,
// logs, the timestamp server password, the signing history and the key that
// seals it, webview data and caches), then quits.
// The user's PDFs, signed copies and identities are not touched. The folders
// are removed once the app has exited, since it uses them until then.
func (s *SettingsService) EraseAllDataAndQuit() error {
	home, err := os.UserHomeDir()
	if err != nil {
		return err
	}
	logDir, err := logging.Dir()
	if err != nil {
		return err
	}
	plan, err := erase.For(home, s.State.Dir(), logDir, erase.Names(product.BundleID)...)
	if err != nil {
		return err
	}
	if err := keychain.DeleteTSAPasswords(); err != nil {
		return err
	}
	if err := erase.After(os.Getpid(), plan); err != nil {
		return fmt.Errorf("the data could not be erased: %w", err)
	}
	// The data key goes last: deleted while the files it seals stayed (the
	// erase failing to start), they could never be opened again. Once the
	// erase is under way, a key left behind is harmless.
	if err := keychain.DeleteDataKey(); err != nil {
		slog.Warn("erase-data-key", "err", err)
	}
	slog.Info("erasing all data and quitting")
	go func() {
		time.Sleep(200 * time.Millisecond) // let this call answer first
		application.Get().Quit()
	}()
	return nil
}
