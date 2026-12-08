package services

import (
	"context"
	"errors"
	"log/slog"
	"os"
	"os/exec"
	"path/filepath"
	"sync"
	"time"

	"github.com/Refulgo/esign-app/internal/appstate"
	"github.com/Refulgo/esign-app/internal/fsutil"
	"github.com/Refulgo/esign-app/internal/macos"
	"github.com/Refulgo/esign-app/internal/product"
	"github.com/Refulgo/esign-app/internal/update"
	"github.com/wailsapp/wails/v3/pkg/application"
)

// EventUpdateStatus carries every change of UpdateStatus.
const EventUpdateStatus = "update:status"

func init() {
	application.RegisterEvent[UpdateStatus](EventUpdateStatus)
}

const (
	// updateEvery is how often the feed is read while checks are on.
	updateEvery = 24 * time.Hour
	// updateFirst is the wait before the first check after launch.
	updateFirst = 30 * time.Second
)

// UpdateStatus is what the update dialog and Settings show.
type UpdateStatus struct {
	// Configured is false while the build has no release feed.
	Configured bool   `json:"configured"`
	Current    string `json:"current"`
	Checking   bool   `json:"checking"`
	// LastCheck is when the feed was last read.
	LastCheck *time.Time `json:"lastCheck"`
	// Available is a newer release, nil when there is none. Skipped is
	// set when the user chose to skip it (no notice; still shown when they
	// check by hand).
	Available *update.Release `json:"available"`
	Skipped   bool            `json:"skipped"`
	Error     string          `json:"error"`
	Download  UpdateDownload  `json:"download"`
}

// UpdateDownload is the disk image's download.
type UpdateDownload struct {
	// State: "", downloading, done, failed.
	State    string `json:"state"`
	Received int64  `json:"received"`
	// Path is the disk image, once done.
	Path string `json:"path"`
	// Verified is set when its signature was checked against this app's
	// developer; a development build checks the checksum only.
	Verified bool   `json:"verified"`
	Error    string `json:"error"`
}

// updateState is what is kept between runs (update-check.json).
type updateState struct {
	LastCheck time.Time `json:"lastCheck"`
	Skipped   string    `json:"skipped"`
}

// UpdateService checks the release feed (product.UpdateFeedURL) once a day
// and on request, and downloads a newer version's disk image for the user
// to install.
type UpdateService struct {
	State *appstate.Store

	mu sync.Mutex
	// status is what changes while running; LastCheck and Skipped come
	// from kept (Status).
	status UpdateStatus
	kept   updateState
	cancel context.CancelFunc // the download running
	stop   chan struct{}
	client *update.Client
	// verified: the client checks the image's signature (this app has a
	// team; a development build checks the checksum only).
	verified bool
}

func (s *UpdateService) statePath() string { return filepath.Join(s.State.Dir(), "update-check.json") }

// ServiceStartup reads the feed shortly after launch, then once a day,
// while checking is on.
func (s *UpdateService) ServiceStartup(context.Context, application.ServiceOptions) error {
	s.status = UpdateStatus{Configured: product.UpdateFeedURL != "", Current: product.Version}
	s.stop = make(chan struct{})
	if !s.status.Configured {
		return nil
	}
	s.client = &update.Client{Agent: "Refulgo-eSign/" + product.Version, System: update.SystemVersion()}
	if team := macos.TeamID(); team != "" {
		s.client.Verify = func(path string) error { return macos.VerifySigned(path, team) }
		s.verified = true
	}
	fsutil.ReadJSON(s.statePath(), &s.kept)
	go func() {
		select {
		case <-s.stop:
			return
		case <-time.After(updateFirst):
		}
		s.checkIfDue()
		tick := time.NewTicker(time.Hour)
		defer tick.Stop()
		for {
			select {
			case <-s.stop:
				return
			case <-tick.C:
				s.checkIfDue()
			}
		}
	}()
	return nil
}

// ServiceShutdown stops the daily check and a download.
func (s *UpdateService) ServiceShutdown() error {
	if s.stop != nil {
		close(s.stop)
	}
	s.CancelDownload()
	return nil
}

func (s *UpdateService) checkIfDue() {
	if !s.State.Settings().CheckForUpdates {
		return
	}
	s.mu.Lock()
	due := time.Since(s.kept.LastCheck) >= updateEvery
	s.mu.Unlock()
	if due {
		s.check()
	}
}

// Status is the current state.
func (s *UpdateService) Status() UpdateStatus {
	s.mu.Lock()
	defer s.mu.Unlock()
	st := s.status
	if !s.kept.LastCheck.IsZero() {
		t := s.kept.LastCheck
		st.LastCheck = &t
	}
	st.Skipped = st.Available != nil && st.Available.Version == s.kept.Skipped
	return st
}

// Check reads the feed now (Help › Check for Updates…), whether checking
// is on or not; the result comes as EventUpdateStatus.
func (s *UpdateService) Check() { s.check() }

func (s *UpdateService) check() {
	s.mu.Lock()
	if !s.status.Configured || s.status.Checking {
		s.mu.Unlock()
		return
	}
	s.status.Checking, s.status.Error = true, ""
	s.mu.Unlock()
	s.changed()

	rel, err := s.client.Check(context.Background(), product.UpdateFeedURL, product.Version)

	s.mu.Lock()
	s.status.Checking = false
	if err != nil {
		slog.Warn("update-check", "err", err)
		s.status.Error = "The update server could not be reached or its answer was not readable."
	} else {
		s.kept.LastCheck = time.Now()
		if rel == nil || s.status.Available == nil || s.status.Available.Version != rel.Version {
			// Another release (or none): an earlier download is not it.
			if s.status.Download.State != "downloading" {
				s.status.Download = UpdateDownload{}
			}
		}
		s.status.Available = rel
		if rel != nil {
			slog.Info("update-available", "version", rel.Version)
		}
		s.save()
	}
	s.mu.Unlock()
	s.changed()
}

// Skip stops the notice for this version (a later one shows again).
func (s *UpdateService) Skip(version string) {
	s.mu.Lock()
	s.kept.Skipped = version
	s.save()
	s.mu.Unlock()
	s.changed()
}

// save writes update-check.json; called with s.mu held. A failure only means
// the next launch checks again.
func (s *UpdateService) save() { _ = fsutil.WriteJSON(s.statePath(), s.kept) }

// Download fetches the available release's disk image into Downloads in
// the background, checking its checksum and signature; progress and the
// outcome come as EventUpdateStatus.
func (s *UpdateService) Download() error {
	s.mu.Lock()
	rel := s.status.Available
	if rel == nil {
		s.mu.Unlock()
		return errors.New("no update is available")
	}
	if s.status.Download.State == "downloading" {
		s.mu.Unlock()
		return nil
	}
	ctx, cancel := context.WithCancel(context.Background())
	s.cancel = cancel
	s.status.Download = UpdateDownload{State: "downloading"}
	s.mu.Unlock()
	s.changed()

	go func() {
		defer cancel()
		home, err := os.UserHomeDir()
		var path string
		if err == nil {
			last := time.Time{}
			path, err = s.client.Download(ctx, *rel, filepath.Join(home, "Downloads"), func(got, total int64) {
				if time.Since(last) < 150*time.Millisecond && got < total {
					return
				}
				last = time.Now()
				s.mu.Lock()
				s.status.Download.Received = got
				s.mu.Unlock()
				s.changed()
			})
		}
		s.mu.Lock()
		s.cancel = nil
		d := &s.status.Download
		switch {
		case errors.Is(err, context.Canceled):
			*d = UpdateDownload{}
		case err != nil:
			slog.Warn("update-download", "version", rel.Version, "err", err)
			*d = UpdateDownload{State: "failed", Error: downloadError(err)}
		default:
			slog.Info("update-download", "version", rel.Version, "verified", s.verified)
			*d = UpdateDownload{State: "done", Received: rel.Size, Path: path, Verified: s.verified}
		}
		s.mu.Unlock()
		s.changed()
	}()
	return nil
}

func downloadError(err error) string {
	switch {
	case errors.Is(err, update.ErrChecksum), errors.Is(err, update.ErrTooLarge):
		return "The download does not match the release: it was deleted."
	case errors.Is(err, update.ErrInsecure):
		return "The download is not offered over a secure connection."
	case errors.Is(err, update.ErrUnsigned):
		return "The download is not signed by this app's developer: it was deleted."
	}
	return "The download failed. Check the connection and try again."
}

// CancelDownload stops the download running, if any.
func (s *UpdateService) CancelDownload() {
	s.mu.Lock()
	cancel := s.cancel
	s.mu.Unlock()
	if cancel != nil {
		cancel()
	}
}

// downloaded is the disk image downloaded, while it is still there.
func (s *UpdateService) downloaded() (string, error) {
	s.mu.Lock()
	path := s.status.Download.Path
	s.mu.Unlock()
	if path == "" {
		return "", errors.New("nothing was downloaded")
	}
	if _, err := os.Stat(path); err != nil {
		return "", errOutputGone
	}
	return path, nil
}

// OpenDownload opens the disk image downloaded (macOS mounts it and shows
// the app to drag into Applications).
func (s *UpdateService) OpenDownload() error {
	path, err := s.downloaded()
	if err != nil {
		return err
	}
	return exec.Command("/usr/bin/open", path).Run()
}

// RevealDownload shows the disk image downloaded in Finder.
func (s *UpdateService) RevealDownload() error {
	path, err := s.downloaded()
	if err != nil {
		return err
	}
	return application.Get().Env.OpenFileManager(path, true)
}

func (s *UpdateService) changed() {
	if app := application.Get(); app != nil {
		app.Event.Emit(EventUpdateStatus, s.Status())
	}
}
