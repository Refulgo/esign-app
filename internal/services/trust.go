package services

import (
	"context"
	"errors"
	"log"
	"os"
	"path/filepath"
	"sync"
	"time"

	"github.com/Refulgo/esign-app/internal/eutl"
	"github.com/Refulgo/esign-app/internal/trust"
	"github.com/wailsapp/wails/v3/pkg/application"
)

// EventTrustUpdated carries a TrustStatus whenever the anchors or the
// refresh state change.
const EventTrustUpdated = "trust:updated"

func init() {
	application.RegisterEvent[TrustStatus](EventTrustUpdated)
}

// refreshAfter is how old the EU lists may get before a background refresh.
const refreshAfter = 24 * time.Hour

// checkEvery is how often the EU lists in use are checked while the app
// runs: for lists past their NextUpdate, and for a refresh that is due.
const checkEvery = time.Hour

// TrustStatus summarizes the trust anchors for the settings screen.
type TrustStatus struct {
	EUCount     int        `json:"euCount"`
	EUCheckedAt *time.Time `json:"euCheckedAt"`
	Refreshing  bool       `json:"refreshing"`
	// LastError is set when the last EU refresh failed; the previous lists
	// stay in use.
	LastError string `json:"lastError"`
	// FailedLists are national lists that could not be refreshed (their
	// previous anchors stay in use).
	FailedLists []string           `json:"failedLists"`
	Manual      []trust.ManualCert `json:"manual"`
}

// TrustService manages the EU trusted lists and manually trusted
// certificates.
type TrustService struct {
	Store      *trust.Store
	Validation *ValidationService
	// CachePath is where the verified EU lists are kept between runs.
	CachePath string

	mu         sync.Mutex
	refreshing bool
	lastErr    string
	stop       chan struct{}
}

// ServiceStartup loads the cached EU lists in the background (parsing a few
// thousand certificates should not delay the window) and refreshes them when
// they are missing or stale.
func (s *TrustService) ServiceStartup(context.Context, application.ServiceOptions) error {
	if err := os.MkdirAll(filepath.Dir(s.CachePath), 0o700); err != nil {
		return err
	}
	s.stop = make(chan struct{})
	go func() {
		snap, err := eutl.Load(s.CachePath)
		if err != nil {
			log.Printf("EU trusted lists cache unreadable, refetching: %v", err)
		}
		if snap != nil {
			s.Store.SetEU(snap)
			s.changed()
		}
		if snap == nil || snap.Stale || time.Since(snap.CheckedAt) > refreshAfter {
			s.RefreshEU()
		}
		tick := time.NewTicker(checkEvery)
		defer tick.Stop()
		for {
			select {
			case <-s.stop:
				return
			case now := <-tick.C:
				s.check(now)
			}
		}
	}()
	return nil
}

// ServiceShutdown stops the periodic check.
func (s *TrustService) ServiceShutdown() error {
	if s.stop != nil {
		close(s.stop)
	}
	return nil
}

// check applies the lists' NextUpdate at now to the snapshot in use (a
// list past it is reported, and its services dropped once it is long
// past: documents recheck by themselves), and refreshes the lists when
// they are stale or older than refreshAfter (hourly while that fails).
func (s *TrustService) check(now time.Time) {
	snap := s.expire(now)
	if snap == nil || snap.Stale || now.Sub(snap.CheckedAt) > refreshAfter {
		s.RefreshEU()
	}
}

// expire applies the lists' NextUpdate at now to the snapshot in use, and
// returns it.
func (s *TrustService) expire(now time.Time) *eutl.Snapshot {
	snap, changed := s.Store.EU().ExpiredAt(now)
	if changed {
		s.Store.SetEU(snap)
		s.changed()
	}
	return snap
}

func (s *TrustService) Status() TrustStatus {
	snap := s.Store.EU()
	s.mu.Lock()
	defer s.mu.Unlock()
	st := TrustStatus{Refreshing: s.refreshing, LastError: s.lastErr, EUCount: s.Store.EUCount(), FailedLists: snap.Failed(), Manual: s.Store.Manual()}
	if snap != nil {
		st.EUCheckedAt = &snap.CheckedAt
	}
	return st
}

// RefreshEU downloads the EU lists in the background. It does nothing when a
// refresh is already running.
func (s *TrustService) RefreshEU() {
	s.mu.Lock()
	if s.refreshing {
		s.mu.Unlock()
		return
	}
	s.refreshing = true
	s.mu.Unlock()
	s.changed()

	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
		defer cancel()
		prev := s.Store.EU()
		snap, err := (&eutl.Fetcher{}).Fetch(ctx, prev)
		if err != nil {
			log.Printf("EU trusted lists refresh failed: %v", err)
		} else if err := snap.Save(s.CachePath); err != nil {
			log.Printf("EU trusted lists cache not saved: %v", err)
		}
		if err == nil {
			s.Store.SetEU(snap)
		} else {
			// The lists in use go on ageing.
			s.expire(time.Now())
		}
		s.mu.Lock()
		s.refreshing, s.lastErr = false, ""
		if err != nil {
			s.lastErr = err.Error()
		}
		s.mu.Unlock()
		s.changed()
	}()
}

// ImportCertificate trusts the certificates in a file the user picks. It
// returns how many were added (0 when the user cancels).
func (s *TrustService) ImportCertificate() (int, error) {
	path, err := application.Get().Dialog.OpenFileWithOptions(&application.OpenFileDialogOptions{
		CanChooseFiles: true,
		Title:          "Trust a Certificate",
		Filters:        []application.FileFilter{{DisplayName: "Certificates", Pattern: "*.cer;*.crt;*.pem;*.der"}},
	}).PromptForSingleSelection()
	if err != nil || path == "" {
		return 0, err
	}
	b, err := os.ReadFile(path)
	if err != nil {
		return 0, err
	}
	certs := eutl.ParsePEM(b)
	if len(certs) == 0 {
		return 0, errors.New("the file does not contain a certificate")
	}
	for _, c := range certs {
		if err := s.Store.AddManual(c); err != nil {
			return 0, err
		}
	}
	s.changed()
	return len(certs), nil
}

// TrustCertificate trusts a certificate from a document's validation
// results, identified by its SHA-256 fingerprint.
func (s *TrustService) TrustCertificate(docID, sha256 string) error {
	c := s.Validation.certificate(docID, sha256)
	if c == nil {
		return errors.New("certificate not found in the document's signatures")
	}
	if err := s.Store.AddManual(c); err != nil {
		return err
	}
	s.changed()
	return nil
}

func (s *TrustService) RemoveManual(sha256 string) error {
	if err := s.Store.RemoveManual(sha256); err != nil {
		return err
	}
	s.changed()
	return nil
}

// changed announces the new status. Validations rerun by themselves when the
// anchors change (ValidationService subscribes to the trust store).
func (s *TrustService) changed() {
	emit(EventTrustUpdated, s.Status())
}
