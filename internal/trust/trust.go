// Package trust holds the trust anchors signatures are validated against: the
// granted services of the EU trusted lists plus certificates the user trusts
// manually (PEM files in <dir>/manual). Nothing else is trusted: not the
// system roots and not certificates embedded in documents.
package trust

import (
	"bytes"
	"crypto/x509"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/Refulgo/esign-app/internal/eutl"
)

// Sources of trust.
const (
	SourceEUTL   = "eutl"
	SourceManual = "manual"
)

// Source says which anchor made a chain trusted.
type Source struct {
	Kind   string `json:"kind"`   // SourceEUTL or SourceManual
	Type   string `json:"type"`   // EU service type of the anchor (eutl.TypeCAQC, eutl.TypeQTST)
	Detail string `json:"detail"` // e.g. "CERTSIGN S.A. · certSIGN Qualified CA (RO)"
	SHA256 string `json:"sha256"` // the anchor certificate
	// Status is the EU service status in force at the time checked, and
	// Since when it started.
	Status    string     `json:"status,omitempty"`
	Since     *time.Time `json:"since,omitempty"`
	CheckedAt *time.Time `json:"checkedAt,omitempty"`
}

// ManualCert is a manually trusted certificate.
type ManualCert struct {
	SHA256     string    `json:"sha256"`
	CommonName string    `json:"commonName"`
	Issuer     string    `json:"issuer"`
	ValidTo    time.Time `json:"validTo"`
}

type euAnchor struct {
	cert     *x509.Certificate
	services []*eutl.Service // every service listing it
}

type euService struct {
	svc   *eutl.Service
	certs []*x509.Certificate
}

// Store is safe for concurrent use.
type Store struct {
	dir string

	mu        sync.RWMutex
	gen       uint64 // bumped whenever the anchors change
	listeners []func()
	snap      *eutl.Snapshot       // the EU lists the anchors come from
	eu        map[string]*euAnchor // by fingerprint
	services  []euService          // CA/QC and TSA/QTST services ever granted
	manual    map[string]*x509.Certificate
	pool      *x509.CertPool
}

// Open loads the manual certificates from dir/manual, creating it if needed.
func Open(dir string) (*Store, error) {
	md := filepath.Join(dir, "manual")
	if err := os.MkdirAll(md, 0o700); err != nil {
		return nil, err
	}
	s := &Store{dir: dir, eu: map[string]*euAnchor{}, manual: map[string]*x509.Certificate{}}
	files, _ := filepath.Glob(filepath.Join(md, "*.pem"))
	for _, f := range files {
		b, err := os.ReadFile(f)
		if err != nil {
			continue
		}
		for _, c := range eutl.ParsePEM(b) {
			s.manual[eutl.Fingerprint(c)] = c
		}
	}
	s.rebuildLocked() // not shared yet
	return s, nil
}

// Generation changes whenever the anchors do; results computed under an older
// generation are stale.
func (s *Store) Generation() uint64 {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.gen
}

// Subscribe calls fn after every change of anchors, outside the lock.
func (s *Store) Subscribe(fn func()) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.listeners = append(s.listeners, fn)
}

// changedLocked bumps the generation and returns the listeners to call once
// the lock is released.
func (s *Store) changedLocked() []func() {
	s.gen++
	s.rebuildLocked()
	return slices.Clone(s.listeners)
}

func notify(fns []func()) {
	for _, fn := range fns {
		fn()
	}
}

// SetEU replaces the EU anchors with those of snap (nil clears them). A
// refresh that finds the same lists (eutl.Snapshot.Key) just takes the new
// dates; other content rebuilds the anchors and changes the generation. A
// snapshot migrated from an older format (Stale) has the key of its first
// refresh but less data, so that refresh counts as a change.
func (s *Store) SetEU(snap *eutl.Snapshot) {
	s.mu.Lock()
	if s.snap != nil && snap != nil && !s.snap.Stale && s.snap.Key() == snap.Key() {
		s.snap = snap
		s.mu.Unlock()
		return
	}
	s.mu.Unlock()
	eu := map[string]*euAnchor{}
	var services []euService
	all := snap.Services()
	for i := range all {
		svc := &all[i]
		if !svc.EverGranted(eutl.TypeCAQC) && !svc.EverGranted(eutl.TypeQTST) {
			continue
		}
		certs := svc.Certificates()
		services = append(services, euService{svc, certs})
		for _, c := range certs {
			fp := eutl.Fingerprint(c)
			if eu[fp] == nil {
				eu[fp] = &euAnchor{cert: c}
			}
			eu[fp].services = append(eu[fp].services, svc)
		}
	}
	s.mu.Lock()
	s.snap, s.eu, s.services = snap, eu, services
	fns := s.changedLocked()
	s.mu.Unlock()
	notify(fns)
}

// EU returns the snapshot the EU anchors come from (nil before any).
func (s *Store) EU() *eutl.Snapshot {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.snap
}

// EUCount is the number of distinct EU anchor certificates.
func (s *Store) EUCount() int {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return len(s.eu)
}

// Pool returns every anchor. The pool must not be modified.
func (s *Store) Pool() *x509.CertPool {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.pool
}

// SourceOf reports which anchor in chain (leaf first, as x509.Verify returns
// it) is trusted at time at, preferring the one nearest the leaf. usages are
// the EU service types accepted as anchors (eutl.TypeCAQC, eutl.TypeQTST);
// an EU anchor counts only while its service was granted. Manual anchors
// count for any usage at any time. ok is false when nothing in the chain is
// an accepted anchor.
func (s *Store) SourceOf(chain []*x509.Certificate, at time.Time, usages ...string) (src Source, anchor int) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	for i, c := range chain {
		fp := eutl.Fingerprint(c)
		if _, ok := s.manual[fp]; ok {
			return Source{Kind: SourceManual, Detail: eutl.DisplayName(c), SHA256: fp}, i
		}
		a := s.eu[fp]
		if a == nil {
			continue
		}
		for _, u := range usages {
			for _, svc := range a.services {
				if p, ok := svc.GrantedAt(u, at); ok {
					checked, since := s.snap.CheckedAt, p.From
					return Source{
						Kind: SourceEUTL, Type: u, SHA256: fp, CheckedAt: &checked,
						Detail: svc.Label(), Status: p.Status, Since: &since,
					}, i
				}
			}
		}
	}
	return Source{}, -1
}

// ServiceFor finds the EU service of type typ, granted at time at, that
// lists cert: by the certificate itself, by the same subject and key (the
// key re-certified), or by the list's subject name and key identifier. The
// last two identify a service for qualification; they never make a
// certificate a trust anchor.
func (s *Store) ServiceFor(cert *x509.Certificate, typ string, at time.Time) (eutl.Service, eutl.Period, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	for _, es := range s.services {
		p, ok := es.svc.GrantedAt(typ, at)
		if !ok || !listsCert(es, cert) {
			continue
		}
		return *es.svc, p, true
	}
	return eutl.Service{}, eutl.Period{}, false
}

func listsCert(es euService, cert *x509.Certificate) bool {
	for _, c := range es.certs {
		if c.Equal(cert) || bytes.Equal(c.RawSubject, cert.RawSubject) && bytes.Equal(c.RawSubjectPublicKeyInfo, cert.RawSubjectPublicKeyInfo) {
			return true
		}
	}
	for _, id := range es.svc.SubjectSKIs {
		if len(id.SKI) > 0 && bytes.Equal(id.SKI, cert.SubjectKeyId) && id.Subject != "" && sameName(id.Subject, cert) {
			return true
		}
	}
	return false
}

// AddManual trusts c and every certificate it issues.
func (s *Store) AddManual(c *x509.Certificate) error {
	fp := eutl.Fingerprint(c)
	if err := os.WriteFile(filepath.Join(s.dir, "manual", fp+".pem"), eutl.EncodePEM(c), 0o600); err != nil {
		return err
	}
	s.mu.Lock()
	s.manual[fp] = c
	fns := s.changedLocked()
	s.mu.Unlock()
	notify(fns)
	return nil
}

// RemoveManual stops trusting the certificate with the given fingerprint.
func (s *Store) RemoveManual(sha256 string) error {
	if len(sha256) != 64 || strings.Trim(sha256, "0123456789abcdef") != "" {
		return errors.New("invalid certificate fingerprint")
	}
	if err := os.Remove(filepath.Join(s.dir, "manual", sha256+".pem")); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	s.mu.Lock()
	delete(s.manual, sha256)
	fns := s.changedLocked()
	s.mu.Unlock()
	notify(fns)
	return nil
}

// Manual lists the manually trusted certificates by name.
func (s *Store) Manual() []ManualCert {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]ManualCert, 0, len(s.manual))
	for fp, c := range s.manual {
		out = append(out, ManualCert{SHA256: fp, CommonName: eutl.DisplayName(c), Issuer: c.Issuer.CommonName, ValidTo: c.NotAfter})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].CommonName < out[j].CommonName })
	return out
}

// rebuildLocked makes a new pool, so pools handed out earlier stay unchanged.
func (s *Store) rebuildLocked() {
	p := x509.NewCertPool()
	for _, a := range s.eu {
		p.AddCert(a.cert)
	}
	for _, c := range s.manual {
		p.AddCert(c)
	}
	s.pool = p
}
