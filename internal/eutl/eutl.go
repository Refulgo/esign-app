// Package eutl downloads and verifies the EU trusted lists: the List of
// Trusted Lists (LOTL) published by the European Commission and every
// member state's XML list it points to. It extracts the granted qualified CA
// (CA/QC) and qualified timestamp (TSA/QTST) services, whose certificates
// become trust anchors.
//
// Trust bootstrap: a LOTL is accepted only when its XML signature verifies
// against a pinned certificate (pins/*.pem, written by cmd/pin and reviewed
// on release) or a LOTL signing certificate announced by a LOTL that was
// itself verified earlier (Snapshot.Signers), which follows the
// Commission's certificate rotation. Each national list must verify against
// the certificates the verified LOTL lists for that country.
package eutl

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/x509"
	"embed"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/Refulgo/esign-app/internal/fsutil"
	"github.com/beevik/etree"
	"github.com/moov-io/signedxml"
)

// LOTLURL is the official location of the EU List of Trusted Lists.
const LOTLURL = "https://ec.europa.eu/tools/lotl/eu-lotl.xml"

// Service types kept as anchors.
const (
	TypeCAQC  = "CA/QC"
	TypeQTST  = "TSA/QTST"
	svcPrefix = "http://uri.etsi.org/TrstSvc/Svctype/"
	granted   = "http://uri.etsi.org/TrstSvc/TrustedList/Svcstatus/granted"
	maxList   = 64 << 20 // the largest national lists are a few MB
)

// dropAfter is how long past its NextUpdate a list that could not be
// refreshed still provides anchors. A list past its NextUpdate is reported
// as not updated (Failed) at once (TS 119 612 §5.3.15), but its services
// stay in use for this grace, so a member state publishing late or a few
// weeks offline do not make every signature from that country untrusted;
// beyond it the list is clearly expired and its services are dropped.
// National lists are reissued at least every six months, so a list dropped
// this way is at least nine months old.
const dropAfter = 90 * 24 * time.Hour

//go:embed pins/*.pem
var pinFS embed.FS

// Pins returns the embedded LOTL signing certificates.
func Pins() []*x509.Certificate {
	var out []*x509.Certificate
	files, _ := pinFS.ReadDir("pins")
	for _, f := range files {
		b, _ := pinFS.ReadFile("pins/" + f.Name())
		out = append(out, ParsePEM(b)...)
	}
	return out
}

// SnapshotVersion is the cache format: 2 keeps service histories.
const SnapshotVersion = 2

// List is one national trusted list as last verified.
type List struct {
	Country  string `json:"country"`
	URL      string `json:"url"`
	Sequence string `json:"sequence"`
	Issued   string `json:"issued"`
	// NextUpdate is when the list says its next issue is due (zero for a
	// closed list, or one cached before it was recorded).
	NextUpdate time.Time `json:"nextUpdate,omitzero"`
	FetchedAt  time.Time `json:"fetchedAt"`
	Services   []Service `json:"services"`
	// HTTP validators of the last download, for conditional requests.
	ETag         string `json:"etag,omitempty"`
	LastModified string `json:"lastModified,omitempty"`
	// Error is set when the last refresh of this list failed; Services are
	// then the ones from the previous successful fetch.
	Error string `json:"error,omitempty"`

	// Anchors is the version-1 format, read only to migrate old caches.
	Anchors []legacyAnchor `json:"anchors,omitempty"`
}

type legacyAnchor struct {
	DER     []byte `json:"der"`
	Type    string `json:"type"`
	TSP     string `json:"tsp"`
	Service string `json:"service"`
	Country string `json:"country"`
}

// Pointer is a LOTL pointer to a national list, kept so an unchanged LOTL
// need not be downloaded again.
type Pointer struct {
	Country string   `json:"country"`
	URL     string   `json:"url"`
	Certs   [][]byte `json:"certs"`
}

// Snapshot is the verified state of all lists.
type Snapshot struct {
	Version      int       `json:"version"`
	CheckedAt    time.Time `json:"checkedAt"`
	LOTLSequence string    `json:"lotlSequence"`
	// LOTLNextUpdate is the LOTL's NextUpdate.
	LOTLNextUpdate time.Time `json:"lotlNextUpdate,omitzero"`
	// Signers are the LOTL signing certificates (DER) announced by the
	// verified LOTL; they may sign the next one.
	Signers          [][]byte  `json:"signers"`
	Pointers         []Pointer `json:"pointers"`
	LOTLETag         string    `json:"lotlEtag,omitempty"`
	LOTLLastModified string    `json:"lotlLastModified,omitempty"`
	Lists            []List    `json:"lists"`
	// Stale marks a snapshot migrated from an older format, or holding a
	// list past its NextUpdate: usable, but to be refreshed at once.
	Stale bool `json:"-"`
}

// Expired reports whether the list was due to be reissued before now.
func (l *List) Expired(now time.Time) bool { return pastDue(l.NextUpdate, now) }

// pastDue reports whether now is past a list's next update (when stated).
func pastDue(next, now time.Time) bool { return !next.IsZero() && now.After(next) }

// expire marks the snapshot stale when the LOTL or a list is past its
// NextUpdate, and drops the services of a list past it by more than
// dropAfter (an error is recorded for it, so it is listed as failed and
// downloaded in full next time).
func (s *Snapshot) expire(now time.Time) {
	if pastDue(s.LOTLNextUpdate, now) {
		s.Stale = true
	}
	for i := range s.Lists {
		l := &s.Lists[i]
		if !l.Expired(now) {
			continue
		}
		s.Stale = true
		if now.Sub(l.NextUpdate) > dropAfter && len(l.Services) > 0 {
			l.Services = nil
			l.Error = fmt.Sprintf("the list expired: its next update was due on %s", l.NextUpdate.Format("2006-01-02"))
		}
	}
}

// ExpiredAt applies expire at now to a copy of s: the copy, and whether
// it differs (newly stale, or a list's services dropped). A snapshot in use
// is checked this way while the app runs, between refreshes.
func (s *Snapshot) ExpiredAt(now time.Time) (*Snapshot, bool) {
	if s == nil {
		return nil, false
	}
	c := *s
	c.Lists = slices.Clone(s.Lists)
	c.expire(now)
	return &c, c.Stale != s.Stale || c.Key() != s.Key()
}

// Services returns every service of every list.
func (s *Snapshot) Services() []Service {
	if s == nil {
		return nil
	}
	var out []Service
	for _, l := range s.Lists {
		out = append(out, l.Services...)
	}
	return out
}

// Load reads a snapshot saved by Save. A missing file returns (nil, nil).
func Load(path string) (*Snapshot, error) {
	b, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var s Snapshot
	if err := json.Unmarshal(b, &s); err != nil {
		return nil, fmt.Errorf("trusted list cache: %w", err)
	}
	if s.Version < SnapshotVersion {
		s.migrate()
	}
	s.expire(time.Now())
	return &s, nil
}

// migrate turns a version-1 snapshot (current granted certificates only)
// into services that have always been granted, and marks it stale.
func (s *Snapshot) migrate() {
	for i := range s.Lists {
		l := &s.Lists[i]
		for _, a := range l.Anchors {
			l.Services = append(l.Services, Service{
				Type: a.Type, TSP: a.TSP, Name: a.Service, Country: a.Country, Certs: [][]byte{a.DER},
				History: []Period{{Type: a.Type, Status: "granted"}},
			})
		}
		l.Anchors, l.ETag, l.LastModified = nil, "", ""
	}
	s.Version, s.Stale, s.LOTLETag, s.LOTLLastModified = SnapshotVersion, true, "", ""
}

// Save writes the snapshot atomically.
func (s *Snapshot) Save(path string) error {
	b, err := json.Marshal(s)
	if err != nil {
		return err
	}
	return fsutil.WriteFileAtomic(path, b)
}

// Fetcher downloads and verifies the lists.
type Fetcher struct {
	Client  *http.Client        // nil: a client with a 30 s timeout
	LOTLURL string              // "": LOTLURL
	Pins    []*x509.Certificate // nil: Pins()
	Workers int                 // national lists fetched at once; 0: 6
	// Now is the time signing certificates and NextUpdate are checked at;
	// nil: time.Now (tests with recorded lists fix it).
	Now func() time.Time
}

func (f *Fetcher) now() time.Time {
	if f.Now != nil {
		return f.Now()
	}
	return time.Now()
}

// validAt keeps the certificates valid at t: a list must be signed with a
// certificate valid when it is fetched.
func validAt(certs []*x509.Certificate, t time.Time) ([]*x509.Certificate, error) {
	var out []*x509.Certificate
	for _, c := range certs {
		if !t.Before(c.NotBefore) && !t.After(c.NotAfter) {
			out = append(out, c)
		}
	}
	if len(out) == 0 && len(certs) > 0 {
		return nil, errors.New("no signing certificate for the list is valid now")
	}
	return out, nil
}

// sequence parses a TSLSequenceNumber (ok false when absent or malformed).
func sequence(s string) (int, bool) {
	n, err := strconv.Atoi(strings.TrimSpace(s))
	return n, err == nil
}

// rollback reports a list whose sequence number is lower than the one
// already verified: an older, possibly superseded list served again.
func rollback(got, had string) error {
	g, ok1 := sequence(got)
	h, ok2 := sequence(had)
	if ok1 && ok2 && g < h {
		return fmt.Errorf("sequence number %d is lower than %d, already verified: an older list was served", g, h)
	}
	return nil
}

// nextUpdate reads a list's NextUpdate (an xsd:dateTime, UTC when it has
// no zone), zero when it is absent or unreadable.
func nextUpdate(doc *etree.Document) time.Time {
	s := strings.TrimSpace(text(doc, "//SchemeInformation/NextUpdate/dateTime"))
	for _, layout := range []string{time.RFC3339, "2006-01-02T15:04:05"} {
		if t, err := time.Parse(layout, s); err == nil {
			return t.UTC()
		}
	}
	return time.Time{}
}

// Fetch downloads the LOTL and every XML national list. prev (may be nil) is
// the last good snapshot: its LOTL signers are accepted besides the pins, and
// a national list that cannot be fetched or verified keeps its previous
// anchors. An error means the LOTL itself could not be verified, and the
// caller should keep prev.
func (f *Fetcher) Fetch(ctx context.Context, prev *Snapshot) (*Snapshot, error) {
	client := f.Client
	if client == nil {
		client = &http.Client{Timeout: 30 * time.Second}
	}
	url := f.LOTLURL
	if url == "" {
		url = LOTLURL
	}
	signers := f.Pins
	if signers == nil {
		signers = Pins()
	}
	if prev != nil {
		for _, der := range prev.Signers {
			if c, err := x509.ParseCertificate(der); err == nil {
				signers = append(signers, c)
			}
		}
	}

	now := f.now()
	signers, err := validAt(signers, now)
	if err != nil {
		return nil, fmt.Errorf("EU list of trusted lists: %w", err)
	}

	snap := &Snapshot{Version: SnapshotVersion, CheckedAt: now.UTC()}
	var etag, lastMod string
	// A snapshot cached before NextUpdate was recorded downloads the LOTL in
	// full once, to learn it.
	if prev != nil && !prev.LOTLNextUpdate.IsZero() {
		etag, lastMod = prev.LOTLETag, prev.LOTLLastModified
	}
	lotl, v, err := fetchXML(ctx, client, url, etag, lastMod)
	switch {
	case err != nil:
		return nil, fmt.Errorf("EU list of trusted lists: %w", err)
	case lotl == nil: // not modified: the verified pointers still hold
		snap.LOTLSequence, snap.Signers, snap.Pointers = prev.LOTLSequence, prev.Signers, prev.Pointers
		snap.LOTLETag, snap.LOTLLastModified, snap.LOTLNextUpdate = prev.LOTLETag, prev.LOTLLastModified, prev.LOTLNextUpdate
	default:
		if err := VerifyXML(lotl, signers); err != nil {
			return nil, fmt.Errorf("EU list of trusted lists: %w", err)
		}
		snap.LOTLSequence = text(lotl, "//SchemeInformation/TSLSequenceNumber")
		if prev != nil {
			if err := rollback(snap.LOTLSequence, prev.LOTLSequence); err != nil {
				return nil, fmt.Errorf("EU list of trusted lists: %w", err)
			}
		}
		// Without a next update the LOTL is closed or unreadable: the lists
		// verified before stay in use (and age), and the refresh is retried.
		if snap.LOTLNextUpdate = nextUpdate(lotl); snap.LOTLNextUpdate.IsZero() {
			return nil, errors.New("EU list of trusted lists: it states no next update (closed, or its date is unreadable)")
		}
		snap.LOTLETag, snap.LOTLLastModified = v.etag, v.lastModified
		for _, c := range LOTLSigners(lotl) {
			snap.Signers = append(snap.Signers, c.Raw)
		}
		for _, p := range xmlPointers(lotl) {
			if country := text(p, ".//SchemeTerritory"); country != "EU" {
				ptr := Pointer{Country: country, URL: text(p, "TSLLocation")}
				for _, c := range pointerCerts(p) {
					ptr.Certs = append(ptr.Certs, c.Raw)
				}
				snap.Pointers = append(snap.Pointers, ptr)
			}
		}
	}

	previous := map[string]List{}
	if prev != nil {
		for _, l := range prev.Lists {
			previous[l.Country] = l
		}
	}

	workers := f.Workers
	if workers <= 0 {
		workers = 6
	}
	lists := make([]List, len(snap.Pointers))
	sem := make(chan struct{}, workers)
	var wg sync.WaitGroup
	for i, p := range snap.Pointers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()
			old, had := previous[p.Country]
			l, err := fetchNational(ctx, client, p, old, now)
			if err != nil {
				l = old
				l.Country, l.URL, l.Error = p.Country, p.URL, err.Error()
			}
			if !had && err != nil {
				l.Services = nil
			}
			lists[i] = l
		}()
	}
	wg.Wait()
	sort.Slice(lists, func(i, j int) bool { return lists[i].Country < lists[j].Country })
	snap.Lists = lists
	snap.expire(now)
	return snap, ctx.Err()
}

// LOTLSigners returns the certificates the LOTL announces for signing the
// LOTL itself (its pointer to the EU's own XML list).
func LOTLSigners(lotl *etree.Document) []*x509.Certificate {
	var out []*x509.Certificate
	for _, p := range xmlPointers(lotl) {
		if text(p, ".//SchemeTerritory") == "EU" {
			out = append(out, pointerCerts(p)...)
		}
	}
	return out
}

func xmlPointers(lotl *etree.Document) []*etree.Element {
	var out []*etree.Element
	for _, p := range lotl.FindElements("//SchemeInformation/PointersToOtherTSL/OtherTSLPointer") {
		if strings.Contains(text(p, ".//MimeType"), "xml") {
			out = append(out, p)
		}
	}
	return out
}

func pointerCerts(p *etree.Element) []*x509.Certificate {
	return certsUnder(p, "ServiceDigitalIdentities/ServiceDigitalIdentity/DigitalId/X509Certificate")
}

// Key identifies the content of a snapshot: the LOTL and national list
// sequence numbers and which lists failed. Equal keys mean equal anchors.
func (s *Snapshot) Key() string {
	if s == nil {
		return ""
	}
	var b strings.Builder
	b.WriteString(s.LOTLSequence)
	for _, l := range s.Lists {
		fmt.Fprintf(&b, "|%s:%s:%t", l.Country, l.Sequence, l.Error != "")
	}
	return b.String()
}

// Failed lists the countries whose last refresh failed or whose list is
// past its NextUpdate ("EU" when the LOTL is).
func (s *Snapshot) Failed() []string { return s.failedAt(time.Now()) }

func (s *Snapshot) failedAt(now time.Time) []string {
	out := []string{}
	if s != nil {
		if pastDue(s.LOTLNextUpdate, now) {
			out = append(out, "EU")
		}
		for _, l := range s.Lists {
			if l.Error != "" || l.Expired(now) {
				out = append(out, l.Country)
			}
		}
	}
	return out
}

// fetchNational downloads and verifies one national list; a list unchanged
// since old (HTTP 304) is kept as it was. The list must be signed with a
// certificate valid at now, and must not be older (by sequence number) than
// old.
func fetchNational(ctx context.Context, client *http.Client, p Pointer, old List, now time.Time) (List, error) {
	var certs []*x509.Certificate
	for _, der := range p.Certs {
		if c, err := x509.ParseCertificate(der); err == nil {
			certs = append(certs, c)
		}
	}
	certs, err := validAt(certs, now)
	if err != nil {
		return List{}, err
	}
	etag, lastMod := "", ""
	if old.Error == "" && old.URL == p.URL && !old.NextUpdate.IsZero() {
		etag, lastMod = old.ETag, old.LastModified
	}
	doc, v, err := fetchXML(ctx, client, p.URL, etag, lastMod)
	if err != nil {
		return List{}, err
	}
	if doc == nil {
		old.FetchedAt = now.UTC()
		return old, nil
	}
	if err := VerifyXML(doc, certs); err != nil {
		return List{}, err
	}
	if t := text(doc, "//SchemeInformation/SchemeTerritory"); t != p.Country {
		return List{}, fmt.Errorf("list is for %q, expected %q", t, p.Country)
	}
	seq := text(doc, "//SchemeInformation/TSLSequenceNumber")
	if err := rollback(seq, old.Sequence); err != nil {
		return List{}, err
	}
	// A list without a next update is closed (ETSI TS 119 612, 5.3.15):
	// its services are not taken up; anchors verified before are kept
	// until they expire.
	next := nextUpdate(doc)
	if next.IsZero() {
		return List{}, errors.New("the list states no next update: it is closed or its date is unreadable")
	}
	return List{
		Country:      p.Country,
		URL:          p.URL,
		Sequence:     seq,
		Issued:       text(doc, "//SchemeInformation/ListIssueDateTime"),
		NextUpdate:   next,
		FetchedAt:    now.UTC(),
		Services:     ParseServices(doc, p.Country),
		ETag:         v.etag,
		LastModified: v.lastModified,
	}, nil
}

// ParseXML parses a trusted list document.
func ParseXML(b []byte) (*etree.Document, error) {
	doc := etree.NewDocument()
	if err := doc.ReadFromBytes(b); err != nil {
		return nil, err
	}
	return doc, nil
}

// validators are HTTP cache validators of a download.
type validators struct{ etag, lastModified string }

// fetchXML downloads and parses a list. With validators from an earlier
// download it asks conditionally; a nil document means "not modified".
func fetchXML(ctx context.Context, client *http.Client, url, etag, lastModified string) (*etree.Document, validators, error) {
	var v validators
	if !strings.HasPrefix(url, "https://") && !strings.HasPrefix(url, "http://") {
		return nil, v, fmt.Errorf("unsupported location %q", url)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, v, err
	}
	// Some list hosts (EE) refuse Go's default User-Agent.
	req.Header.Set("User-Agent", "Refulgo-eSign")
	if etag != "" {
		req.Header.Set("If-None-Match", etag)
	}
	if lastModified != "" {
		req.Header.Set("If-Modified-Since", lastModified)
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, v, err
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusNotModified && (etag != "" || lastModified != "") {
		return nil, validators{etag, lastModified}, nil
	}
	if resp.StatusCode != http.StatusOK {
		return nil, v, fmt.Errorf("%s: HTTP %d", url, resp.StatusCode)
	}
	b, err := io.ReadAll(io.LimitReader(resp.Body, maxList+1))
	if err != nil {
		return nil, v, err
	}
	if len(b) > maxList {
		return nil, v, fmt.Errorf("%s: larger than %d MB", url, maxList>>20)
	}
	doc, err := ParseXML(b)
	return doc, validators{resp.Header.Get("ETag"), resp.Header.Get("Last-Modified")}, err
}

// VerifyXML checks the document's enveloped XML signature against certs
// only, never against certificates embedded in the document.
func VerifyXML(doc *etree.Document, certs []*x509.Certificate) error {
	// signedxml falls back to the document's own KeyInfo certificate when
	// given none, which would make any self-signed list pass.
	if len(certs) == 0 {
		return errors.New("no signing certificates to verify against")
	}
	if err := signsRoot(doc); err != nil {
		return err
	}
	padECDSASignature(doc)
	// goxmldsig cannot be used: it hard-codes a 1,000-element traversal
	// limit and trusted lists are far larger.
	v := signedxml.NewValidatorFromDoc(doc)
	for _, c := range certs {
		v.Certificates = append(v.Certificates, *c)
	}
	if _, err := v.ValidateReferences(); err != nil {
		return fmt.Errorf("XML signature not valid: %w", err)
	}
	return nil
}

// signsRoot checks the document has one signature, enveloped in its root
// element and covering it (a reference to "" or to the root's Id). The lists
// are read from the whole document, so a signature over a wrapped element
// would let unsigned entries around it pass.
func signsRoot(doc *etree.Document) error {
	root := doc.Root()
	if root == nil {
		return errors.New("empty document")
	}
	if n := len(doc.FindElements("//Signature")); n != 1 {
		return fmt.Errorf("expected one XML signature, found %d", n)
	}
	sig := root.SelectElement("Signature")
	if sig == nil {
		return errors.New("the XML signature is not on the list's root element")
	}
	id := root.SelectAttrValue("Id", "")
	for _, ref := range sig.FindElements("SignedInfo/Reference") {
		a := ref.SelectAttr("URI")
		if a != nil && (a.Value == "" || id != "" && a.Value == "#"+id) {
			return nil
		}
	}
	return errors.New("the XML signature does not cover the whole list")
}

// ecdsaSigLen is the r||s length signedxml expects per ECDSA algorithm. It
// derives the curve from the digest, which XMLDSig does not require: EL and
// SI sign with ECDSA-SHA512 on P-256 keys (64-byte signatures).
var ecdsaSigLen = map[string]int{
	"http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha256": 64,
	"http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha384": 96,
	"http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha512": 132,
}

// padECDSASignature left-pads r and s of a shorter ECDSA SignatureValue to
// the length signedxml expects. The integers, and so the signature, are
// unchanged, and SignatureValue is outside the signed content.
func padECDSASignature(doc *etree.Document) {
	root := doc.Root()
	if root == nil {
		return
	}
	sig := root.SelectElement("Signature")
	if sig == nil {
		return
	}
	method, value := sig.FindElement("SignedInfo/SignatureMethod"), sig.SelectElement("SignatureValue")
	if method == nil || value == nil {
		return
	}
	want := ecdsaSigLen[method.SelectAttrValue("Algorithm", "")]
	raw, err := base64.StdEncoding.DecodeString(strings.Join(strings.Fields(value.Text()), ""))
	if err != nil || want == 0 || len(raw) >= want || len(raw)%2 != 0 {
		return
	}
	half, w := len(raw)/2, want/2
	out := make([]byte, want)
	copy(out[w-half:w], raw[:half])
	copy(out[want-half:], raw[half:])
	value.SetText(base64.StdEncoding.EncodeToString(out))
}

func certsUnder(e *etree.Element, path string) []*x509.Certificate {
	var out []*x509.Certificate
	for _, x := range e.FindElements(path) {
		der, err := base64.StdEncoding.DecodeString(strings.Join(strings.Fields(x.Text()), ""))
		if err != nil {
			continue
		}
		if c, err := x509.ParseCertificate(der); err == nil {
			out = append(out, c)
		}
	}
	return out
}

func text(e interface{ FindElement(string) *etree.Element }, path string) string {
	if x := e.FindElement(path); x != nil {
		return strings.TrimSpace(x.Text())
	}
	return ""
}

// langText prefers the English name.
func langText(e *etree.Element, path string) string {
	els := e.FindElements(path)
	for _, x := range els {
		if x.SelectAttrValue("xml:lang", "") == "en" {
			return strings.TrimSpace(x.Text())
		}
	}
	if len(els) > 0 {
		return strings.TrimSpace(els[0].Text())
	}
	return ""
}

// ParsePEM returns every certificate in b; DER input is accepted too.
func ParsePEM(b []byte) []*x509.Certificate {
	var out []*x509.Certificate
	rest := bytes.TrimSpace(b)
	if len(rest) > 0 && rest[0] != '-' {
		if c, err := x509.ParseCertificate(rest); err == nil {
			return []*x509.Certificate{c}
		}
	}
	for {
		var blk *pem.Block
		blk, rest = pem.Decode(rest)
		if blk == nil {
			return out
		}
		if blk.Type != "CERTIFICATE" {
			continue
		}
		if c, err := x509.ParseCertificate(blk.Bytes); err == nil {
			out = append(out, c)
		}
	}
}

// EncodePEM encodes a certificate as PEM.
func EncodePEM(c *x509.Certificate) []byte {
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: c.Raw})
}

// DisplayName is the name shown for a certificate: its common name, else
// its organization, else the full subject.
func DisplayName(c *x509.Certificate) string {
	if c.Subject.CommonName != "" {
		return c.Subject.CommonName
	}
	if len(c.Subject.Organization) > 0 {
		return c.Subject.Organization[0]
	}
	return c.Subject.String()
}

// Fingerprint is the lowercase hex SHA-256 of a certificate.
func Fingerprint(c *x509.Certificate) string {
	sum := sha256.Sum256(c.Raw)
	return hex.EncodeToString(sum[:])
}
