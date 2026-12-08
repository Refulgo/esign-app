package eutl

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

// Recorded public data: the LOTL and the Romanian list (testdata/eutl).
const roURL = "https://trustedlist.adr.gov.ro/trustedlist.xml"

type files map[string][]byte

func (f files) RoundTrip(r *http.Request) (*http.Response, error) {
	b, ok := f[r.URL.String()]
	if !ok {
		return &http.Response{StatusCode: 404, Body: io.NopCloser(strings.NewReader("")), Request: r}, nil
	}
	return &http.Response{StatusCode: 200, Body: io.NopCloser(bytes.NewReader(b)), Request: r}, nil
}

func recorded(t *testing.T) files {
	t.Helper()
	read := func(name string) []byte {
		b, err := os.ReadFile(filepath.Join("..", "..", "testdata", "eutl", name))
		if err != nil {
			t.Skip("recorded lists missing:", err)
		}
		return b
	}
	return files{LOTLURL: read("eu-lotl.xml"), roURL: read("ro.xml")}
}

// recordedAt is a time the recorded lists were current at: their signing
// certificates valid, before their NextUpdate.
var recordedAt = time.Date(2026, 12, 5, 0, 0, 0, 0, time.UTC)

func fetcher(f files) *Fetcher {
	return &Fetcher{Client: &http.Client{Transport: f}, Now: func() time.Time { return recordedAt }}
}

func TestFetchRecorded(t *testing.T) {
	snap, err := fetcher(recorded(t)).Fetch(context.Background(), nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(snap.Signers) == 0 {
		t.Error("no LOTL signers recorded")
	}
	var ro *List
	for i, l := range snap.Lists {
		if l.Country == "RO" {
			ro = &snap.Lists[i]
		} else if l.Error == "" {
			t.Errorf("%s: expected a fetch error (not recorded)", l.Country)
		}
	}
	if ro == nil || ro.Error != "" {
		t.Fatalf("RO list: %+v", ro)
	}
	var ca, tsa int
	found := false
	for _, svc := range ro.Services {
		if p, ok := svc.GrantedAt(svc.Type, time.Now()); ok {
			switch p.Type {
			case TypeCAQC:
				ca++
			case TypeQTST:
				tsa++
			}
		}
		if len(svc.Certificates()) != len(svc.Certs) {
			t.Fatalf("%s: unparsable certificate", svc.Name)
		}
		found = found || strings.Contains(strings.ToUpper(svc.TSP), "CERTSIGN")
	}
	if ca < 20 || tsa < 5 {
		t.Fatalf("RO services granted now: %d CA/QC, %d TSA/QTST", ca, tsa)
	}
	if !found {
		t.Error("certSIGN not among the RO services")
	}

	// Saved and loaded unchanged.
	path := filepath.Join(t.TempDir(), "eutl.json")
	if err := snap.Save(path); err != nil {
		t.Fatal(err)
	}
	back, err := Load(path)
	if err != nil || len(back.Services()) != len(snap.Services()) || back.Version != SnapshotVersion || back.Stale {
		t.Fatalf("load: %v, %d services", err, len(back.Services()))
	}
}

func TestTamperedNationalListKeepsPrevious(t *testing.T) {
	f := recorded(t)
	good, err := fetcher(f).Fetch(context.Background(), nil)
	if err != nil {
		t.Fatal(err)
	}
	f[roURL] = bytes.Replace(f[roURL], []byte("CERTSIGN"), []byte("CERTSIGM"), 1)
	snap, err := fetcher(f).Fetch(context.Background(), good)
	if err != nil {
		t.Fatal(err)
	}
	for _, l := range snap.Lists {
		if l.Country != "RO" {
			continue
		}
		if !strings.Contains(l.Error, "signature") {
			t.Fatalf("tampered RO list accepted: %q", l.Error)
		}
		if len(l.Services) == 0 {
			t.Fatal("previous RO services not kept")
		}
	}

	// Without a previous snapshot, the tampered list contributes nothing.
	snap, _ = fetcher(f).Fetch(context.Background(), nil)
	if n := len(snap.Services()); n != 0 {
		t.Fatalf("%d services from a tampered list", n)
	}
}

func TestWrappedListRejected(t *testing.T) {
	f := recorded(t)
	ro := f[roURL]
	if i := bytes.Index(ro, []byte("?>")); bytes.HasPrefix(ro, []byte("<?xml")) && i > 0 {
		ro = ro[i+2:]
	}
	// The genuine signed list, wrapped in a new root next to an injected
	// provider list.
	f[roURL] = slices.Concat([]byte(`<Wrapper><TrustServiceProviderList><TrustServiceProvider/></TrustServiceProviderList>`), ro, []byte(`</Wrapper>`))
	snap, err := fetcher(f).Fetch(context.Background(), nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, l := range snap.Lists {
		if l.Country == "RO" && !strings.Contains(l.Error, "signature") {
			t.Fatalf("wrapped RO list accepted: %q", l.Error)
		}
	}
}

func TestLOTLRequiresPinnedSigner(t *testing.T) {
	f := recorded(t)
	fe := fetcher(f)
	fe.Pins = []*x509.Certificate{selfSigned(t)}
	if _, err := fe.Fetch(context.Background(), nil); err == nil {
		t.Fatal("LOTL accepted with an unrelated pin")
	}
	fe.Pins = []*x509.Certificate{}
	if _, err := fe.Fetch(context.Background(), nil); err == nil {
		t.Fatal("LOTL accepted with no pins")
	}
	// A signer announced by a previously verified LOTL is accepted.
	good, err := fetcher(f).Fetch(context.Background(), nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := fe.Fetch(context.Background(), good); err != nil {
		t.Fatalf("rotation via previous snapshot: %v", err)
	}
}

func selfSigned(t *testing.T) *x509.Certificate {
	t.Helper()
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "not the Commission"}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	c, _ := x509.ParseCertificate(der)
	return c
}

func TestPadECDSASignature(t *testing.T) {
	doc, err := ParseXML([]byte(`<TSL><ds:Signature xmlns:ds="http://www.w3.org/2000/09/xmldsig#"><ds:SignedInfo><ds:SignatureMethod Algorithm="http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha512"/></ds:SignedInfo><ds:SignatureValue>AQID BAUG</ds:SignatureValue></ds:Signature></TSL>`))
	if err != nil {
		t.Fatal(err)
	}
	padECDSASignature(doc)
	raw, _ := base64.StdEncoding.DecodeString(doc.Root().SelectElement("Signature").SelectElement("SignatureValue").Text())
	if len(raw) != 132 || raw[63] != 1 || raw[65] != 3 || raw[129] != 4 || raw[131] != 6 || raw[0] != 0 {
		t.Fatalf("padded: %x", raw)
	}
}

func TestServiceHistory(t *testing.T) {
	doc, err := ParseXML(recorded(t)[roURL])
	if err != nil {
		t.Fatal(err)
	}
	var svc *Service
	for _, s := range ParseServices(doc, "RO") {
		if s.Name == "certSIGN Qualified 2023 RSA CA" && s.Type == TypeCAQC && len(s.Certs) > 0 && s.History[0].Status == "granted" {
			svc = &s
			break
		}
	}
	if svc == nil {
		t.Fatal("certSIGN Qualified 2023 RSA CA not found")
	}
	since := svc.History[0].From
	if since.IsZero() || !slices.Contains(svc.History[0].Additional, "ForeSignatures") {
		t.Fatalf("current period: %+v", svc.History[0])
	}
	if _, ok := svc.GrantedAt(TypeCAQC, since.Add(-time.Hour)); ok {
		t.Error("granted before its status started")
	}
	if _, ok := svc.GrantedAt(TypeCAQC, since.Add(time.Hour)); !ok {
		t.Error("not granted after its status started")
	}
	if GrantedEquivalent("accredited", time.Now()) || !GrantedEquivalent("accredited", time.Date(2015, 1, 1, 0, 0, 0, 0, time.UTC)) {
		t.Error("pre-eIDAS statuses")
	}
}

func TestMigrateV1(t *testing.T) {
	path := filepath.Join(t.TempDir(), "snapshot.json")
	cert := selfSigned(t)
	v1 := `{"checkedAt":"2026-01-01T00:00:00Z","lotlSequence":"1","lists":[{"country":"XX","anchors":[{"der":"` +
		base64.StdEncoding.EncodeToString(cert.Raw) + `","type":"CA/QC","tsp":"T","service":"S","country":"XX"}]}]}`
	if err := os.WriteFile(path, []byte(v1), 0o600); err != nil {
		t.Fatal(err)
	}
	snap, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	svcs := snap.Services()
	if !snap.Stale || snap.Version != SnapshotVersion || len(svcs) != 1 || !svcs[0].EverGranted(TypeCAQC) {
		t.Fatalf("migrated: stale=%v %+v", snap.Stale, svcs)
	}
	if _, ok := svcs[0].GrantedAt(TypeCAQC, time.Now()); !ok {
		t.Fatal("migrated service not granted now")
	}
}

// conditional serves the recorded files with ETags and answers 304 when
// the client already has them, counting full downloads.
type conditional struct {
	files
	full int
}

func (c *conditional) RoundTrip(r *http.Request) (*http.Response, error) {
	b, ok := c.files[r.URL.String()]
	if !ok {
		return &http.Response{StatusCode: 404, Body: io.NopCloser(strings.NewReader("")), Request: r}, nil
	}
	etag := fmt.Sprintf("%q", fmt.Sprint(len(b)))
	h := http.Header{"Etag": {etag}}
	if r.Header.Get("If-None-Match") == etag {
		return &http.Response{StatusCode: 304, Header: h, Body: io.NopCloser(strings.NewReader("")), Request: r}, nil
	}
	c.full++
	return &http.Response{StatusCode: 200, Header: h, Body: io.NopCloser(bytes.NewReader(b)), Request: r}, nil
}

func TestConditionalRefresh(t *testing.T) {
	tr := &conditional{files: recorded(t)}
	tick := recordedAt
	f := &Fetcher{Client: &http.Client{Transport: tr}, Now: func() time.Time { tick = tick.Add(time.Minute); return tick }}
	first, err := f.Fetch(context.Background(), nil)
	if err != nil {
		t.Fatal(err)
	}
	if tr.full != 2 {
		t.Fatalf("%d downloads", tr.full)
	}
	second, err := f.Fetch(context.Background(), first)
	if err != nil {
		t.Fatal(err)
	}
	if tr.full != 2 {
		t.Fatalf("unchanged lists downloaded again: %d", tr.full)
	}
	if second.Key() != first.Key() || len(second.Services()) != len(first.Services()) || !second.CheckedAt.After(first.CheckedAt) {
		t.Fatal("304 refresh lost data")
	}
}

func TestNextUpdate(t *testing.T) {
	snap, err := fetcher(recorded(t)).Fetch(context.Background(), nil)
	if err != nil {
		t.Fatal(err)
	}
	ro := roList(t, snap)
	if ro.NextUpdate.IsZero() || snap.LOTLNextUpdate.IsZero() {
		t.Fatalf("NextUpdate not recorded: RO %v, LOTL %v", ro.NextUpdate, snap.LOTLNextUpdate)
	}
	if snap.Stale || slices.Contains(snap.failedAt(recordedAt), "RO") {
		t.Fatal("current RO list reported as not updated")
	}

	// Past its NextUpdate: reported, refreshed at once, still in use.
	late := ro.NextUpdate.Add(24 * time.Hour)
	if !slices.Contains(snap.failedAt(late), "RO") {
		t.Fatal("RO list past its NextUpdate not reported")
	}
	n := len(snap.Services())
	snap.expire(late)
	if !snap.Stale || len(snap.Services()) != n {
		t.Fatalf("within the grace: stale=%v, %d of %d services", snap.Stale, len(snap.Services()), n)
	}

	// Well beyond it: dropped, and listed as failed.
	snap.expire(ro.NextUpdate.Add(dropAfter + time.Hour))
	if ro := roList(t, snap); len(ro.Services) != 0 || ro.Error == "" {
		t.Fatalf("expired RO list kept: %d services, error %q", len(ro.Services), ro.Error)
	}
	if !slices.Contains(snap.failedAt(recordedAt), "RO") {
		t.Fatal("dropped RO list not reported")
	}

	// A refresh brings it back.
	again, err := fetcher(recorded(t)).Fetch(context.Background(), snap)
	if err != nil {
		t.Fatal(err)
	}
	if ro := roList(t, again); len(ro.Services) == 0 || ro.Error != "" {
		t.Fatalf("refresh after expiry: %d services, error %q", len(ro.Services), ro.Error)
	}
}

// A snapshot in use expires as time passes, without being changed.
func TestExpiredAt(t *testing.T) {
	snap, err := fetcher(recorded(t)).Fetch(context.Background(), nil)
	if err != nil {
		t.Fatal(err)
	}
	next := roList(t, snap).NextUpdate
	if _, changed := snap.ExpiredAt(recordedAt); changed {
		t.Fatal("current snapshot changed")
	}
	late, changed := snap.ExpiredAt(next.Add(time.Hour))
	if !changed || !late.Stale || len(late.Services()) != len(snap.Services()) {
		t.Fatalf("past NextUpdate: changed %v, stale %v", changed, late.Stale)
	}
	gone, changed := snap.ExpiredAt(next.Add(dropAfter + time.Hour))
	if !changed || len(roList(t, gone).Services) != 0 || gone.Key() == snap.Key() {
		t.Fatalf("past the grace: changed %v, %d services", changed, len(roList(t, gone).Services))
	}
	if snap.Stale || len(roList(t, snap).Services) == 0 {
		t.Fatal("the snapshot in use was changed")
	}
}

// NextUpdate's dateTime, with or without a zone; none (a closed list) or
// an unreadable one is zero, which fetchNational refuses.
func TestNextUpdateDate(t *testing.T) {
	for in, want := range map[string]time.Time{
		"<NextUpdate><dateTime>2026-06-01T10:00:00+02:00</dateTime></NextUpdate>": time.Date(2026, 6, 1, 8, 0, 0, 0, time.UTC),
		"<NextUpdate><dateTime>2026-06-01T10:00:00</dateTime></NextUpdate>":       time.Date(2026, 6, 1, 10, 0, 0, 0, time.UTC),
		"<NextUpdate/>": {},
		"<NextUpdate><dateTime>soon</dateTime></NextUpdate>": {},
	} {
		doc, err := ParseXML([]byte("<TrustServiceStatusList><SchemeInformation>" + in + "</SchemeInformation></TrustServiceStatusList>"))
		if err != nil {
			t.Fatal(err)
		}
		if got := nextUpdate(doc); !got.Equal(want) {
			t.Errorf("%s: %v, want %v", in, got, want)
		}
	}
}

func TestSequenceRollback(t *testing.T) {
	f := recorded(t)
	good, err := fetcher(f).Fetch(context.Background(), nil)
	if err != nil {
		t.Fatal(err)
	}
	// The cached RO list is newer than the one served.
	for i := range good.Lists {
		if good.Lists[i].Country == "RO" {
			good.Lists[i].Sequence = "1000"
		}
	}
	snap, err := fetcher(f).Fetch(context.Background(), good)
	if err != nil {
		t.Fatal(err)
	}
	if ro := roList(t, snap); !strings.Contains(ro.Error, "sequence") || ro.Sequence != "1000" || len(ro.Services) == 0 {
		t.Fatalf("older RO list accepted: %q, sequence %s", ro.Error, ro.Sequence)
	}

	// An older LOTL is refused as a whole.
	good.LOTLSequence = "100000"
	if _, err := fetcher(f).Fetch(context.Background(), good); err == nil || !strings.Contains(err.Error(), "sequence") {
		t.Fatalf("older LOTL accepted: %v", err)
	}
}

func TestExpiredSigningCertificate(t *testing.T) {
	fe := fetcher(recorded(t))
	fe.Now = func() time.Time { return time.Date(2035, 1, 1, 0, 0, 0, 0, time.UTC) }
	if _, err := fe.Fetch(context.Background(), nil); err == nil || !strings.Contains(err.Error(), "valid now") {
		t.Fatalf("LOTL verified with expired signing certificates: %v", err)
	}

	old := selfSigned(t)
	if got, err := validAt([]*x509.Certificate{old}, old.NotAfter.Add(time.Second)); err == nil || len(got) != 0 {
		t.Fatal("expired certificate kept")
	}
	if got, err := validAt([]*x509.Certificate{old}, old.NotBefore.Add(time.Second)); err != nil || len(got) != 1 {
		t.Fatal("valid certificate dropped")
	}
}

func roList(t *testing.T, s *Snapshot) *List {
	t.Helper()
	for i := range s.Lists {
		if s.Lists[i].Country == "RO" {
			return &s.Lists[i]
		}
	}
	t.Fatal("no RO list")
	return nil
}

func TestQualifierCriteria(t *testing.T) {
	doc, err := ParseXML([]byte(`<QualificationElement><Qualifiers><Qualifier uri="http://uri.etsi.org/TrstSvc/TrustedList/SvcInfoExt/NotQualified"/></Qualifiers>
<CriteriaList assert="atLeastOne">
  <CriteriaList assert="all"><KeyUsage><KeyUsageBit name="nonRepudiation">true</KeyUsageBit></KeyUsage><PolicySet><PolicyIdentifier><Identifier>urn:oid:1.2.3</Identifier></PolicyIdentifier></PolicySet></CriteriaList>
  <CriteriaList assert="none"><otherCriteriaList><CertSubjectDNAttribute/></otherCriteriaList></CriteriaList>
</CriteriaList></QualificationElement>`))
	if err != nil {
		t.Fatal(err)
	}
	q := qualifier(doc.Root())
	if q.Assert != "atLeastOne" || q.Unsupported || len(q.Nested) != 2 || len(q.Qualifiers) != 1 || q.Qualifiers[0] != "NotQualified" {
		t.Fatalf("%+v", q)
	}
	if n := q.Nested[0]; n.Assert != "all" || n.Unsupported || !n.KeyUsage["nonRepudiation"] || len(n.Policies) != 1 || n.Policies[0][0] != "1.2.3" {
		t.Fatalf("first nested: %+v", n)
	}
	if n := q.Nested[1]; n.Assert != "none" || !n.Unsupported {
		t.Fatalf("second nested: %+v", n)
	}
}
