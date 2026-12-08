// Package testutil builds signed test PDFs from scratch: a throwaway PKI
// (root → intermediate → signer, plus a timestamp authority), a blank PDF,
// and signatures made with pdfsign. Nothing here contains personal data.
package testutil

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"fmt"
	"github.com/Refulgo/esign-app/internal/pdfwrite"
	"io"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Refulgo/esign-app/internal/eutl"
	"github.com/digitorus/pdf"
	"github.com/digitorus/pdfsign/revocation"
	"github.com/digitorus/pdfsign/sign"
	"github.com/digitorus/timestamp"
)

// PKI is a test certificate hierarchy.
type PKI struct {
	Root, Intermediate, Signer, TSA *x509.Certificate
	SignerKey, TSAKey               crypto.Signer
	keys                            map[*x509.Certificate]crypto.Signer
}

// NewPKI makes a root, an intermediate, a signer certificate valid around
// now and a timestamp authority certificate issued by the root.
func NewPKI(t testing.TB) *PKI {
	t.Helper()
	p := &PKI{keys: map[*x509.Certificate]crypto.Signer{}}
	now := time.Now()
	p.Root = p.issue(t, nil, &x509.Certificate{
		Subject: pkix.Name{CommonName: "Refulgo eSign Test Root", Organization: []string{"Refulgo eSign Tests"}},
		IsCA:    true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		NotBefore: now.Add(-48 * time.Hour), NotAfter: now.Add(10 * 365 * 24 * time.Hour),
	})
	p.Intermediate = p.issue(t, p.Root, &x509.Certificate{
		Subject: pkix.Name{CommonName: "Refulgo eSign Test Signing CA", Organization: []string{"Refulgo eSign Tests"}},
		IsCA:    true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		NotBefore: now.Add(-48 * time.Hour), NotAfter: now.Add(5 * 365 * 24 * time.Hour),
	})
	p.Signer = p.Leaf(t, "Test Signer", now.Add(-24*time.Hour), now.Add(365*24*time.Hour))
	p.SignerKey = p.keys[p.Signer]
	p.TSA = p.issue(t, p.Root, &x509.Certificate{
		Subject:     pkix.Name{CommonName: "Refulgo eSign Test TSA", Organization: []string{"Refulgo eSign Tests"}},
		KeyUsage:    x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageTimeStamping},
		// RFC 3161 §2.3: the extended key usage is critical.
		ExtraExtensions: []pkix.Extension{TimestampingEKU(t, true)},
		NotBefore:       now.Add(-48 * time.Hour), NotAfter: now.Add(5 * 365 * 24 * time.Hour),
	})
	p.TSAKey = p.keys[p.TSA]
	return p
}

// TimestampingEKU is an extended key usage extension for timestamping
// alone, critical or not.
func TimestampingEKU(t testing.TB, critical bool) pkix.Extension {
	der, err := asn1.Marshal([]asn1.ObjectIdentifier{{1, 3, 6, 1, 5, 5, 7, 3, 8}})
	if err != nil {
		t.Fatal(err)
	}
	return pkix.Extension{Id: asn1.ObjectIdentifier{2, 5, 29, 37}, Critical: critical, Value: der}
}

// Leaf issues a signer certificate from the intermediate with the given
// validity period.
func (p *PKI) Leaf(t testing.TB, name string, from, to time.Time) *x509.Certificate {
	return p.LeafWith(t, name, from, to, LeafOptions{})
}

// LeafOptions add extensions to a signer certificate.
type LeafOptions struct {
	OCSP, CRL string           // revocation locations
	Extra     []pkix.Extension // e.g. QC statements
}

// LeafWith issues a signer certificate from the intermediate.
func (p *PKI) LeafWith(t testing.TB, name string, from, to time.Time, o LeafOptions) *x509.Certificate {
	tmpl := &x509.Certificate{
		Subject:        pkix.Name{CommonName: name, Organization: []string{"Refulgo eSign Tests"}},
		EmailAddresses: []string{"signer@example.com"},
		KeyUsage:       x509.KeyUsageDigitalSignature | x509.KeyUsageContentCommitment,
		ExtKeyUsage:    []x509.ExtKeyUsage{x509.ExtKeyUsageEmailProtection},
		NotBefore:      from, NotAfter: to,
		ExtraExtensions: o.Extra,
	}
	if o.OCSP != "" {
		tmpl.OCSPServer = []string{o.OCSP}
	}
	if o.CRL != "" {
		tmpl.CRLDistributionPoints = []string{o.CRL}
	}
	return p.issue(t, p.Intermediate, tmpl)
}

// Key returns the private key of a certificate made by this PKI.
func (p *PKI) Key(c *x509.Certificate) crypto.Signer { return p.keys[c] }

var serial int64

func (p *PKI) issue(t testing.TB, parent *x509.Certificate, tmpl *x509.Certificate) *x509.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	serial++
	tmpl.SerialNumber = big.NewInt(1000 + serial)
	issuer, issuerKey := tmpl, crypto.Signer(key)
	if parent != nil {
		issuer, issuerKey = parent, p.keys[parent]
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, issuer, &key.PublicKey, issuerKey)
	if err != nil {
		t.Fatal(err)
	}
	c, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	p.keys[c] = key
	return c
}

// BlankPDF returns a one-page A4 PDF with a little text.
func BlankPDF() []byte { return blank("") }

// RotatedPDF is BlankPDF shown rotated by degrees (a multiple of 90), set
// on the page tree node so the page inherits it.
func RotatedPDF(degrees int) []byte { return blank(fmt.Sprintf(" /Rotate %d", degrees)) }

// blank is BlankPDF with pagesExtra in its page tree node.
func blank(pagesExtra string) []byte {
	content := "BT /F1 18 Tf 72 760 Td (Refulgo eSign test document) Tj ET"
	return build(
		"<< /Type /Catalog /Pages 2 0 R >>",
		"<< /Type /Pages /Kids [3 0 R] /Count 1"+pagesExtra+" >>",
		"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 595 842] /Resources << /Font << /F1 5 0 R >> >> /Contents 4 0 R >>",
		fmt.Sprintf("<< /Length %d >>\nstream\n%s\nendstream", len(content), content),
		"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>",
	)
}

// build writes a PDF with a classic cross-reference table holding the
// objects, numbered from 1 (object 1 is the catalog).
func build(objects ...string) []byte {
	var d pdfwrite.Document
	for _, obj := range objects {
		d.Add(obj)
	}
	return d.Bytes(1, "")
}

// BlankXrefStreamPDF is BlankPDF with a cross-reference stream instead of
// a classic table, as PDF 1.5+ writers produce.
func BlankXrefStreamPDF() []byte {
	content := "BT /F1 18 Tf 72 760 Td (Refulgo eSign test document) Tj ET"
	objects := []string{
		"<< /Type /Catalog /Pages 2 0 R >>",
		"<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
		"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 595 842] /Resources << /Font << /F1 5 0 R >> >> /Contents 4 0 R >>",
		fmt.Sprintf("<< /Length %d >>\nstream\n%s\nendstream", len(content), content),
		"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>",
	}
	var buf bytes.Buffer
	buf.WriteString("%PDF-1.7\n")
	rows := []byte{0, 0, 0, 0, 0, 0xff, 0xff} // object 0: free
	for i, obj := range objects {
		off := buf.Len()
		rows = append(rows, 1, byte(off>>24), byte(off>>16), byte(off>>8), byte(off), 0, 0)
		fmt.Fprintf(&buf, "%d 0 obj\n%s\nendobj\n", i+1, obj)
	}
	xref, n := buf.Len(), len(objects)+1
	rows = append(rows, 1, byte(xref>>24), byte(xref>>16), byte(xref>>8), byte(xref), 0, 0)
	fmt.Fprintf(&buf, "%d 0 obj\n<< /Type /XRef /Size %d /W [1 4 2] /Root 1 0 R /Length %d >>\nstream\n", n, n+1, len(rows))
	buf.Write(rows)
	fmt.Fprintf(&buf, "\nendstream\nendobj\nstartxref\n%d\n%%%%EOF\n", xref)
	return buf.Bytes()
}

// BlankSigFieldPDF is BlankPDF with an empty signature field "Approval" on
// page 1, as forms that ask for a signature have.
func BlankSigFieldPDF() []byte {
	content := "BT /F1 18 Tf 72 760 Td (Refulgo eSign test document) Tj ET"
	return build(
		"<< /Type /Catalog /Pages 2 0 R /AcroForm << /Fields [6 0 R] >> >>",
		"<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
		"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 595 842] /Resources << /Font << /F1 5 0 R >> >> /Contents 4 0 R /Annots [6 0 R] >>",
		fmt.Sprintf("<< /Length %d >>\nstream\n%s\nendstream", len(content), content),
		"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>",
		"<< /Type /Annot /Subtype /Widget /FT /Sig /T (Approval) /Rect [300 100 520 160] /P 3 0 R /F 4 >>",
	)
}

// BlankFormPDF is BlankPDF with a text field "Name" on page 1.
func BlankFormPDF() []byte {
	content := "BT /F1 18 Tf 72 760 Td (Refulgo eSign test document) Tj ET"
	return build(
		"<< /Type /Catalog /Pages 2 0 R /AcroForm << /Fields [6 0 R] /DA (/Helv 12 Tf 0 g) >> >>",
		"<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
		"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 595 842] /Resources << /Font << /F1 5 0 R >> >> /Contents 4 0 R /Annots [6 0 R] >>",
		fmt.Sprintf("<< /Length %d >>\nstream\n%s\nendstream", len(content), content),
		"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>",
		"<< /Type /Annot /Subtype /Widget /FT /Tx /T (Name) /Rect [72 700 300 720] /P 3 0 R /F 4 >>",
	)
}

// FormFieldsPDF is BlankPDF with one field of every kind forms fills on
// page 1: text fields "Name" (bordered, 12 pt), "Notes" (multiline, auto
// size), "Code" (comb of 6), "Fixed" (read-only) and "Turned" (/MK /R 90),
// a check box "Agree" (on state Yes), a radio group "Choice" (A, B), a
// combo box "Country" and a list box "Size".
func FormFieldsPDF() []byte {
	content := "BT /F1 18 Tf 72 760 Td (Refulgo eSign form) Tj ET"
	mark := func(ops string) string {
		return fmt.Sprintf("<< /Type /XObject /Subtype /Form /BBox [0 0 14 14] /Length %d >>\nstream\n%s\nendstream", len(ops), ops)
	}
	return build(
		"<< /Type /Catalog /Pages 2 0 R /AcroForm << /Fields [6 0 R 7 0 R 8 0 R 9 0 R 12 0 R 13 0 R 14 0 R 15 0 R 16 0 R] /DA (/Helv 0 Tf 0 g) >> >>",
		"<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
		"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 595 842] /Resources << /Font << /F1 5 0 R >> >> /Contents 4 0 R /Annots [6 0 R 7 0 R 8 0 R 10 0 R 11 0 R 12 0 R 13 0 R 14 0 R 15 0 R 16 0 R] >>",
		fmt.Sprintf("<< /Length %d >>\nstream\n%s\nendstream", len(content), content),
		"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>",
		"<< /Type /Annot /Subtype /Widget /FT /Tx /T (Name) /TU (Your name) /Rect [72 700 300 720] /P 3 0 R /F 4 /DA (/Helv 12 Tf 0 g) /MK << /BC [0] /BG [1] >> >>",
		"<< /Type /Annot /Subtype /Widget /FT /Tx /T (Notes) /Ff 4096 /Rect [72 600 300 680] /P 3 0 R /F 4 >>",
		"<< /Type /Annot /Subtype /Widget /FT /Btn /T (Agree) /V /Off /AS /Off /Rect [72 560 86 574] /P 3 0 R /F 4 /AP << /N << /Yes 17 0 R /Off 18 0 R >> >> >>",
		"<< /FT /Btn /T (Choice) /Ff 49152 /V /Off /Kids [10 0 R 11 0 R] >>",
		"<< /Type /Annot /Subtype /Widget /Parent 9 0 R /AS /Off /Rect [72 520 86 534] /P 3 0 R /F 4 /AP << /N << /A 17 0 R /Off 18 0 R >> >> >>",
		"<< /Type /Annot /Subtype /Widget /Parent 9 0 R /AS /Off /Rect [100 520 114 534] /P 3 0 R /F 4 /AP << /N << /B 17 0 R /Off 18 0 R >> >> >>",
		"<< /Type /Annot /Subtype /Widget /FT /Ch /T (Country) /Ff 131072 /Opt [(Romania) [(MD) (Moldova)]] /Rect [320 560 440 580] /P 3 0 R /F 4 >>",
		"<< /Type /Annot /Subtype /Widget /FT /Ch /T (Size) /Opt [(S) (M) (L)] /Rect [320 600 400 680] /P 3 0 R /F 4 /DA (/Helv 10 Tf 0 g) >>",
		"<< /Type /Annot /Subtype /Widget /FT /Tx /T (Code) /Ff 16777216 /MaxLen 6 /Rect [320 700 440 720] /P 3 0 R /F 4 >>",
		"<< /Type /Annot /Subtype /Widget /FT /Tx /T (Fixed) /Ff 1 /V (Set) /Rect [320 480 440 500] /P 3 0 R /F 4 >>",
		"<< /Type /Annot /Subtype /Widget /FT /Tx /T (Turned) /Rect [460 400 480 560] /P 3 0 R /F 4 /MK << /R 90 >> >>",
		mark("0 0 14 14 re f"),
		mark(""),
	)
}

// SignOptions describe one signature.
type SignOptions struct {
	Signer    *x509.Certificate // nil: the PKI's signer
	Invisible bool
	TSAURL    string    // "" for no timestamp
	Date      time.Time // zero: now
	// Rect is the widget rectangle on page 1; zero: a default box.
	Rect [4]float64
	// Certify makes a certification signature with these DocMDP
	// permissions (1 no changes, 2 form filling, 3 also annotations).
	Certify int
	// CMSRevocation embeds OCSP responses and CRLs in the signature.
	CMSRevocation revocation.InfoArchival
}

// Sign appends an approval signature to doc.
func (p *PKI) Sign(t testing.TB, doc []byte, o SignOptions) []byte {
	t.Helper()
	signer := o.Signer
	if signer == nil {
		signer = p.Signer
	}
	rect := o.Rect
	if rect == [4]float64{} {
		rect = [4]float64{72, 600, 272, 660}
	}
	rdr, err := pdf.NewReader(bytes.NewReader(doc), int64(len(doc)))
	if err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	err = sign.Sign(bytes.NewReader(doc), &out, rdr, int64(len(doc)), sign.SignData{
		Signature: sign.SignDataSignature{
			CertType:   certType(o.Certify),
			DocMDPPerm: sign.DocMDPPerm(o.Certify),
			Info:       sign.SignDataSignatureInfo{Name: signer.Subject.CommonName, Reason: "Testing", Location: "Test lab", Date: o.Date},
		},
		Signer:            p.keys[signer],
		Certificate:       signer,
		CertificateChains: [][]*x509.Certificate{{signer, p.Intermediate, p.Root}},
		TSA:               sign.TSA{URL: o.TSAURL},
		RevocationData:    o.CMSRevocation,
		Appearance: sign.Appearance{
			Visible: !o.Invisible, Page: 1,
			LowerLeftX: rect[0], LowerLeftY: rect[1], UpperRightX: rect[2], UpperRightY: rect[3],
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	return out.Bytes()
}

func certType(certify int) sign.CertType {
	if certify > 0 {
		return sign.CertificationSignature
	}
	return sign.ApprovalSignature
}

// TSAServer runs an RFC 3161 timestamp authority signing with the PKI's TSA
// certificate. Close it when done.
func (p *PKI) TSAServer(t testing.TB) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		req, err := timestamp.ParseRequest(body)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		ts := timestamp.Timestamp{
			HashAlgorithm:     req.HashAlgorithm,
			HashedMessage:     req.HashedMessage,
			Time:              time.Now().UTC().Truncate(time.Second),
			Nonce:             req.Nonce,
			Policy:            asn1.ObjectIdentifier{1, 2, 3, 4, 1},
			Ordering:          false,
			Qualified:         false,
			AddTSACertificate: true,
		}
		resp, err := ts.CreateResponseWithOpts(p.TSA, p.TSAKey, crypto.SHA256)
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "application/timestamp-reply")
		w.Write(resp)
	}))
	t.Cleanup(srv.Close)
	return srv
}

// Tamper flips one byte of the first page's content stream, which every
// signature's byte range covers.
func Tamper(t testing.TB, doc []byte) []byte {
	t.Helper()
	i := bytes.Index(doc, []byte("Refulgo eSign test document"))
	if i < 0 {
		t.Fatal("content stream not found")
	}
	out := bytes.Clone(doc)
	out[i] = 's'
	return out
}

// RecordedEU returns the EU trusted-list snapshot built from the recorded
// LOTL and Romanian list in testdata/eutl (public data; other countries are
// absent). It skips the test when the recording is missing.
func RecordedEU(t testing.TB) *eutl.Snapshot {
	t.Helper()
	root := RepoRoot(t)
	files := map[string][]byte{}
	for url, name := range map[string]string{
		eutl.LOTLURL: "eu-lotl.xml",
		"https://trustedlist.adr.gov.ro/trustedlist.xml": "ro.xml",
	} {
		b, err := os.ReadFile(filepath.Join(root, "testdata", "eutl", name))
		if err != nil {
			t.Skip("recorded trusted lists missing:", err)
		}
		files[url] = b
	}
	// Fetched as on a day the recording was current, so its signing
	// certificates' validity does not depend on when the tests run.
	at := time.Date(2026, 12, 5, 0, 0, 0, 0, time.UTC)
	f := &eutl.Fetcher{Client: &http.Client{Transport: recorded(files)}, Now: func() time.Time { return at }}
	snap, err := f.Fetch(t.Context(), nil)
	if err != nil {
		t.Fatal(err)
	}
	return snap
}

type recorded map[string][]byte

func (f recorded) RoundTrip(r *http.Request) (*http.Response, error) {
	b, ok := f[r.URL.String()]
	if !ok {
		return &http.Response{StatusCode: 404, Body: io.NopCloser(strings.NewReader("")), Request: r}, nil
	}
	return &http.Response{StatusCode: 200, Body: io.NopCloser(bytes.NewReader(b)), Request: r}, nil
}

// RepoRoot finds the module root from the test's working directory.
func RepoRoot(t testing.TB) string {
	t.Helper()
	dir, _ := os.Getwd()
	for {
		if _, err := os.Stat(filepath.Join(dir, "go.mod")); err == nil {
			return dir
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			t.Fatal("go.mod not found")
		}
		dir = parent
	}
}

// PagesPDF returns an A4 PDF with a page per rotation given (0, 90, 180 or
// 270). With field, the last page has an empty signature field "Approval".
func PagesPDF(field bool, rotations ...int) []byte {
	n := len(rotations)
	// Objects: 1 catalog, 2 pages, 3 font, 4 content, then the pages, then
	// the field.
	content := "BT /F1 18 Tf 72 760 Td (Refulgo eSign test document) Tj ET"
	fieldObj := 5 + n
	form, kids := "", ""
	for i := range n {
		kids += fmt.Sprintf("%d 0 R ", 5+i)
	}
	if field {
		form = fmt.Sprintf(" /AcroForm << /Fields [%d 0 R] >>", fieldObj)
	}
	objects := []string{
		"<< /Type /Catalog /Pages 2 0 R" + form + " >>",
		fmt.Sprintf("<< /Type /Pages /Kids [%s] /Count %d >>", kids, n),
		"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>",
		fmt.Sprintf("<< /Length %d >>\nstream\n%s\nendstream", len(content), content),
	}
	for i, r := range rotations {
		annots := ""
		if field && i == n-1 {
			annots = fmt.Sprintf(" /Annots [%d 0 R]", fieldObj)
		}
		objects = append(objects, fmt.Sprintf("<< /Type /Page /Parent 2 0 R /MediaBox [0 0 595 842] /Rotate %d /Resources << /Font << /F1 3 0 R >> >> /Contents 4 0 R%s >>", r, annots))
	}
	if field {
		objects = append(objects, fmt.Sprintf("<< /Type /Annot /Subtype /Widget /FT /Sig /T (Approval) /Rect [300 100 520 160] /P %d 0 R /F 4 >>", 4+n))
	}
	return build(objects...)
}
