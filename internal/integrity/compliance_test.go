package integrity

import (
	"bytes"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"math/big"
	"strings"
	"testing"
	"time"

	"github.com/Refulgo/esign-app/internal/testutil"
	"github.com/digitorus/pkcs7"
	"github.com/digitorus/timestamp"
	"golang.org/x/crypto/cryptobyte"
	cbasn1 "golang.org/x/crypto/cryptobyte/asn1"
)

// swapHex replaces the hex of one DER encoding in doc's /Contents with
// another of the same length: every occurrence, or the last only.
func swapHex(t *testing.T, doc []byte, from, to string, last bool) []byte {
	t.Helper()
	out := bytes.Clone(doc)
	n := 0
	for _, up := range []bool{false, true} {
		f, r := from, to
		if up {
			f, r = strings.ToUpper(f), strings.ToUpper(r)
		}
		if last {
			if i := bytes.LastIndex(out, []byte(f)); i >= 0 {
				copy(out[i:], r)
				n++
			}
			continue
		}
		n += bytes.Count(out, []byte(f))
		out = bytes.ReplaceAll(out, []byte(f), []byte(r))
	}
	if n == 0 {
		t.Fatal("encoding not found")
	}
	return out
}

// Algorithms the libraries cannot check are unsupported, not forged.
func TestUnsupportedAlgorithms(t *testing.T) {
	p := testutil.NewPKI(t)
	doc := p.Sign(t, testutil.BlankPDF(), testutil.SignOptions{})
	// SHA-256 → SHA-224 digests.
	if r := one(t, swapHex(t, doc, "0609608648016503040201", "0609608648016503040204", false)); r.Kind != Unsupported {
		t.Fatalf("SHA-224: %s %s", r.Kind, r.Detail)
	}
	// ecdsa-with-SHA256 → an unknown signature algorithm, in the signer
	// info only (the certificates come before it).
	if r := one(t, swapHex(t, doc, "06082a8648ce3d040302", "06082a8648ce3d040309", true)); r.Kind != Unsupported {
		t.Fatalf("unknown signature algorithm: %s %s", r.Kind, r.Detail)
	}
}

func selfSigned(t *testing.T, key crypto.Signer) *x509.Certificate {
	t.Helper()
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(7), Subject: pkix.Name{CommonName: "Weak"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, key.Public(), key)
	if err != nil {
		t.Fatal(err)
	}
	c, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func signedData(t *testing.T, content []byte, cert *x509.Certificate, key crypto.Signer, edit func(*pkcs7.SignedData), cfg pkcs7.SignerInfoConfig) []byte {
	t.Helper()
	sd, err := pkcs7.NewSignedData(content)
	if err != nil {
		t.Fatal(err)
	}
	if edit != nil {
		edit(sd)
	}
	if err := sd.AddSigner(cert, key, cfg); err != nil {
		t.Fatal(err)
	}
	der, err := sd.Finish()
	if err != nil {
		t.Fatal(err)
	}
	return der
}

// SHA-1 and RSA keys under 2048 bits break the cryptographic constraints.
func TestWeakSigner(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 1024)
	if err != nil {
		t.Fatal(err)
	}
	cert := selfSigned(t, key)
	der := signedData(t, []byte("data"), cert, key, func(sd *pkcs7.SignedData) { sd.SetDigestAlgorithm(pkcs7.OIDDigestAlgorithmSHA1) }, pkcs7.SignerInfoConfig{})
	p7, err := pkcs7.Parse(der)
	if err != nil {
		t.Fatal(err)
	}
	if weak := weakSigner(p7, cert, "the signature"); len(weak) != 2 {
		t.Fatalf("weak: %q", weak)
	}

	// A digest algorithm naming a key algorithm only (rsaEncryption):
	// hashed with SHA-1.
	pki := testutil.NewPKI(t)
	p7, err = pkcs7.Parse(signedData(t, []byte("data"), pki.Signer, pki.Key(pki.Signer), nil, pkcs7.SignerInfoConfig{}))
	if err != nil {
		t.Fatal(err)
	}
	p7.Signers[0].DigestAlgorithm.Algorithm = pkcs7.OIDEncryptionAlgorithmRSA
	if weak := weakSigner(p7, pki.Signer, "the signature"); len(weak) != 1 || !strings.Contains(weak[0], "SHA-1") {
		t.Fatalf("rsaEncryption digest: %q", weak)
	}

	doc := pki.Sign(t, testutil.BlankPDF(), testutil.SignOptions{TSAURL: pki.TSAServer(t).URL})
	if r := one(t, doc); r.Kind != OK || len(r.Weak) != 0 {
		t.Fatalf("SHA-256, P-256: %s %q", r.Kind, r.Weak)
	}
}

// The content-type attribute must name the encapsulated content.
func TestContentType(t *testing.T) {
	p := testutil.NewPKI(t)
	key := p.Key(p.Signer)
	der := signedData(t, []byte("data"), p.Signer, key, nil, pkcs7.SignerInfoConfig{})
	p7, _ := pkcs7.Parse(der)
	if err := contentTypeIs(p7, pkcs7.OIDData); err != nil {
		t.Fatal(err)
	}
	der = signedData(t, []byte("data"), p.Signer, key, func(sd *pkcs7.SignedData) { sd.SetContentType(OIDTSTInfo) }, pkcs7.SignerInfoConfig{})
	p7, _ = pkcs7.Parse(der)
	if err := contentTypeIs(p7, pkcs7.OIDData); err == nil {
		t.Fatal("TSTInfo accepted as data")
	}
	if shape, ok := readShape(der); !ok || !shape.eContentType.Equal(OIDTSTInfo) || shape.signerSKI {
		t.Fatalf("shape %+v %v", shape, ok)
	}
}

// essV2 is a SigningCertificateV2 naming cert by its SHA-256, with the
// given issuer and serial.
func essV2(cert *x509.Certificate, rawIssuer []byte, serial *big.Int) []byte {
	sum := sha256.Sum256(cert.Raw)
	var b cryptobyte.Builder
	b.AddASN1(cbasn1.SEQUENCE, func(b *cryptobyte.Builder) {
		b.AddASN1(cbasn1.SEQUENCE, func(b *cryptobyte.Builder) {
			b.AddASN1(cbasn1.SEQUENCE, func(b *cryptobyte.Builder) {
				b.AddASN1OctetString(sum[:])
				b.AddASN1(cbasn1.SEQUENCE, func(b *cryptobyte.Builder) {
					b.AddASN1(cbasn1.SEQUENCE, func(b *cryptobyte.Builder) {
						b.AddASN1(cbasn1.Tag(4).Constructed().ContextSpecific(), func(b *cryptobyte.Builder) { b.AddBytes(rawIssuer) })
					})
					b.AddASN1BigInt(serial)
				})
			})
		})
	})
	return b.BytesOrPanic()
}

// The ESS IssuerSerial must name the signer's certificate too.
func TestIssuerSerial(t *testing.T) {
	p := testutil.NewPKI(t)
	c := p.Signer
	for _, tc := range []struct {
		name   string
		der    []byte
		wantOK bool
	}{
		{"match", essV2(c, c.RawIssuer, c.SerialNumber), true},
		{"serial", essV2(c, c.RawIssuer, big.NewInt(1)), false},
		{"issuer", essV2(c, c.RawSubject, c.SerialNumber), false},
	} {
		_, _, is, err := firstCertHash(tc.der, crypto.SHA256)
		if err != nil || is == nil {
			t.Fatalf("%s: %v", tc.name, err)
		}
		if err := issuerSerialMatches(is, c); (err == nil) != tc.wantOK {
			t.Errorf("%s: %v", tc.name, err)
		}
	}
}

// token returns a TSTInfo over data's SHA-256 from the PKI's authority,
// and a valid token for it.
func token(t *testing.T, p *testutil.PKI, data []byte) (tstInfo, tok []byte) {
	t.Helper()
	sum := sha256.Sum256(data)
	ts := timestamp.Timestamp{HashAlgorithm: crypto.SHA256, HashedMessage: sum[:], Time: time.Now().UTC().Truncate(time.Second),
		Policy: asn1.ObjectIdentifier{1, 2, 3}, AddTSACertificate: true}
	resp, err := ts.CreateResponseWithOpts(p.TSA, p.TSAKey, crypto.SHA256)
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := timestamp.ParseResponse(resp)
	if err != nil {
		t.Fatal(err)
	}
	p7, err := pkcs7.Parse(parsed.RawToken)
	if err != nil {
		t.Fatal(err)
	}
	return p7.Content, parsed.RawToken
}

// Timestamp tokens: a TSTInfo, an ESS attribute naming the authority, and
// an imprint over the data.
func TestTokenChecks(t *testing.T) {
	p := testutil.NewPKI(t)
	data := []byte("signature value")
	info, good := token(t, p, data)
	if tr := checkToken(good, data); tr.kind != TSOK || len(tr.weak) != 0 {
		t.Fatalf("valid token: %s %s %q", tr.kind, tr.detail, tr.weak)
	}
	if tr := checkToken(good, []byte("other")); tr.kind != TSImprint {
		t.Fatalf("other data: %s", tr.kind)
	}

	// The TSTInfo carried as plain data.
	asData := signedData(t, info, p.TSA, p.TSAKey, nil, pkcs7.SignerInfoConfig{})
	if tr := checkToken(asData, data); tr.kind != TSFormat {
		t.Fatalf("data token: %s %s", tr.kind, tr.detail)
	}

	// An ESS attribute naming another certificate.
	wrongESS := signedData(t, info, p.TSA, p.TSAKey, func(sd *pkcs7.SignedData) { sd.SetContentType(OIDTSTInfo) }, pkcs7.SignerInfoConfig{
		ExtraSignedAttributes: []pkcs7.Attribute{{Type: OIDSigningCertificateV2, Value: asn1.RawValue{FullBytes: essV2(p.Root, p.Root.RawIssuer, p.Root.SerialNumber)}}},
	})
	if tr := checkToken(wrongESS, data); tr.kind != TSBinding {
		t.Fatalf("ESS for another certificate: %s %s", tr.kind, tr.detail)
	}

	// A document timestamp that is not a TSTInfo token is malformed.
	res := docTimestamp(Result{DocTimestamp: true}, asData, data)
	if res.Kind != Malformed {
		t.Fatalf("document timestamp: %s %s", res.Kind, res.Detail)
	}
}
