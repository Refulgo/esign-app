package integrity

import (
	"bytes"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/asn1"
	"errors"
	"strings"
	"testing"

	"github.com/digitorus/pkcs7"
	"golang.org/x/crypto/cryptobyte"
	cbasn1 "golang.org/x/crypto/cryptobyte/asn1"
)

var (
	oidSHA256       = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 2, 1}
	oidSHA256RSA    = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 1, 11}
	oidSignedData   = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 7, 2}
	oidContentTypeA = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 9, 3}
	oidDigestA      = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 9, 4}
)

// rawCMS is how handCMS builds a detached SignedData.
type rawCMS struct {
	unsorted bool // signed attributes in reverse DER order
	pss      bool // RSASSA-PSS (SHA-256, MGF1 SHA-256, 32-byte salt)
	ski      bool // signer identified by subject key identifier
	ber      bool // outer ContentInfo with an indefinite length
}

func algID(b *cryptobyte.Builder, oid asn1.ObjectIdentifier, params func(*cryptobyte.Builder)) {
	b.AddASN1(cbasn1.SEQUENCE, func(b *cryptobyte.Builder) {
		b.AddASN1ObjectIdentifier(oid)
		if params != nil {
			params(b)
		}
	})
}

// handCMS signs content by hand, as some signing tools encode it.
func handCMS(t *testing.T, content []byte, cert *x509.Certificate, key *rsa.PrivateKey, o rawCMS) []byte {
	t.Helper()
	sum := sha256.Sum256(content)
	attr := func(oid asn1.ObjectIdentifier, value func(*cryptobyte.Builder)) []byte {
		var b cryptobyte.Builder
		b.AddASN1(cbasn1.SEQUENCE, func(b *cryptobyte.Builder) {
			b.AddASN1ObjectIdentifier(oid)
			b.AddASN1(cbasn1.SET, value)
		})
		return b.BytesOrPanic()
	}
	attrs := [][]byte{
		attr(oidContentTypeA, func(b *cryptobyte.Builder) { b.AddASN1ObjectIdentifier(pkcs7.OIDData) }),
		attr(oidDigestA, func(b *cryptobyte.Builder) { b.AddASN1OctetString(sum[:]) }),
	}
	if o.unsorted {
		attrs[0], attrs[1] = attrs[1], attrs[0]
	}
	set := append(berHeader(0x31, len(bytes.Join(attrs, nil))), bytes.Join(attrs, nil)...)
	h := sha256.Sum256(set)
	var sig []byte
	var err error
	if o.pss {
		sig, err = rsa.SignPSS(rand.Reader, key, crypto.SHA256, h[:], &rsa.PSSOptions{SaltLength: 32, Hash: crypto.SHA256})
	} else {
		sig, err = rsa.SignPKCS1v15(rand.Reader, key, crypto.SHA256, h[:])
	}
	if err != nil {
		t.Fatal(err)
	}

	var b cryptobyte.Builder
	b.AddASN1(cbasn1.SEQUENCE, func(b *cryptobyte.Builder) {
		b.AddASN1ObjectIdentifier(oidSignedData)
		b.AddASN1(cbasn1.Tag(0).Constructed().ContextSpecific(), func(b *cryptobyte.Builder) {
			b.AddASN1(cbasn1.SEQUENCE, func(b *cryptobyte.Builder) {
				b.AddASN1Int64(1)
				b.AddASN1(cbasn1.SET, func(b *cryptobyte.Builder) { algID(b, oidSHA256, nil) })
				b.AddASN1(cbasn1.SEQUENCE, func(b *cryptobyte.Builder) { b.AddASN1ObjectIdentifier(pkcs7.OIDData) })
				b.AddASN1(cbasn1.Tag(0).Constructed().ContextSpecific(), func(b *cryptobyte.Builder) { b.AddBytes(cert.Raw) })
				b.AddASN1(cbasn1.SET, func(b *cryptobyte.Builder) {
					b.AddASN1(cbasn1.SEQUENCE, func(b *cryptobyte.Builder) {
						if o.ski {
							b.AddASN1Int64(3)
							b.AddASN1(cbasn1.Tag(0).ContextSpecific(), func(b *cryptobyte.Builder) { b.AddBytes(cert.SubjectKeyId) })
						} else {
							b.AddASN1Int64(1)
							b.AddASN1(cbasn1.SEQUENCE, func(b *cryptobyte.Builder) {
								b.AddBytes(cert.RawIssuer)
								b.AddASN1BigInt(cert.SerialNumber)
							})
						}
						algID(b, oidSHA256, nil)
						b.AddASN1(cbasn1.Tag(0).Constructed().ContextSpecific(), func(b *cryptobyte.Builder) {
							for _, a := range attrs {
								b.AddBytes(a)
							}
						})
						if o.pss {
							algID(b, oidRSAPSS, func(b *cryptobyte.Builder) {
								b.AddASN1(cbasn1.SEQUENCE, func(b *cryptobyte.Builder) {
									b.AddASN1(cbasn1.Tag(0).Constructed().ContextSpecific(), func(b *cryptobyte.Builder) { algID(b, oidSHA256, nil) })
									b.AddASN1(cbasn1.Tag(1).Constructed().ContextSpecific(), func(b *cryptobyte.Builder) {
										algID(b, oidMGF1, func(b *cryptobyte.Builder) { algID(b, oidSHA256, nil) })
									})
									b.AddASN1(cbasn1.Tag(2).Constructed().ContextSpecific(), func(b *cryptobyte.Builder) { b.AddASN1Int64(32) })
								})
							})
						} else {
							algID(b, oidSHA256RSA, nil)
						}
						b.AddASN1OctetString(sig)
					})
				})
			})
		})
	})
	der := b.BytesOrPanic()
	if o.ber {
		inner, _, ok := berNext(der, 0x30, 0)
		if !ok {
			t.Fatal("unreadable CMS")
		}
		der = append(append([]byte{0x30, 0x80}, inner...), 0, 0)
	}
	return der
}

func rsaSigner(t *testing.T) (*x509.Certificate, *rsa.PrivateKey) {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	return selfSigned(t, key), key
}

// Signed attributes signed as encoded, out of DER order, and RSASSA-PSS:
// the library cannot verify either, the encoding can.
func TestVerifyRaw(t *testing.T) {
	cert, key := rsaSigner(t)
	content := []byte("the signed bytes")
	for _, tc := range []struct {
		name string
		o    rawCMS
		note string
	}{
		{"unsorted attributes", rawCMS{unsorted: true}, "DER order"},
		{"RSASSA-PSS", rawCMS{pss: true}, ""},
		{"RSASSA-PSS, unsorted", rawCMS{pss: true, unsorted: true}, "DER order"},
	} {
		der := handCMS(t, content, cert, key, tc.o)
		p7, err := pkcs7.Parse(der)
		if err != nil {
			t.Fatalf("%s: %v", tc.name, err)
		}
		p7.Content = content
		if p7.Verify() == nil {
			t.Fatalf("%s: the library verifies it now: verifyRaw may go", tc.name)
		}
		note, err := verifyRaw(der, p7, cert)
		if err != nil || !strings.Contains(note, tc.note) || tc.note == "" && note != "" {
			t.Errorf("%s: note %q, err %v", tc.name, note, err)
		}
		// Other bytes: the message digest does not match.
		p7.Content = []byte("other bytes")
		var mismatch *pkcs7.MessageDigestMismatchError
		if _, err := verifyRaw(der, p7, cert); !errors.As(err, &mismatch) {
			t.Errorf("%s, other bytes: %v", tc.name, err)
		}
		// Another signer's key: the signature does not match.
		other, _ := rsaSigner(t)
		p7.Content = content
		if _, err := verifyRaw(der, p7, other); err == nil || err == errNotRaw {
			t.Errorf("%s, another key: %v", tc.name, err)
		}
	}
	// In DER order with PKCS #1 v1.5: the library's verdict stands.
	der := handCMS(t, content, cert, key, rawCMS{})
	p7, _ := pkcs7.Parse(der)
	p7.Content = content
	if err := p7.Verify(); err != nil {
		t.Fatal(err)
	}
	if _, err := verifyRaw(der, p7, cert); err != errNotRaw {
		t.Fatalf("sorted: %v", err)
	}
}

// A signer identified by key identifier, in DER or BER: told apart from an
// unreadable signature, so it needs review instead of being invalid.
func TestKeyIdentifierSigner(t *testing.T) {
	cert, key := rsaSigner(t)
	if len(cert.SubjectKeyId) == 0 {
		cert.SubjectKeyId = []byte{1, 2, 3, 4}
	}
	for _, ber := range []bool{false, true} {
		der := handCMS(t, []byte("x"), cert, key, rawCMS{ski: true, ber: ber})
		if _, err := pkcs7.Parse(der); err == nil {
			t.Fatalf("ber %v: the library reads key identifiers now", ber)
		}
		if shape, ok := readShape(der); !ok || !shape.signerSKI || !shape.eContentType.Equal(pkcs7.OIDData) {
			t.Errorf("ber %v: shape %+v, %v", ber, shape, ok)
		}
	}
}
