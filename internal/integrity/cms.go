package integrity

import (
	"bytes"
	"crypto"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"errors"
	"fmt"
	"math/big"
	"strings"

	"github.com/digitorus/pkcs7"
	"github.com/digitorus/timestamp"
)

// OIDTSTInfo is id-ct-TSTInfo, the content type of an RFC 3161 token.
var OIDTSTInfo = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 9, 16, 1, 4}

// MinRSABits is the smallest RSA key the cryptographic constraints accept
// (ETSI TS 119 312).
const MinRSABits = 2048

// cmsShape is what the CMS parser does not expose: the encapsulated content
// type, whether the first signer is identified by key identifier, and that
// signer's parts as encoded (for verifyRaw).
type cmsShape struct {
	eContentType asn1.ObjectIdentifier
	signerSKI    bool
	// signedAttrs are the signer's signed attributes as signed: their
	// encoding with the SET OF tag (nil when absent or of indefinite
	// length).
	signedAttrs []byte
	sigAlg      pkix.AlgorithmIdentifier
	signature   []byte
}

// readShape walks a ContentInfo holding SignedData, DER or BER (indefinite
// lengths included: the library converts BER before parsing, so a BER
// signature it cannot parse is still told apart). ok is false when it is
// not SignedData: the caller then skips what it would have checked.
func readShape(der []byte) (shape cmsShape, ok bool) {
	ci, _, ok1 := berNext(der, 0x30, 0)
	ct, rest, ok2 := berNext(ci, 0x06, 0)
	content, _, ok3 := berNext(rest, 0xa0, 0)
	sd, _, ok4 := berNext(content, 0x30, 0)
	if !ok1 || !ok2 || !ok3 || !ok4 || !oidIs(ct, 1, 2, 840, 113549, 1, 7, 2) {
		return cmsShape{}, false
	}
	_, sd, ok1 = berNext(sd, 0x02, 0) // version
	_, sd, ok2 = berNext(sd, 0x31, 0) // digestAlgorithms
	eci, sd, ok3 := berNext(sd, 0x30, 0)
	eType, _, ok4 := berNext(eci, 0x06, 0)
	if !ok1 || !ok2 || !ok3 || !ok4 || !readOID(eType, &shape.eContentType) {
		return cmsShape{}, false
	}
	for _, opt := range []byte{0xa0, 0xa1} { // certificates, crls
		if len(sd) > 0 && sd[0] == opt {
			_, sd, _ = berNext(sd, opt, 0)
		}
	}
	sis, _, ok1 := berNext(sd, 0x31, 0)
	si, _, ok2 := berNext(sis, 0x30, 0)
	_, si, ok3 = berNext(si, 0x02, 0) // version
	if !ok1 || !ok2 || !ok3 || len(si) == 0 {
		return cmsShape{}, false
	}
	shape.signerSKI = si[0] == 0x80
	_, si, ok1 = berNext(si, si[0], 0) // sid
	_, si, ok2 = berNext(si, 0x30, 0)  // digestAlgorithm
	if !ok1 || !ok2 {
		return shape, true
	}
	if len(si) > 0 && si[0] == 0xa0 {
		whole := si
		_, si, _ = berNext(si, 0xa0, 0)
		if len(whole) > 1 && whole[1] != 0x80 { // definite: the SET OF as encoded
			shape.signedAttrs = append([]byte{0x31}, whole[1:len(whole)-len(si)]...)
		}
	}
	alg, si, ok1 := berNext(si, 0x30, 0)
	sig, _, ok2 := berNext(si, 0x04, 0)
	if ok1 && ok2 {
		if _, err := asn1.Unmarshal(append(berHeader(0x30, len(alg)), alg...), &shape.sigAlg); err == nil {
			shape.signature = sig
		}
	}
	return shape, true
}

// berNext reads the element at the start of b, which must have tag want:
// its content and what follows it. Lengths may be indefinite (BER); tags
// are single bytes, as in CMS.
func berNext(b []byte, want byte, depth int) (content, rest []byte, ok bool) {
	if len(b) < 2 || b[0] != want || b[0]&0x1f == 0x1f || depth > 64 {
		return nil, nil, false
	}
	l, b := int(b[1]), b[2:]
	switch {
	case l == 0x80: // indefinite: constructed contents up to end-of-contents
		if want&0x20 == 0 {
			return nil, nil, false
		}
		for in := b; ; {
			if len(in) >= 2 && in[0] == 0 && in[1] == 0 {
				return b[:len(b)-len(in)], in[2:], true
			}
			if len(in) == 0 {
				return nil, nil, false
			}
			var ok bool
			if _, in, ok = berNext(in, in[0], depth+1); !ok {
				return nil, nil, false
			}
		}
	case l > 0x80:
		n := l & 0x7f
		if n > 4 || len(b) < n {
			return nil, nil, false
		}
		l = 0
		for _, c := range b[:n] {
			l = l<<8 | int(c)
		}
		b = b[n:]
	}
	if l < 0 || l > len(b) {
		return nil, nil, false
	}
	return b[:l], b[l:], true
}

// berHeader encodes a definite tag and length.
func berHeader(tag byte, n int) []byte {
	if n < 0x80 {
		return []byte{tag, byte(n)}
	}
	var l []byte
	for ; n > 0; n >>= 8 {
		l = append([]byte{byte(n)}, l...)
	}
	return append([]byte{tag, 0x80 | byte(len(l))}, l...)
}

func readOID(content []byte, oid *asn1.ObjectIdentifier) bool {
	_, err := asn1.Unmarshal(append(berHeader(0x06, len(content)), content...), oid)
	return err == nil
}

func oidIs(content []byte, want ...int) bool {
	var oid asn1.ObjectIdentifier
	return readOID(content, &oid) && oid.Equal(want)
}

// unsupported reports whether a verification error comes from an algorithm
// (or signer identification) the libraries cannot check, rather than from
// a signature that does not match.
func unsupported(err error) bool {
	var insecure x509.InsecureAlgorithmError
	if errors.Is(err, pkcs7.ErrUnsupportedAlgorithm) || errors.Is(err, x509.ErrUnsupportedAlgorithm) || errors.As(err, &insecure) {
		return true
	}
	s := strings.ToLower(err.Error())
	return strings.Contains(s, "unsupported") || strings.Contains(s, "not supported") || strings.Contains(s, "unknown hash")
}

// sha1OIDs are digest and signature algorithms built on SHA-1.
var sha1OIDs = map[string]bool{
	"1.3.14.3.2.26":        true, // sha1
	"1.2.840.113549.1.1.5": true, // sha1WithRSAEncryption
	"1.2.840.10045.4.1":    true, // ecdsa-with-SHA1
	"1.2.840.10040.4.3":    true, // dsa-with-sha1
	"1.3.14.3.2.29":        true, // sha1WithRSASignature (OIW)
}

// sha1Digest reports a digest algorithm identifiers pkcs7 hashes with
// SHA-1: those built on it, and the bare key algorithms rsaEncryption and
// id-dsa, which name no hash.
func sha1Digest(oid string) bool {
	return sha1OIDs[oid] || oid == "1.2.840.113549.1.1.1" || oid == "1.2.840.10040.4.1"
}

// weakSigner lists the cryptographic constraints (ETSI TS 119 312) one
// CMS signer breaks: SHA-1 digests or signatures, and RSA keys below
// MinRSABits. what names the signer in the notes.
func weakSigner(p7 *pkcs7.PKCS7, cert *x509.Certificate, what string) []string {
	var out []string
	if len(p7.Signers) == 1 {
		si := p7.Signers[0]
		if sha1Digest(si.DigestAlgorithm.Algorithm.String()) || sha1OIDs[si.DigestEncryptionAlgorithm.Algorithm.String()] {
			out = append(out, what+" uses SHA-1, which is no longer considered secure")
		}
	}
	if note := weakKey(cert, what); note != "" {
		out = append(out, note)
	}
	return out
}

func weakKey(cert *x509.Certificate, what string) string {
	if cert == nil {
		return ""
	}
	if k, ok := cert.PublicKey.(*rsa.PublicKey); ok && k.N.BitLen() < MinRSABits {
		return fmt.Sprintf("%s uses a %d-bit RSA key (at least %d bits are required)", what, k.N.BitLen(), MinRSABits)
	}
	return ""
}

// weakImprint notes a timestamp over a SHA-1 digest.
func weakImprint(ts *timestamp.Timestamp) string {
	if ts != nil && ts.HashAlgorithm == crypto.SHA1 {
		return "the timestamp is over a SHA-1 digest"
	}
	return ""
}

// contentTypeIs checks the content-type signed attribute, which RFC 5652
// requires whenever there are signed attributes, equals want.
func contentTypeIs(p7 *pkcs7.PKCS7, want asn1.ObjectIdentifier) error {
	if len(p7.Signers) != 1 || len(p7.Signers[0].AuthenticatedAttributes) == 0 {
		return nil
	}
	var ct asn1.ObjectIdentifier
	if err := p7.UnmarshalSignedAttribute(pkcs7.OIDAttributeContentType, &ct); err != nil {
		return errors.New("the signed attributes have no content type")
	}
	if !ct.Equal(want) {
		return fmt.Errorf("the signed content type is %s, not %s", ct, want)
	}
	return nil
}

// hasSigningCertificate reports whether the signer has an ESS
// signing-certificate(-v2) attribute.
func hasSigningCertificate(p7 *pkcs7.PKCS7) bool {
	var v asn1.RawValue
	return p7.UnmarshalSignedAttribute(OIDSigningCertificateV2, &v) == nil || p7.UnmarshalSignedAttribute(oidSigningCertificate, &v) == nil
}

// issuerSerialMatches checks an ESSCertID(v2)'s IssuerSerial
// (SEQUENCE { issuer GeneralNames, serialNumber INTEGER }) names cert:
// the same serial and, among its directory names, cert's issuer.
func issuerSerialMatches(der []byte, cert *x509.Certificate) error {
	if len(der) == 0 {
		return nil // optional
	}
	bad := errors.New("unreadable signing-certificate attribute")
	var is struct {
		Issuer asn1.RawValue
		Serial *big.Int
	}
	if rest, err := asn1.Unmarshal(der, &is); err != nil || len(rest) > 0 {
		return bad
	}
	if is.Serial == nil || is.Serial.Cmp(cert.SerialNumber) != 0 {
		return errors.New("the signing-certificate attribute names another certificate (serial number)")
	}
	names := is.Issuer.Bytes
	sawDirectory := false
	for len(names) > 0 {
		var gn asn1.RawValue
		var err error
		if names, err = asn1.Unmarshal(names, &gn); err != nil {
			return bad
		}
		if gn.Class != asn1.ClassContextSpecific || gn.Tag != 4 {
			continue
		}
		sawDirectory = true
		if bytes.Equal(gn.Bytes, cert.RawIssuer) {
			return nil
		}
		// The same name encoded differently (string types).
		var rdn, want pkix.RDNSequence
		if _, err := asn1.Unmarshal(gn.Bytes, &rdn); err == nil {
			if _, err := asn1.Unmarshal(cert.RawIssuer, &want); err == nil && rdn.String() == want.String() {
				return nil
			}
		}
	}
	if !sawDirectory {
		return nil // no directory name to compare
	}
	return errors.New("the signing-certificate attribute names another certificate (issuer)")
}
