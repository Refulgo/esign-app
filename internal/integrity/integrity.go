// Package integrity checks that a signature covers exactly what it claims
// and that its cryptography holds: the byte range, the digest of the signed
// bytes, the signature value, the signer certificate binding and the
// embedded timestamp. Trust, time and revocation are decided elsewhere.
package integrity

import (
	"bytes"
	"crypto"
	"crypto/sha1"
	_ "crypto/sha256" // registers SHA-224/256 for crypto.Hash
	_ "crypto/sha512" // registers SHA-384/512
	"crypto/x509"
	"encoding/asn1"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"slices"
	"time"

	"github.com/Refulgo/esign-app/internal/pdfsig"
	"github.com/digitorus/pdf"
	"github.com/digitorus/pkcs7"
	"github.com/digitorus/timestamp"
)

// Kinds of result.
const (
	OK        = "ok"
	ByteRange = "byterange" // the byte range does not describe the file properly
	Parse     = "parse"     // the signature (CMS) cannot be read
	Digest    = "digest"    // the signed bytes changed
	Signature = "signature" // the signature value does not verify
	Binding   = "binding"   // the signer certificate is not the one signed for (ESS)
	Malformed = "malformed" // the CMS breaks a rule of its format (content type)
	// Unsupported: the signature uses an algorithm (or names its signer in
	// a way) this app cannot check; not evidence of tampering.
	Unsupported = "unsupported"
)

// Timestamp kinds.
const (
	TSNone      = "none"
	TSOK        = "ok"
	TSParse     = "parse"     // the token cannot be read or its signature fails
	TSImprint   = "imprint"   // the token is for other data
	TSSignature = "signature" // the token's signature does not verify
	TSFormat    = "format"    // the token is not a TSTInfo token
	TSBinding   = "binding"   // the token's ESS attribute names another certificate
	// TSUnsupported: the token uses an algorithm this app cannot check.
	TSUnsupported = "unsupported"
)

// Result of a check.
type Result struct {
	Kind   string
	Detail string
	CMS    *pkcs7.PKCS7
	Signer *x509.Certificate
	// SigningTime is the CMS signingTime attribute, if any.
	SigningTime *time.Time

	// Weak lists the cryptographic constraints (ETSI TS 119 312) the
	// signature or its timestamp break: SHA-1, short RSA keys.
	Weak []string
	// Deviations lists where an ETSI.CAdES.detached signature departs from
	// the PAdES baseline (no signing-certificate attribute, a signing-time
	// attribute).
	Deviations []string

	TSKind    string
	TSDetail  string
	Timestamp *timestamp.Timestamp
	// DocTimestamp marks an ETSI.RFC3161 document timestamp, whose CMS is
	// the timestamp token itself.
	DocTimestamp bool
}

// CMS attributes the checks read (and internal/sign writes).
var (
	oidSigningCertificate   = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 9, 16, 2, 12}
	OIDSigningCertificateV2 = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 9, 16, 2, 47}
	OIDTimeStampToken       = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 9, 16, 2, 14}
)

// Check checks the signature dictionary v of the document (size bytes in r).
func Check(v pdf.Value, r io.ReaderAt, size int64) Result {
	res := Result{TSKind: TSNone, DocTimestamp: v.Key("SubFilter").Name() == "ETSI.RFC3161"}
	contents := []byte(v.Key("Contents").RawString())

	signed, err := signedBytes(v, r, size, contents)
	if err != nil {
		res.Kind, res.Detail = ByteRange, err.Error()
		return res
	}

	if res.DocTimestamp {
		return docTimestamp(res, contents, signed)
	}

	p7, err := pkcs7.Parse(contents)
	if err != nil {
		res.Kind, res.Detail = Parse, err.Error()
		if shape, ok := readShape(contents); ok && shape.signerSKI {
			res.Kind, res.Detail = Unsupported, "the signer is identified by its key identifier"
		}
		return res
	}
	res.CMS = p7
	if len(p7.Signers) != 1 {
		res.Kind, res.Detail = Parse, fmt.Sprintf("expected one signer, found %d", len(p7.Signers))
		return res
	}
	res.Signer = p7.GetOnlySigner()
	if res.Signer == nil {
		res.Kind, res.Detail = Parse, "the signer's certificate is not in the signature"
		return res
	}
	var st time.Time
	if p7.UnmarshalSignedAttribute(pkcs7.OIDAttributeSigningTime, &st) == nil && !st.IsZero() {
		res.SigningTime = &st
	}

	subFilter := v.Key("SubFilter").Name()
	// adbe.pkcs7.sha1 signs a SHA-1 of the bytes carried inside the CMS.
	if subFilter == "adbe.pkcs7.sha1" {
		sum := sha1.Sum(signed)
		if !bytes.Equal(p7.Content, sum[:]) {
			res.Kind, res.Detail = Digest, "the signed bytes do not match the signature"
			return res
		}
	} else {
		p7.Content = signed
	}

	err = verify(p7, res.Signer, res.SigningTime)
	if err != nil {
		// What the library cannot verify (signed attributes out of DER
		// order, RSASSA-PSS) is verified from the encoding.
		note, rerr := verifyRaw(contents, p7, res.Signer)
		switch {
		case rerr == nil:
			err = nil
			if note != "" {
				res.Deviations = append(res.Deviations, note)
			}
		case rerr != errNotRaw:
			err = rerr
		}
	}
	if err != nil {
		var mismatch *pkcs7.MessageDigestMismatchError
		switch {
		case errors.As(err, &mismatch):
			res.Kind, res.Detail = Digest, "the signed bytes do not match the signature"
		case unsupported(err):
			res.Kind, res.Detail = Unsupported, err.Error()
		default:
			res.Kind, res.Detail = Signature, err.Error()
		}
		return res
	}
	if err := contentTypeIs(p7, pkcs7.OIDData); err != nil {
		res.Kind, res.Detail = Malformed, err.Error()
		return res
	}
	if err := checkBinding(p7, res.Signer); err != nil {
		res.Kind, res.Detail = Binding, err.Error()
		return res
	}
	res.Kind = OK

	if subFilter == "adbe.pkcs7.sha1" {
		res.Weak = append(res.Weak, "the signature uses the adbe.pkcs7.sha1 format, which signs a SHA-1 digest")
	}
	res.Weak = append(res.Weak, weakSigner(p7, res.Signer, "the signature")...)
	if subFilter == "ETSI.CAdES.detached" {
		if len(p7.Signers[0].AuthenticatedAttributes) == 0 {
			res.Deviations = append(res.Deviations, "it has no signed attributes, which PAdES signatures require")
		} else if !hasSigningCertificate(p7) {
			res.Deviations = append(res.Deviations, "it has no signing-certificate attribute binding it to the signer's certificate")
		}
		if res.SigningTime != nil {
			res.Deviations = append(res.Deviations, "it carries a signing-time attribute, which PAdES signatures leave to the signature dictionary")
		}
	}

	tokens := 0
	for _, attr := range p7.Signers[0].UnauthenticatedAttributes {
		if !attr.Type.Equal(OIDTimeStampToken) {
			continue
		}
		if tokens++; tokens == 1 {
			tr := checkToken(attr.Value.Bytes, p7.Signers[0].EncryptedDigest)
			res.TSKind, res.TSDetail, res.Timestamp = tr.kind, tr.detail, tr.ts
			res.Weak = append(res.Weak, tr.weak...)
		}
		// A SET of more than one token.
		if rest, err := asn1.Unmarshal(attr.Value.Bytes, new(asn1.RawValue)); err == nil && len(rest) > 0 {
			tokens++
		}
	}
	if tokens > 1 {
		res.Deviations = append(res.Deviations, "it carries more than one signature timestamp; only the first is checked")
	}
	return res
}

// signedBytes checks the byte range: [0 a b c] with the gap between a and
// b holding exactly the /Contents hex string, and returns the bytes outside
// the gap.
func signedBytes(v pdf.Value, r io.ReaderAt, size int64, contents []byte) ([]byte, error) {
	br, err := pdfsig.ByteRange(v, size)
	if err != nil {
		return nil, err
	}
	a1, b0, b1 := br[1], br[2], br[3]
	// The gap holds /Contents as hex: about twice its length.
	if b0-a1 > 2*int64(len(contents))+1024 {
		return nil, errors.New("the byte range gap is not the signature value")
	}
	gap := make([]byte, b0-a1)
	if _, err := r.ReadAt(gap, a1); err != nil {
		return nil, err
	}
	if len(gap) < 2 || gap[0] != '<' || gap[len(gap)-1] != '>' {
		return nil, errors.New("the byte range gap is not the signature value")
	}
	hexDigits := bytes.Join(bytes.Fields(gap[1:len(gap)-1]), nil)
	if len(hexDigits)%2 == 1 {
		hexDigits = append(hexDigits, '0')
	}
	decoded := make([]byte, hex.DecodedLen(len(hexDigits)))
	if _, err := hex.Decode(decoded, hexDigits); err != nil || !bytes.Equal(decoded, contents) {
		return nil, errors.New("the byte range gap is not the signature value")
	}
	signed := make([]byte, a1+b1)
	if _, err := r.ReadAt(signed[:a1], 0); err != nil {
		return nil, err
	}
	if _, err := r.ReadAt(signed[a1:], b0); err != nil && !(errors.Is(err, io.EOF) && b0+b1 == size) {
		return nil, err
	}
	return signed, nil
}

// digestMatches compares the messageDigest attribute with the content.
// verify checks the digest and the signature value. pkcs7 refuses a
// signing time outside the signer's validity before it checks the signature
// value; that is a question of identity (validate reports it), so the
// signature is checked against a copy of the certificate valid at that time.
func verify(p7 *pkcs7.PKCS7, signer *x509.Certificate, signingTime *time.Time) error {
	i := slices.Index(p7.Certificates, signer)
	if signingTime == nil || !OutsideValidity(signer, *signingTime) || i < 0 {
		return p7.Verify()
	}
	widened := *signer
	widened.NotBefore, widened.NotAfter = *signingTime, *signingTime
	certs := p7.Certificates
	p7.Certificates = slices.Clone(certs)
	p7.Certificates[i] = &widened
	defer func() { p7.Certificates = certs }()
	return p7.Verify()
}

// OutsideValidity reports whether t falls outside c's validity period.
func OutsideValidity(c *x509.Certificate, t time.Time) bool {
	return t.Before(c.NotBefore) || t.After(c.NotAfter)
}

var hashOIDs = map[string]crypto.Hash{
	"1.3.14.3.2.26":          crypto.SHA1,
	"2.16.840.1.101.3.4.2.1": crypto.SHA256,
	"2.16.840.1.101.3.4.2.2": crypto.SHA384,
	"2.16.840.1.101.3.4.2.3": crypto.SHA512,
	"2.16.840.1.101.3.4.2.4": crypto.SHA224,
}

func hashFor(oid asn1.ObjectIdentifier) (crypto.Hash, bool) {
	h, ok := hashOIDs[oid.String()]
	return h, ok && h.Available()
}

// checkBinding checks the ESS signing-certificate(-v2) attribute, when
// present, names the signer's certificate (RFC 5035).
func checkBinding(p7 *pkcs7.PKCS7, signer *x509.Certificate) error {
	// v2 (any hash, SHA-256 by default), else v1 (SHA-1).
	var attr asn1.RawValue
	def := crypto.SHA256
	if p7.UnmarshalSignedAttribute(OIDSigningCertificateV2, &attr) != nil {
		if p7.UnmarshalSignedAttribute(oidSigningCertificate, &attr) != nil {
			return nil
		}
		def = crypto.SHA1
	}
	hash, sum, issuerSerial, err := firstCertHash(attr.FullBytes, def)
	if err != nil {
		return err
	}
	h := hash.New()
	h.Write(signer.Raw)
	if !bytes.Equal(h.Sum(nil), sum) {
		return errors.New("the signing-certificate attribute names another certificate")
	}
	return issuerSerialMatches(issuerSerial, signer)
}

// firstCertHash reads the first ESSCertID(v2) of a SigningCertificate(V2):
// SEQUENCE { certs SEQUENCE OF SEQUENCE { [hashAlgorithm,] certHash,
// [issuerSerial] } }, returning the IssuerSerial's DER when present.
func firstCertHash(der []byte, def crypto.Hash) (crypto.Hash, []byte, []byte, error) {
	bad := errors.New("unreadable signing-certificate attribute")
	var outer, certs, id asn1.RawValue
	if _, err := asn1.Unmarshal(der, &outer); err != nil {
		return 0, nil, nil, bad
	}
	if _, err := asn1.Unmarshal(outer.Bytes, &certs); err != nil {
		return 0, nil, nil, bad
	}
	if _, err := asn1.Unmarshal(certs.Bytes, &id); err != nil {
		return 0, nil, nil, bad
	}
	rest := id.Bytes
	hash := def
	var el asn1.RawValue
	rest, err := asn1.Unmarshal(rest, &el)
	if err != nil {
		return 0, nil, nil, bad
	}
	if el.Tag == asn1.TagSequence { // AlgorithmIdentifier
		var alg struct {
			Algorithm asn1.ObjectIdentifier
			Params    asn1.RawValue `asn1:"optional"`
		}
		if _, err := asn1.Unmarshal(el.FullBytes, &alg); err != nil {
			return 0, nil, nil, bad
		}
		h, ok := hashFor(alg.Algorithm)
		if !ok {
			return 0, nil, nil, errors.New("unsupported signing-certificate hash")
		}
		hash = h
		if rest, err = asn1.Unmarshal(rest, &el); err != nil {
			return 0, nil, nil, bad
		}
	}
	if el.Tag != asn1.TagOctetString {
		return 0, nil, nil, bad
	}
	var issuerSerial []byte
	if len(rest) > 0 {
		var is asn1.RawValue
		if _, err := asn1.Unmarshal(rest, &is); err != nil || is.Tag != asn1.TagSequence {
			return 0, nil, nil, bad
		}
		issuerSerial = is.FullBytes
	}
	return hash, el.Bytes, issuerSerial, nil
}

// tokenResult is the check of an RFC 3161 token.
type tokenResult struct {
	kind, detail string
	ts           *timestamp.Timestamp
	p7           *pkcs7.PKCS7
	weak         []string
}

// checkToken checks an RFC 3161 token over data: its signature (with the
// timestamp authority's certificate first in Certificates), that it holds
// a TSTInfo, its ESS signing-certificate attribute when present, and the
// message imprint.
func checkToken(token, data []byte) (tr tokenResult) {
	tr.kind = TSParse
	p7, err := pkcs7.Parse(token)
	if err != nil {
		tr.detail = err.Error()
		if shape, ok := readShape(token); ok && shape.signerSKI {
			tr.kind, tr.detail = TSUnsupported, "the timestamp authority is identified by its key identifier"
		}
		return tr
	}
	tr.p7 = p7
	if shape, ok := readShape(token); ok && !shape.eContentType.Equal(OIDTSTInfo) {
		tr.kind, tr.detail = TSFormat, fmt.Sprintf("the token holds content of type %s, not a timestamp", shape.eContentType)
		return tr
	}
	if err := contentTypeIs(p7, OIDTSTInfo); err != nil {
		tr.kind, tr.detail = TSFormat, err.Error()
		return tr
	}
	ts, err := timestamp.Parse(token)
	if err != nil {
		// Parsed as CMS, so its signature (or its TSTInfo) failed.
		tr.kind, tr.detail = TSSignature, err.Error()
		if unsupported(err) {
			tr.kind = TSUnsupported
		}
		return tr
	}
	tr.ts = ts
	signer := p7.GetOnlySigner()
	if signer != nil {
		ordered := []*x509.Certificate{signer}
		for _, c := range ts.Certificates {
			if !c.Equal(signer) {
				ordered = append(ordered, c)
			}
		}
		ts.Certificates = ordered
		if err := checkBinding(p7, signer); err != nil {
			tr.kind, tr.detail = TSBinding, err.Error()
			return tr
		}
	}
	if !ts.HashAlgorithm.Available() {
		tr.kind, tr.detail = TSUnsupported, "the timestamp's digest algorithm is not supported"
		return tr
	}
	h := ts.HashAlgorithm.New()
	h.Write(data)
	if !bytes.Equal(h.Sum(nil), ts.HashedMessage) {
		tr.kind, tr.detail = TSImprint, "the timestamp is for other data"
		return tr
	}
	tr.kind = TSOK
	if note := weakImprint(ts); note != "" {
		tr.weak = append(tr.weak, note)
	}
	tr.weak = append(tr.weak, weakSigner(p7, signer, "the timestamp authority's signature")...)
	return tr
}

func docTimestamp(res Result, token, signed []byte) Result {
	tr := checkToken(token, signed)
	res.TSKind, res.TSDetail = tr.kind, tr.detail
	if tr.p7 != nil {
		res.CMS, res.Signer = tr.p7, tr.p7.GetOnlySigner()
	}
	res.Timestamp, res.Weak = tr.ts, tr.weak
	switch tr.kind {
	case TSOK:
		res.Kind = OK
	case TSImprint:
		res.Kind, res.Detail = Digest, "the document changed after it was timestamped"
	case TSParse:
		res.Kind, res.Detail = Parse, tr.detail
	case TSFormat:
		res.Kind, res.Detail = Malformed, tr.detail
	case TSBinding:
		res.Kind, res.Detail = Binding, tr.detail
	case TSUnsupported:
		res.Kind, res.Detail = Unsupported, tr.detail
	default:
		res.Kind, res.Detail = Signature, tr.detail
	}
	return res
}
