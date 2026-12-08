package integrity

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/rsa"
	"crypto/subtle"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"errors"
	"slices"

	"github.com/digitorus/pkcs7"
)

// oidRSAPSS is id-RSASSA-PSS (RFC 4055).
var oidRSAPSS = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 1, 10}

// oidMGF1 is id-mgf1.
var oidMGF1 = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 1, 8}

// pssParams are RSASSA-PSS-params, with RFC 4055's defaults (SHA-1, MGF1
// with SHA-1, a 20-byte salt).
type pssParams struct {
	Hash    pkix.AlgorithmIdentifier `asn1:"explicit,optional,tag:0"`
	MGF     pkix.AlgorithmIdentifier `asn1:"explicit,optional,tag:1"`
	Salt    int                      `asn1:"explicit,optional,tag:2,default:20"`
	Trailer int                      `asn1:"explicit,optional,tag:3,default:1"`
}

// errNotRaw: verifyRaw has nothing to add to the library's verdict.
var errNotRaw = errors.New("not verified from the encoding")

// verifyRaw verifies the signer of der (a CMS whose content p7.Content
// holds) from its encoding, where the library cannot: signed attributes
// not in DER order (the library encodes them again, sorted, and the
// signature was made over them as they are), and RSASSA-PSS signatures.
// The message digest is checked as the library does. note is a deviation
// to report; errNotRaw means neither case applies.
func verifyRaw(der []byte, p7 *pkcs7.PKCS7, signer *x509.Certificate) (note string, err error) {
	shape, ok := readShape(der)
	pss := shape.sigAlg.Algorithm.Equal(oidRSAPSS)
	unsorted := ok && shape.signedAttrs != nil && !derSorted(shape.signedAttrs)
	if !ok || shape.signature == nil || shape.signedAttrs == nil || !pss && !unsorted || len(p7.Signers) != 1 {
		return "", errNotRaw
	}
	si := p7.Signers[0]
	hash, ok := hashFor(si.DigestAlgorithm.Algorithm)
	if !ok {
		return "", errNotRaw
	}
	var digest []byte
	if err := p7.UnmarshalSignedAttribute(pkcs7.OIDAttributeMessageDigest, &digest); err != nil {
		return "", errors.New("the signed attributes have no message digest")
	}
	h := hash.New()
	h.Write(p7.Content)
	if subtle.ConstantTimeCompare(digest, h.Sum(nil)) != 1 {
		return "", &pkcs7.MessageDigestMismatchError{ExpectedDigest: digest, ActualDigest: h.Sum(nil)}
	}

	if pss {
		err = verifyPSS(signer, shape)
	} else {
		h := hash.New()
		h.Write(shape.signedAttrs)
		sum := h.Sum(nil)
		switch pub := signer.PublicKey.(type) {
		case *rsa.PublicKey:
			err = rsa.VerifyPKCS1v15(pub, hash, sum, shape.signature)
		case *ecdsa.PublicKey:
			if !ecdsa.VerifyASN1(pub, sum, shape.signature) {
				err = errors.New("ecdsa: verification error")
			}
		default:
			return "", errNotRaw
		}
	}
	if err != nil {
		return "", err
	}
	if unsorted {
		note = "its signed attributes are not in DER order"
	}
	return note, nil
}

// verifyPSS checks an RSASSA-PSS signature over the signed attributes.
func verifyPSS(signer *x509.Certificate, shape cmsShape) error {
	pub, ok := signer.PublicKey.(*rsa.PublicKey)
	if !ok {
		return errors.New("an RSASSA-PSS signature from a key that is not RSA")
	}
	var p pssParams
	if len(shape.sigAlg.Parameters.FullBytes) > 0 {
		if rest, err := asn1.Unmarshal(shape.sigAlg.Parameters.FullBytes, &p); err != nil || len(rest) > 0 {
			return errors.New("unreadable RSASSA-PSS parameters")
		}
	}
	hash := crypto.SHA1
	if len(p.Hash.Algorithm) > 0 {
		h, ok := hashFor(p.Hash.Algorithm)
		if !ok {
			return pkcs7.ErrUnsupportedAlgorithm
		}
		hash = h
	}
	// The mask is generated with MGF1 over the same hash (all crypto/rsa
	// supports).
	mgfHash := crypto.SHA1
	if len(p.MGF.Algorithm) > 0 {
		var inner pkix.AlgorithmIdentifier
		if !p.MGF.Algorithm.Equal(oidMGF1) {
			return pkcs7.ErrUnsupportedAlgorithm
		}
		if _, err := asn1.Unmarshal(p.MGF.Parameters.FullBytes, &inner); err != nil {
			return errors.New("unreadable RSASSA-PSS mask parameters")
		}
		h, ok := hashFor(inner.Algorithm)
		if !ok {
			return pkcs7.ErrUnsupportedAlgorithm
		}
		mgfHash = h
	}
	if mgfHash != hash || p.Trailer != 1 {
		return pkcs7.ErrUnsupportedAlgorithm
	}
	h := hash.New()
	h.Write(shape.signedAttrs)
	return rsa.VerifyPSS(pub, hash, h.Sum(nil), shape.signature, &rsa.PSSOptions{SaltLength: p.Salt, Hash: hash})
}

// derSorted reports whether the elements of a SET OF (its encoding) are in
// DER order: ascending as octet strings.
func derSorted(set []byte) bool {
	content, _, ok := berNext(set, 0x31, 0)
	if !ok {
		return true
	}
	var elems [][]byte
	for len(content) > 0 {
		_, rest, ok := berNext(content, content[0], 0)
		if !ok {
			return true
		}
		elems = append(elems, content[:len(content)-len(rest)])
		content = rest
	}
	return slices.IsSortedFunc(elems, bytes.Compare)
}
