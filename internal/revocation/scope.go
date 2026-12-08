package revocation

import (
	"bytes"
	"crypto"
	_ "crypto/sha1" // OCSP CertIDs hash with SHA-1 by default
	_ "crypto/sha256"
	_ "crypto/sha512"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"fmt"
	"math/big"
	"slices"
	"time"
)

// What x/crypto/ocsp parses but does not hand out: every single response's
// CertID (it matches by serial only) and the responseExtensions.
type ocspResponseASN1 struct {
	Status   asn1.Enumerated
	Response struct {
		ResponseType asn1.ObjectIdentifier
		Response     []byte
	} `asn1:"explicit,tag:0,optional"`
}

type ocspBasicASN1 struct {
	TBS struct {
		Raw         asn1.RawContent
		Version     int `asn1:"optional,default:0,explicit,tag:0"`
		ResponderID asn1.RawValue
		ProducedAt  time.Time `asn1:"generalized"`
		Responses   []struct {
			CertID struct {
				HashAlgorithm pkix.AlgorithmIdentifier
				NameHash      []byte
				KeyHash       []byte
				Serial        *big.Int
			}
			// The status, times and extensions that follow are read by
			// x/crypto/ocsp; encoding/asn1 skips them here.
		}
		Extensions []pkix.Extension `asn1:"explicit,tag:1,optional"`
	}
}

var ocspHashes = map[string]crypto.Hash{
	"1.3.14.3.2.26":          crypto.SHA1,
	"2.16.840.1.101.3.4.2.1": crypto.SHA256,
	"2.16.840.1.101.3.4.2.2": crypto.SHA384,
	"2.16.840.1.101.3.4.2.3": crypto.SHA512,
}

var oidOCSPArchiveCutoff = asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 48, 1, 6}

// ocspDetails reads the OCSP response again for what x/crypto/ocsp leaves
// out. It reports whether the single response the library picks for cert
// (the first one with its serial) names cert's issuer too, by the hash of
// its name and key (RFC 6960 §4.1.1), and the response's archive cutoff
// (zero when absent).
func ocspDetails(raw []byte, cert, issuer *x509.Certificate) (matches bool, cutoff time.Time, err error) {
	var resp ocspResponseASN1
	if _, err := asn1.Unmarshal(raw, &resp); err != nil {
		return false, cutoff, err
	}
	var basic ocspBasicASN1
	if _, err := asn1.Unmarshal(resp.Response.Response, &basic); err != nil {
		return false, cutoff, err
	}
	for _, e := range basic.TBS.Extensions {
		if e.Id.Equal(oidOCSPArchiveCutoff) {
			if _, err := asn1.UnmarshalWithParams(e.Value, &cutoff, "generalized"); err != nil {
				return false, time.Time{}, fmt.Errorf("unreadable archive cutoff: %v", err)
			}
		}
	}
	for _, s := range basic.TBS.Responses {
		id := s.CertID
		if id.Serial == nil || id.Serial.Cmp(cert.SerialNumber) != 0 {
			continue
		}
		h, ok := ocspHashes[id.HashAlgorithm.Algorithm.String()]
		if !ok || !h.Available() {
			return false, cutoff, nil
		}
		return bytes.Equal(id.NameHash, digest(h, issuer.RawSubject)) &&
			bytes.Equal(id.KeyHash, digest(h, subjectKey(issuer))), cutoff, nil
	}
	return false, cutoff, nil
}

func digest(h crypto.Hash, b []byte) []byte {
	w := h.New()
	w.Write(b)
	return w.Sum(nil)
}

// subjectKey is the subjectPublicKey bit string's content, which an OCSP
// CertID hashes.
func subjectKey(c *x509.Certificate) []byte {
	var spki struct {
		Algorithm pkix.AlgorithmIdentifier
		Key       asn1.BitString
	}
	if _, err := asn1.Unmarshal(c.RawSubjectPublicKeyInfo, &spki); err != nil {
		return nil
	}
	return spki.Key.Bytes
}

// CRL extensions.
var (
	oidCRLNumber         = asn1.ObjectIdentifier{2, 5, 29, 20}
	oidDeltaCRLIndicator = asn1.ObjectIdentifier{2, 5, 29, 27}
	oidIssuingDistPoint  = asn1.ObjectIdentifier{2, 5, 29, 28}
	oidAuthorityKeyID    = asn1.ObjectIdentifier{2, 5, 29, 35}
	oidExpiredCertsOnCRL = asn1.ObjectIdentifier{2, 5, 29, 60}
	oidCRLReason         = asn1.ObjectIdentifier{2, 5, 29, 21}
	oidCRLInvalidityDate = asn1.ObjectIdentifier{2, 5, 29, 24}
	// The CRL extensions processed besides those crlScope reads.
	crlExtensionsProcessed = []asn1.ObjectIdentifier{oidCRLNumber, oidAuthorityKeyID}
)

// issuingDistPoint is RFC 5280 §5.2.5's extension.
type issuingDistPoint struct {
	DistributionPoint asn1.RawValue `asn1:"optional,tag:0"`
	OnlyUserCerts     bool          `asn1:"optional,tag:1"`
	OnlyCACerts       bool          `asn1:"optional,tag:2"`
	OnlySomeReasons   asn1.RawValue `asn1:"optional,tag:3"`
	IndirectCRL       bool          `asn1:"optional,tag:4"`
	OnlyAttrCerts     bool          `asn1:"optional,tag:5"`
}

// crlScope reports why crl cannot answer for cert, or nil when it can: a
// delta CRL, a critical extension (of the CRL or of an entry) that is not
// processed here, or an issuing distribution point whose scope leaves cert
// out (RFC 5280 §5.2, §5.3, §6.3.3). It also returns the CRL's
// ExpiredCertsOnCRL date (zero when absent).
func crlScope(crl *x509.RevocationList, cert *x509.Certificate) (expiredOn time.Time, err error) {
	for _, ext := range crl.Extensions {
		switch {
		case ext.Id.Equal(oidDeltaCRLIndicator):
			return expiredOn, fmt.Errorf("delta CRLs are not supported")
		case ext.Id.Equal(oidIssuingDistPoint):
			if err := idpCovers(ext.Value, cert); err != nil {
				return expiredOn, err
			}
		case ext.Id.Equal(oidExpiredCertsOnCRL):
			if _, err := asn1.UnmarshalWithParams(ext.Value, &expiredOn, "generalized"); err != nil {
				return time.Time{}, fmt.Errorf("unreadable CRL extension ExpiredCertsOnCRL: %v", err)
			}
		case ext.Critical && !slices.ContainsFunc(crlExtensionsProcessed, ext.Id.Equal):
			return expiredOn, fmt.Errorf("the CRL has a critical extension that is not supported (%s)", ext.Id)
		}
	}
	for _, e := range crl.RevokedCertificateEntries {
		for _, ext := range e.Extensions {
			if ext.Critical && !ext.Id.Equal(oidCRLReason) && !ext.Id.Equal(oidCRLInvalidityDate) {
				return expiredOn, fmt.Errorf("the CRL has an entry with a critical extension that is not supported (%s)", ext.Id)
			}
		}
	}
	return expiredOn, nil
}

func idpCovers(value []byte, cert *x509.Certificate) error {
	var idp issuingDistPoint
	if rest, err := asn1.Unmarshal(value, &idp); err != nil || len(rest) > 0 {
		return fmt.Errorf("unreadable issuing distribution point in the CRL")
	}
	isCA := cert.BasicConstraintsValid && cert.IsCA
	switch {
	case idp.IndirectCRL:
		return fmt.Errorf("indirect CRLs are not supported")
	case idp.OnlyAttrCerts:
		return fmt.Errorf("the CRL lists attribute certificates only")
	case len(idp.OnlySomeReasons.FullBytes) > 0:
		return fmt.Errorf("the CRL lists only some revocation reasons")
	case idp.OnlyCACerts && !isCA:
		return fmt.Errorf("the CRL lists CA certificates only")
	case idp.OnlyUserCerts && isCA:
		return fmt.Errorf("the CRL lists end-entity certificates only")
	}
	if len(idp.DistributionPoint.FullBytes) == 0 {
		return nil // the whole scope of the issuer
	}
	// distributionPoint [0] holds a DistributionPointName: fullName [0]
	// GeneralNames; the other choice (nameRelativeToCRLIssuer [1]) is not
	// matched. encoding/asn1 leaves the explicit [0] around it.
	var dp asn1.RawValue
	if rest, err := asn1.Unmarshal(idp.DistributionPoint.Bytes, &dp); err != nil || len(rest) > 0 {
		return fmt.Errorf("unreadable issuing distribution point in the CRL")
	}
	if dp.Class != asn1.ClassContextSpecific || dp.Tag != 0 {
		return fmt.Errorf("the CRL's distribution point is not supported")
	}
	for rest := dp.Bytes; len(rest) > 0; {
		var name asn1.RawValue
		var err error
		if rest, err = asn1.Unmarshal(rest, &name); err != nil {
			return fmt.Errorf("unreadable issuing distribution point in the CRL")
		}
		// uniformResourceIdentifier [6] IA5String, the only names
		// crypto/x509 reads from a certificate's CRL distribution points.
		if name.Class == asn1.ClassContextSpecific && name.Tag == 6 && slices.Contains(cert.CRLDistributionPoints, string(name.Bytes)) {
			return nil
		}
	}
	return fmt.Errorf("the CRL covers another distribution point than the certificate's")
}

// coversExpired reports whether an answer issued at issued may be relied on
// for a certificate that expired at notAfter: answered before it expired,
// or by a CA that keeps expired certificates on its CRL (ExpiredCertsOnCRL)
// or its OCSP records (archive cutoff) since a date not after notAfter.
// keptSince is zero when the answer states neither.
func coversExpired(issued, notAfter, keptSince time.Time) bool {
	return !issued.After(notAfter) || (!keptSince.IsZero() && !notAfter.Before(keptSince))
}
