package validate

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rsa"
	"crypto/x509"
	"encoding/asn1"
	"fmt"
	"strings"
	"time"

	"github.com/Refulgo/esign-app/internal/eutl"
	"github.com/Refulgo/esign-app/internal/trust"
)

// AnchoredChain verifies leaf against the store at time at and returns the
// first verified chain (leaf first) whose anchor is trusted for usages, with
// the anchor's index in it; anchor is -1 (and chain nil) when there is none.
func AnchoredChain(leaf *x509.Certificate, others []*x509.Certificate, store *trust.Store, at time.Time, eku x509.ExtKeyUsage, usages ...string) (chain []*x509.Certificate, src trust.Source, anchor int) {
	chains, err := leaf.Verify(verifyOpts(leaf, others, store.Pool(), at, eku))
	if err != nil {
		return nil, trust.Source{}, -1
	}
	for _, ch := range chains {
		if src, i := store.SourceOf(ch, at, usages...); i >= 0 {
			return ch, src, i
		}
	}
	return nil, trust.Source{}, -1
}

func verifyOpts(leaf *x509.Certificate, others []*x509.Certificate, roots *x509.CertPool, at time.Time, eku x509.ExtKeyUsage) x509.VerifyOptions {
	inter := x509.NewCertPool()
	for _, c := range others {
		if c != leaf {
			inter.AddCert(c)
		}
	}
	return x509.VerifyOptions{Roots: roots, Intermediates: inter, CurrentTime: at, KeyUsages: []x509.ExtKeyUsage{eku}}
}

// issuerWalk builds the chain from the embedded certificates alone, for
// display when it does not reach a trust anchor.
func issuerWalk(leaf *x509.Certificate, certs []*x509.Certificate) []*x509.Certificate {
	chain := []*x509.Certificate{leaf}
	for cur := leaf; len(chain) < 10 && !bytes.Equal(cur.RawSubject, cur.RawIssuer); {
		var next *x509.Certificate
		for _, c := range certs {
			if c != cur && bytes.Equal(c.RawSubject, cur.RawIssuer) && cur.CheckSignatureFrom(c) == nil {
				next = c
				break
			}
		}
		if next == nil {
			break
		}
		chain = append(chain, next)
		cur = next
	}
	return chain
}

func describe(c *x509.Certificate, role string, trusted bool) Cert {
	out := Cert{
		Role:       role,
		CommonName: eutl.DisplayName(c),
		Email:      email(c),
		Issuer:     IssuerName(c),
		Serial:     Serial(c),
		ValidFrom:  c.NotBefore,
		ValidTo:    c.NotAfter,
		Algorithm:  algorithm(c),
		KeyUsage:   keyUsage(c),
		SHA256:     eutl.Fingerprint(c),
		Trusted:    trusted,
	}
	if len(c.Subject.Organization) > 0 {
		out.Organization = c.Subject.Organization[0]
	}
	return out
}

// IssuerName is the issuer's common name, else its whole name.
func IssuerName(c *x509.Certificate) string {
	if c.Issuer.CommonName != "" {
		return c.Issuer.CommonName
	}
	return c.Issuer.String()
}

// Serial is the certificate's serial number in upper-case hex.
func Serial(c *x509.Certificate) string { return strings.ToUpper(c.SerialNumber.Text(16)) }

var oidEmail = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 9, 1}

func email(c *x509.Certificate) string {
	if len(c.EmailAddresses) > 0 {
		return c.EmailAddresses[0]
	}
	for _, n := range c.Subject.Names {
		if n.Type.Equal(oidEmail) {
			if s, ok := n.Value.(string); ok {
				return s
			}
		}
	}
	return ""
}

func algorithm(c *x509.Certificate) string {
	var bits int
	switch k := c.PublicKey.(type) {
	case *rsa.PublicKey:
		bits = k.N.BitLen()
	case *ecdsa.PublicKey:
		bits = k.Curve.Params().BitSize
	case ed25519.PublicKey:
		bits = 256
	}
	if bits == 0 {
		return c.SignatureAlgorithm.String()
	}
	return fmt.Sprintf("%s %d-bit · %s", c.PublicKeyAlgorithm, bits, c.SignatureAlgorithm)
}

var keyUsageNames = []struct {
	bit  x509.KeyUsage
	name string
}{
	{x509.KeyUsageDigitalSignature, "Digital signature"},
	{x509.KeyUsageContentCommitment, "Non-repudiation"},
	{x509.KeyUsageKeyEncipherment, "Key encipherment"},
	{x509.KeyUsageDataEncipherment, "Data encipherment"},
	{x509.KeyUsageKeyAgreement, "Key agreement"},
	{x509.KeyUsageCertSign, "Certificate signing"},
	{x509.KeyUsageCRLSign, "CRL signing"},
}

var extKeyUsageNames = map[x509.ExtKeyUsage]string{
	x509.ExtKeyUsageServerAuth:      "TLS server",
	x509.ExtKeyUsageClientAuth:      "TLS client",
	x509.ExtKeyUsageCodeSigning:     "Code signing",
	x509.ExtKeyUsageEmailProtection: "Email protection",
	x509.ExtKeyUsageTimeStamping:    "Time stamping",
	x509.ExtKeyUsageOCSPSigning:     "OCSP signing",
}

var oidDocSigning = map[string]string{
	"1.3.6.1.5.5.7.3.36":      "Document signing",
	"1.2.840.113583.1.1.5":    "Adobe Authentic Documents",
	"1.3.6.1.4.1.311.10.3.12": "Microsoft document signing",
}

func keyUsage(c *x509.Certificate) []string {
	out := []string{}
	for _, k := range keyUsageNames {
		if c.KeyUsage&k.bit != 0 {
			out = append(out, k.name)
		}
	}
	for _, e := range c.ExtKeyUsage {
		if n, ok := extKeyUsageNames[e]; ok {
			out = append(out, n)
		}
	}
	for _, oid := range c.UnknownExtKeyUsage {
		if n, ok := oidDocSigning[oid.String()]; ok {
			out = append(out, n)
		}
	}
	return out
}
