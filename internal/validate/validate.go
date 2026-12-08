// Package validate checks a document's signatures the way Acrobat does:
// integrity of the signed bytes, the signer's chain to a trust anchor (EU
// trusted lists or manual) at the validation time, the timestamp, and the
// changes made after signing.
//
// Each check has a state; the signature status follows from them: any
// "fail" makes it invalid, any "warn" unknown, otherwise valid. A missing
// timestamp is informational (Acrobat's "signer's clock"), unless the user
// requires timestamps.
package validate

import (
	"crypto/x509"
	"time"

	"github.com/Refulgo/esign-app/internal/changes"
	"github.com/Refulgo/esign-app/internal/pdfsig"
	"github.com/Refulgo/esign-app/internal/qualified"
	"github.com/Refulgo/esign-app/internal/revocation"
	"github.com/Refulgo/esign-app/internal/trust"
)

// Status of a signature or document.
const (
	Valid     = "valid"
	Unknown   = "unknown"
	Invalid   = "invalid"
	Unsigned  = "unsigned"  // document only: no signed fields
	Unchecked = "unchecked" // document only: signed, not validated (verify on open is off)
	Checking  = "checking"  // document only: validation running
)

// Check states.
const (
	Pass = "pass"
	Warn = "warn"
	Fail = "fail"
	Info = "info"
	NA   = "na"
)

// Options are the user settings that affect validation.
type Options struct {
	// Profile is the validation profile (profile.go); "" is the standard one.
	Profile string
	// RequireTimestamp makes a missing timestamp a warning under the
	// standard profile.
	RequireTimestamp bool
	// CurrentTime checks every signature at the current time instead of its
	// trusted timestamp or claimed signing time.
	CurrentTime bool
	// Online lets revocation be checked with the certificate authorities
	// when a signature carries no usable revocation data.
	Online bool
}

// Inputs identifies what a validation result depends on besides the file:
// when they change, the result is stale.
type Inputs struct {
	Options
	TrustGeneration uint64
}

// Check is one line of the validation report.
type Check struct {
	ID     string `json:"id"`
	Label  string `json:"label"`
	State  string `json:"state"`
	Detail string `json:"detail"`
}

// Cert describes one certificate of the chain.
type Cert struct {
	Role         string    `json:"role"` // leaf, intermediate or root
	CommonName   string    `json:"commonName"`
	Organization string    `json:"organization,omitempty"`
	Email        string    `json:"email,omitempty"`
	Issuer       string    `json:"issuer"`
	Serial       string    `json:"serial"`
	ValidFrom    time.Time `json:"validFrom"`
	ValidTo      time.Time `json:"validTo"`
	Algorithm    string    `json:"algorithm"`
	KeyUsage     []string  `json:"keyUsage"`
	SHA256       string    `json:"sha256"`
	// Trusted marks the anchor the chain was trusted through.
	Trusted bool `json:"trusted"`
	// Revocation is the certificate's status (nil for the anchor and for
	// chains that are not trusted).
	Revocation *revocation.Result `json:"revocation,omitempty"`
}

// Timestamp is the RFC 3161 timestamp embedded in a signature.
type Timestamp struct {
	Time      time.Time `json:"time"`
	Authority string    `json:"authority"`
	Trusted   bool      `json:"trusted"`
	// Qualified marks a qualified timestamp (a TSA/QTST service granted on
	// the EU trusted lists at the time), naming the service.
	Qualified bool   `json:"qualified"`
	Service   string `json:"service,omitempty"`
	// ValidTo is when the authority's certificate expires.
	ValidTo time.Time `json:"validTo"`
}

// Signature is the result for one signed field.
type Signature struct {
	FieldName string `json:"fieldName"` // unique in a document
	// FieldLabel is how the field is shown: an XFA form's caption for it
	// ("Semnătură utilizator"), else its name.
	FieldLabel string     `json:"fieldLabel"`
	Page       *int       `json:"page"` // nil for invisible signatures
	Rect       [4]float64 `json:"rect"`
	// Initials are the field's other widgets: the signer's initials on
	// other pages, signed with it.
	Initials  []pdfsig.PageRect `json:"initials"`
	Revision  int               `json:"revision"`
	SubFilter string            `json:"subFilter"`
	// DocTimestamp marks a document timestamp (ETSI.RFC3161) rather than a
	// signature by a person or organization.
	DocTimestamp bool `json:"docTimestamp"`

	SignerName     string     `json:"signerName"`
	SignerEmail    string     `json:"signerEmail"`
	SignedAt       *time.Time `json:"signedAt"`
	SignedAtSource string     `json:"signedAtSource"` // "timestamp" or "signer-clock"
	Reason         string     `json:"reason"`
	Location       string     `json:"location"`
	ContactInfo    string     `json:"contactInfo"`
	Coverage       string     `json:"coverage"`

	// ValidationTime is when the chain was checked: the trusted timestamp,
	// the signing time the signer claims, or the current time.
	ValidationTime       time.Time `json:"validationTime"`
	ValidationTimeSource string    `json:"validationTimeSource"` // timestamp | signing-time | current
	// MDP is the DocMDP permission of a certification signature, 0 for an
	// approval signature.
	MDP int `json:"mdp"`
	// Changes made after this signature (later revisions).
	Changes []changes.Change `json:"changes"`
	// LTV is set when the embedded revocation data covers the chain, so the
	// signature can be validated after its certificates expire.
	LTV bool `json:"ltv"`
	// Qualified is the eIDAS qualification at signing time.
	Qualified qualified.Result `json:"qualified"`

	Status    string        `json:"status"`
	Trust     *trust.Source `json:"trust"` // nil when not trusted
	Timestamp *Timestamp    `json:"timestamp"`
	Checks    []Check       `json:"checks"`
	// Chain is ordered root first, leaf last.
	Chain []Cert `json:"chain"`
	// ExpiresAt is the earliest expiry in the chain: after it the signature
	// can no longer be verified unless it carries long-term validation data.
	ExpiresAt *time.Time `json:"expiresAt"`
	// ProtectedUntil is how long the signature stays verifiable as the
	// document stands: until the certificate of the authority behind the
	// newest valid, LTV document timestamp after it expires (ProtectedBy
	// "document-timestamp"), else its own timestamp's ("timestamp"), else
	// its chain's (ExpiresAt, "certificate"). Adding a new document
	// timestamp before then extends it (PAdES-LTA). nil when untrusted.
	ProtectedUntil *time.Time `json:"protectedUntil"`
	ProtectedBy    string     `json:"protectedBy"`

	// Certs are the parsed chain certificates, in Chain order.
	Certs []*x509.Certificate `json:"-"`
	// Layers locates a legacy layered appearance's status layer, if any.
	Layers *pdfsig.Layers `json:"-"`
}

// Protection sources (Signature.ProtectedBy).
const (
	ByDocTimestamp = "document-timestamp"
	ByTimestamp    = "timestamp"
	ByCertificate  = "certificate"
)

// protect sets each signature's ProtectedUntil from the document
// timestamps that follow it.
func protect(sigs []Signature) {
	for i := range sigs {
		s := &sigs[i]
		s.ProtectedUntil, s.ProtectedBy = nil, ""
		if s.Trust == nil {
			continue
		}
		for j := len(sigs) - 1; j > i; j-- {
			a := sigs[j]
			if a.DocTimestamp && a.Revision > s.Revision && a.Status == Valid && a.LTV && a.Timestamp != nil && a.Timestamp.Trusted {
				t := a.Timestamp.ValidTo
				s.ProtectedUntil, s.ProtectedBy = &t, ByDocTimestamp
				break
			}
		}
		switch {
		case s.ProtectedUntil != nil:
		case s.Timestamp != nil && s.Timestamp.Trusted:
			t := s.Timestamp.ValidTo
			s.ProtectedUntil, s.ProtectedBy = &t, ByTimestamp
		case s.ExpiresAt != nil:
			t := *s.ExpiresAt
			s.ProtectedUntil, s.ProtectedBy = &t, ByCertificate
		}
	}
}

// RenewWithin is how early RenewBy warns.
const RenewWithin = 365 * 24 * time.Hour

// RenewBy is when a document timestamp should be added at the latest to
// keep the document's long-term signatures verifiable: the earliest
// protection end of its valid LTV signatures, when it falls within
// RenewWithin of now (or has passed). nil when nothing needs renewing.
func RenewBy(sigs []Signature, now time.Time) *time.Time {
	var by *time.Time
	for _, s := range sigs {
		if s.Status != Valid || !s.LTV || s.ProtectedUntil == nil {
			continue
		}
		if by == nil || s.ProtectedUntil.Before(*by) {
			by = s.ProtectedUntil
		}
	}
	if by == nil || by.After(now.Add(RenewWithin)) {
		return nil
	}
	t := *by
	return &t
}

// UnsignedChanges are the changes made after the document's last
// signature (or document timestamp) that the signatures allow but none
// covers, as Acrobat reports "unsigned changes after the last signature";
// validation data and document properties aside. Changes not allowed are
// left out: they are the signature's own failure. None when it covers the
// whole file.
func UnsignedChanges(sigs []Signature) []changes.Change {
	var last *Signature
	for i := range sigs {
		if last == nil || sigs[i].Revision > last.Revision {
			last = &sigs[i]
		}
	}
	if last == nil {
		return nil
	}
	var out []changes.Change
	for _, c := range last.Changes {
		if c.Allowed && c.Kind != changes.DSS && c.Kind != changes.Metadata {
			out = append(out, c)
		}
	}
	return out
}

// DocumentStatus is the worst status of the signatures, or Unsigned.
func DocumentStatus(sigs []Signature) string {
	if len(sigs) == 0 {
		return Unsigned
	}
	status := Valid
	for _, s := range sigs {
		switch s.Status {
		case Invalid:
			return Invalid
		case Unknown:
			status = Unknown
		}
	}
	return status
}
