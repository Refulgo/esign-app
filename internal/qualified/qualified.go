// Package qualified decides whether a signature is qualified under eIDAS:
// made with a qualified certificate (QC statements, issued by a CA/QC
// service granted on the EU trusted lists at signing time, as qualified by
// that service's list entry) and, for a qualified electronic signature or
// seal, with the key on a qualified signature creation device (QSCD).
package qualified

import (
	"crypto/x509"
	"encoding/asn1"
	"fmt"
	"slices"
	"time"

	"github.com/Refulgo/esign-app/internal/eutl"
)

// Levels.
const (
	QES    = "qes"    // qualified electronic signature
	QESeal = "qeseal" // qualified electronic seal
	QC     = "qc"     // advanced, with a qualified certificate (no QSCD)
)

// Purposes (QcType).
const (
	ESign = "esign"
	ESeal = "eseal"
	Web   = "web"
)

var (
	oidQCStatements = asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 1, 3}
	oidQcCompliance = asn1.ObjectIdentifier{0, 4, 0, 1862, 1, 1}
	oidQcSSCD       = asn1.ObjectIdentifier{0, 4, 0, 1862, 1, 4}
	oidQcType       = asn1.ObjectIdentifier{0, 4, 0, 1862, 1, 6}
	qcTypes         = map[string]string{
		"0.4.0.1862.1.6.1": ESign,
		"0.4.0.1862.1.6.2": ESeal,
		"0.4.0.1862.1.6.3": Web,
	}
)

// Statements are a certificate's qualified-certificate statements.
type Statements struct {
	Present    bool
	Compliance bool     // QcCompliance: issued as a qualified certificate
	SSCD       bool     // QcSSCD: the key is on a QSCD
	Types      []string // QcType purposes
}

// Parse reads the QC statements extension (ETSI EN 319 412-5).
func Parse(c *x509.Certificate) Statements {
	var st Statements
	for _, ext := range c.Extensions {
		if !ext.Id.Equal(oidQCStatements) {
			continue
		}
		st.Present = true
		var stmts []struct {
			ID   asn1.ObjectIdentifier
			Info asn1.RawValue `asn1:"optional"`
		}
		if _, err := asn1.Unmarshal(ext.Value, &stmts); err != nil {
			return st
		}
		for _, s := range stmts {
			switch {
			case s.ID.Equal(oidQcCompliance):
				st.Compliance = true
			case s.ID.Equal(oidQcSSCD):
				st.SSCD = true
			case s.ID.Equal(oidQcType):
				var types []asn1.ObjectIdentifier
				if _, err := asn1.Unmarshal(s.Info.FullBytes, &types); err == nil {
					for _, t := range types {
						if name, ok := qcTypes[t.String()]; ok {
							st.Types = append(st.Types, name)
						}
					}
				}
			}
		}
	}
	return st
}

// Lookup finds the EU trust service listing a certificate (trust.Store).
type Lookup interface {
	ServiceFor(cert *x509.Certificate, typ string, at time.Time) (eutl.Service, eutl.Period, bool)
}

// Result is a signature's qualification.
type Result struct {
	Level   string `json:"level"` // qes | qeseal | qc | "" (not qualified)
	QSCD    bool   `json:"qscd"`
	Purpose string `json:"purpose"` // esign | eseal | web
	// Service is the CA/QC service that issued the certificate, as listed.
	Service string `json:"service"`
	Country string `json:"country"`
	// Since is when the service's status at signing time started.
	Since *time.Time `json:"since,omitempty"`
	// Detail explains a certificate that claims to be qualified but is not
	// recognised as such.
	Detail string `json:"detail,omitempty"`
}

// Signature qualifies a signer (chain is leaf first) at signing time at.
// The trusted lists are read at that time only, as the usual checks do:
// ETSI TS 119 615 (4.4) also asks for the issuing service's status when
// the certificate was issued, which is deliberately not checked (a service
// granted at signing time is taken as granted for its certificates).
func Signature(chain []*x509.Certificate, at time.Time, lookup Lookup) Result {
	if len(chain) == 0 {
		return Result{}
	}
	leaf := chain[0]
	st := Parse(leaf)
	var svc eutl.Service
	var period eutl.Period
	found := false
	for _, c := range chain[1:] {
		if svc, period, found = lookup.ServiceFor(c, eutl.TypeCAQC, at); found {
			break
		}
	}
	if !found {
		if st.Compliance {
			return Result{Detail: "The certificate says it is qualified, but its issuer was not a qualified CA on the EU trusted lists when the signature was made."}
		}
		return Result{}
	}

	compliance, qscd := st.Compliance, st.SSCD
	purpose := ""
	if len(st.Types) > 0 {
		purpose = st.Types[0]
	}
	// A qualifier whose criteria cannot be evaluated (known false) is taken
	// to apply when it restricts (NotQualified, no QSCD) and ignored when it
	// grants, so an unreadable criterion never over-states the level. A
	// restriction that applies also wins over a grant for the same
	// certificate.
	notQualified, noQSCD, unsure := false, false, false
	for _, q := range period.Qualifiers {
		applies, known := matches(q, leaf)
		if !applies && known {
			continue
		}
		for _, uri := range q.Qualifiers {
			switch uri {
			case "NotQualified":
				notQualified = true
				unsure = unsure || !known
			case "QCNoSSCD", "QCNoQSCD":
				noQSCD = true
			}
			if !known {
				continue
			}
			switch uri {
			case "QCStatement":
				compliance = true
			case "QCWithSSCD", "QCWithQSCD", "QCQSCDManagedOnBehalf":
				qscd = true
			case "QCForESig":
				purpose = ESign
			case "QCForESeal":
				purpose = ESeal
			case "QCForWSA":
				purpose = Web
			}
		}
	}
	if noQSCD {
		qscd = false
	}
	if purpose == "" {
		purpose = ESign // a qualified certificate without QcType is for e-signatures
	}
	since := period.From
	res := Result{Purpose: purpose, Service: svc.Name, Country: svc.Country, Since: &since}
	switch {
	case notQualified && unsure:
		res.Detail = "The trusted list marks some certificates of this service as not qualified, under conditions that cannot be checked here, so this one is not counted as qualified."
		return res
	case notQualified:
		res.Detail = "The trusted list marks this certificate as not qualified."
		return res
	case !compliance:
		return Result{} // an ordinary certificate from a qualified CA
	case !allowsPurpose(period, purpose):
		res.Detail = fmt.Sprintf("The issuing service was not qualified for %s when the signature was made.", purposeName(purpose))
		return res
	}
	res.QSCD = qscd
	switch {
	case qscd && purpose == ESign:
		res.Level = QES
	case qscd && purpose == ESeal:
		res.Level = QESeal
	default:
		res.Level = QC
	}
	return res
}

// Timestamp reports whether a timestamp was issued by a qualified
// timestamp service (TSA/QTST granted at the time of the timestamp). chain
// is the timestamp authority's, leaf first: a list may name the service by
// the authority's own certificate or by the CA that issues it (ETSI TS 119
// 612, the service digital identity), so each is looked up in turn.
func Timestamp(chain []*x509.Certificate, at time.Time, lookup Lookup) (bool, string) {
	for _, c := range chain {
		if svc, _, ok := lookup.ServiceFor(c, eutl.TypeQTST, at); ok {
			return true, svc.Label()
		}
	}
	return false, ""
}

// allowsPurpose applies AdditionalServiceInformation: a service listing
// purposes is qualified only for those. Services without any (pre-eIDAS
// CA/QC entries) were for e-signatures.
func allowsPurpose(p eutl.Period, purpose string) bool {
	listed := map[string]string{"ForeSignatures": ESign, "ForeSeals": ESeal, "ForWebSiteAuthentication": Web}
	any := false
	for _, a := range p.Additional {
		if want, ok := listed[a]; ok {
			any = true
			if want == purpose {
				return true
			}
		}
	}
	return !any && purpose == ESign
}

func purposeName(p string) string {
	switch p {
	case ESeal:
		return "electronic seals"
	case Web:
		return "website authentication"
	}
	return "electronic signatures"
}

var keyUsageBits = map[string]x509.KeyUsage{
	"digitalSignature": x509.KeyUsageDigitalSignature, "nonRepudiation": x509.KeyUsageContentCommitment,
	"contentCommitment": x509.KeyUsageContentCommitment, "keyEncipherment": x509.KeyUsageKeyEncipherment,
	"dataEncipherment": x509.KeyUsageDataEncipherment, "keyAgreement": x509.KeyUsageKeyAgreement,
	"keyCertSign": x509.KeyUsageCertSign, "crlSign": x509.KeyUsageCRLSign,
	"encipherOnly": x509.KeyUsageEncipherOnly, "decipherOnly": x509.KeyUsageDecipherOnly,
}

// matches evaluates a qualifier's criteria list against the certificate.
// known is false when the result depends on criteria Refulgo eSign does not
// evaluate (Unsupported); applies is then meaningless.
func matches(q eutl.Qualifier, c *x509.Certificate) (applies, known bool) {
	var results []bool
	for _, set := range q.Policies {
		ok := len(set) > 0
		for _, oid := range set {
			ok = ok && slices.ContainsFunc(c.PolicyIdentifiers, func(p asn1.ObjectIdentifier) bool { return p.String() == oid })
		}
		results = append(results, ok)
	}
	if len(q.KeyUsage) > 0 {
		ok := true
		for name, want := range q.KeyUsage {
			bit, known := keyUsageBits[name]
			ok = ok && known && (c.KeyUsage&bit != 0) == want
		}
		results = append(results, ok)
	}
	unknown := q.Unsupported
	for _, n := range q.Nested {
		ok, k := matches(n, c)
		if !k {
			unknown = true
			continue
		}
		results = append(results, ok)
	}
	if len(results) == 0 && !unknown {
		return q.Assert != "none", true // no criteria: applies to all
	}
	anyTrue, anyFalse := slices.Contains(results, true), slices.Contains(results, false)
	switch q.Assert {
	case "atLeastOne":
		if anyTrue {
			return true, true
		}
		return false, !unknown
	case "none":
		if anyTrue {
			return false, true
		}
		return true, !unknown
	}
	if anyFalse {
		return false, true
	}
	return true, !unknown
}
