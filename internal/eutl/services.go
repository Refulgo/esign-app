package eutl

import (
	"crypto/x509"
	"encoding/base64"
	"sort"
	"strings"
	"time"

	"github.com/beevik/etree"
)

// eIDAS (Regulation 910/2014) applies from this date; before it, national
// "accredited" and "under supervision" statuses counted as granted.
var eIDASDate = time.Date(2016, 7, 1, 0, 0, 0, 0, time.UTC)

// Period is one status of a service, from From until the next period.
type Period struct {
	Type       string      `json:"type"`   // service type during the period
	Status     string      `json:"status"` // last segment of the status URI, e.g. "granted"
	From       time.Time   `json:"from"`
	Qualifiers []Qualifier `json:"qualifiers,omitempty"`
	// Additional holds AdditionalServiceInformation URIs, shortened
	// (ForeSignatures, ForeSeals, ForWebSiteAuthentication, RootCA-QC…).
	Additional []string `json:"additional,omitempty"`
}

// Qualifier is a Qualifications extension entry: qualifier URIs (shortened,
// e.g. "QCWithQSCD") applying to the certificates the criteria select.
type Qualifier struct {
	Qualifiers []string `json:"qualifiers"`
	Assert     string   `json:"assert"` // all | atLeastOne | none
	// Policies are policy sets: each set matches when the certificate has
	// every OID in it.
	Policies [][]string `json:"policies,omitempty"`
	// KeyUsage maps key usage bit names to the value required.
	KeyUsage map[string]bool `json:"keyUsage,omitempty"`
	// Nested are nested CriteriaList elements, each an entry of their own
	// (no Qualifiers) combined under Assert like a policy set.
	Nested []Qualifier `json:"nested,omitempty"`
	// Unsupported is set when the criteria use elements Refulgo eSign does not
	// evaluate (otherCriteriaList…): whether they select a certificate is
	// unknown, and qualified.Signature then errs on the side of the
	// restricting qualifiers (NotQualified, QCNoQSCD) applying.
	Unsupported bool `json:"unsupported,omitempty"`
}

// SubjectSKI identifies a service by subject name and key identifier.
type SubjectSKI struct {
	Subject string `json:"subject"`
	SKI     []byte `json:"ski"`
}

// Service is a CA/QC or TSA/QTST trust service with its status history.
type Service struct {
	Type        string       `json:"type"` // TypeCAQC or TypeQTST (current)
	TSP         string       `json:"tsp"`
	Name        string       `json:"name"`
	Country     string       `json:"country"`
	Certs       [][]byte     `json:"certs"`
	SubjectSKIs []SubjectSKI `json:"subjectSkis,omitempty"`
	// History is newest first; History[0] is the current status.
	History []Period `json:"history"`
}

// GrantedEquivalent reports whether a status counted as "granted" at t.
func GrantedEquivalent(status string, t time.Time) bool {
	switch status {
	case "granted":
		return true
	case "undersupervision", "accredited", "supervisionincessation", "setbynationallaw":
		return t.Before(eIDASDate)
	}
	return false
}

// Label names the service for display: "TSP · service (country)".
func (s *Service) Label() string { return s.TSP + " · " + s.Name + " (" + s.Country + ")" }

// StatusAt returns the period in force at t.
func (s *Service) StatusAt(t time.Time) (Period, bool) {
	for _, p := range s.History {
		if !p.From.After(t) {
			return p, true
		}
	}
	return Period{}, false
}

// GrantedAt reports whether the service was granted (of type typ) at t.
func (s *Service) GrantedAt(typ string, t time.Time) (Period, bool) {
	p, ok := s.StatusAt(t)
	return p, ok && p.Type == typ && GrantedEquivalent(p.Status, t)
}

// EverGranted reports whether the service was ever granted as typ.
func (s *Service) EverGranted(typ string) bool {
	for _, p := range s.History {
		if p.Type == typ && GrantedEquivalent(p.Status, p.From) {
			return true
		}
	}
	return false
}

// Certificates parses the service's certificates.
func (s *Service) Certificates() []*x509.Certificate {
	var out []*x509.Certificate
	for _, der := range s.Certs {
		if c, err := x509.ParseCertificate(der); err == nil {
			out = append(out, c)
		}
	}
	return out
}

func short(uri string) string {
	uri = strings.TrimSpace(uri)
	if i := strings.LastIndex(uri, "/"); i >= 0 {
		return uri[i+1:]
	}
	return uri
}

// ParseServices extracts the CA/QC and TSA/QTST services that were ever
// granted, with their status history, from a national trusted list.
func ParseServices(doc *etree.Document, country string) []Service {
	var out []Service
	for _, tsp := range doc.FindElements("//TrustServiceProviderList/TrustServiceProvider") {
		tspName := langText(tsp, "TSPInformation/TSPName/Name")
		for _, svc := range tsp.FindElements("TSPServices/TSPService") {
			info := svc.FindElement("ServiceInformation")
			if info == nil {
				continue
			}
			s := Service{
				Type:    strings.TrimPrefix(text(info, "ServiceTypeIdentifier"), svcPrefix),
				TSP:     tspName,
				Name:    langText(info, "ServiceName/Name"),
				Country: country,
			}
			for _, c := range certsUnder(info, "ServiceDigitalIdentity/DigitalId/X509Certificate") {
				s.Certs = append(s.Certs, c.Raw)
			}
			s.SubjectSKIs = subjectSKIs(info)
			s.History = append(s.History, period(info))
			for _, h := range svc.FindElements("ServiceHistory/ServiceHistoryInstance") {
				s.History = append(s.History, period(h))
			}
			sort.SliceStable(s.History, func(i, j int) bool { return s.History[i].From.After(s.History[j].From) })
			if s.EverGranted(TypeCAQC) || s.EverGranted(TypeQTST) {
				out = append(out, s)
			}
		}
	}
	return out
}

func subjectSKIs(info *etree.Element) []SubjectSKI {
	var subject string
	var ski []byte
	for _, d := range info.FindElements("ServiceDigitalIdentity/DigitalId") {
		if x := d.FindElement("X509SubjectName"); x != nil {
			subject = strings.TrimSpace(x.Text())
		}
		if x := d.FindElement("X509SKI"); x != nil {
			ski, _ = base64.StdEncoding.DecodeString(strings.Join(strings.Fields(x.Text()), ""))
		}
	}
	if subject == "" && len(ski) == 0 {
		return nil
	}
	return []SubjectSKI{{Subject: subject, SKI: ski}}
}

func period(e *etree.Element) Period {
	p := Period{
		Type:   strings.TrimPrefix(text(e, "ServiceTypeIdentifier"), svcPrefix),
		Status: short(text(e, "ServiceStatus")),
	}
	p.From, _ = time.Parse(time.RFC3339, text(e, "StatusStartingTime"))
	for _, u := range e.FindElements("ServiceInformationExtensions/Extension/AdditionalServiceInformation/URI") {
		p.Additional = append(p.Additional, short(u.Text()))
	}
	for _, q := range e.FindElements("ServiceInformationExtensions/Extension/Qualifications/QualificationElement") {
		p.Qualifiers = append(p.Qualifiers, qualifier(q))
	}
	return p
}

func qualifier(q *etree.Element) Qualifier {
	out := Qualifier{Assert: "all"}
	for _, u := range q.FindElements("Qualifiers/Qualifier") {
		out.Qualifiers = append(out.Qualifiers, short(u.SelectAttrValue("uri", "")))
	}
	cl := q.SelectElement("CriteriaList")
	if cl == nil {
		return out
	}
	criteria(cl, &out, 0)
	return out
}

// criteria reads a CriteriaList into q (nested lists up to a few levels).
func criteria(cl *etree.Element, q *Qualifier, depth int) {
	q.Assert = cl.SelectAttrValue("assert", "all")
	for _, child := range cl.ChildElements() {
		switch child.Tag {
		case "PolicySet":
			var set []string
			for _, id := range child.FindElements("PolicyIdentifier/Identifier") {
				set = append(set, strings.TrimPrefix(strings.TrimSpace(id.Text()), "urn:oid:"))
			}
			q.Policies = append(q.Policies, set)
		case "KeyUsage":
			if q.KeyUsage == nil {
				q.KeyUsage = map[string]bool{}
			}
			for _, bit := range child.SelectElements("KeyUsageBit") {
				q.KeyUsage[bit.SelectAttrValue("name", "")] = strings.TrimSpace(bit.Text()) == "true"
			}
		case "CriteriaList":
			if depth >= 4 {
				q.Unsupported = true
				continue
			}
			var n Qualifier
			criteria(child, &n, depth+1)
			q.Nested = append(q.Nested, n)
		case "Description":
		default:
			q.Unsupported = true // otherCriteriaList…
		}
	}
}
