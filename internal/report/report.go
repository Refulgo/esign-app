// Package report writes a document's verification report: every
// signature's validation result (signer, times, chain, revocation, LTV,
// qualification, changes after signing), as JSON for tools and as a PDF to
// attach to an audit or send to a client.
package report

import (
	"encoding/json"
	"time"

	"github.com/Refulgo/esign-app/internal/pdfsig"
	"github.com/Refulgo/esign-app/internal/validate"
)

// Schema is the JSON report's version: raised when a field changes
// meaning or goes away (new fields keep it).
const Schema = 1

// Notice says what a report is not: printed on every page of the PDF and
// carried by the JSON.
const Notice = "Local technical check only — not an eIDAS Article 33 qualified validation service."

// Report is what a verification report says.
type Report struct {
	Schema    int       `json:"schema"`
	Notice    string    `json:"notice"`
	App       string    `json:"app"`
	Version   string    `json:"version"`
	Generated time.Time `json:"generated"`
	Document  Document  `json:"document"`
	Settings  Settings  `json:"settings"`
	// TrustListsUpdated is when the EU trusted lists were last loaded
	// (nil when they never were).
	TrustListsUpdated *time.Time `json:"trustListsUpdated"`
	// Status is the document's: valid, unknown, invalid or unsigned.
	Status      string               `json:"status"`
	Signatures  []validate.Signature `json:"signatures"`
	EmptyFields []string             `json:"emptyFields"`
	// Revisions are the file's revisions; changes.Change.Revision is a
	// Number among them.
	Revisions []pdfsig.Revision `json:"revisions"`
}

// Document identifies the file the report is about.
type Document struct {
	Name   string `json:"name"`
	SHA256 string `json:"sha256"`
	Size   int64  `json:"size"`
}

// Settings are the validation settings the results depend on.
type Settings struct {
	// Profile is the validation profile: "" (standard), "lenient" or
	// "eidas-strict".
	Profile          string `json:"profile,omitempty"`
	RequireTimestamp bool   `json:"requireTimestamp"`
	CurrentTime      bool   `json:"currentTime"`
	OnlineRevocation bool   `json:"onlineRevocation"`
}

// JSON writes r as indented JSON.
func JSON(r Report) ([]byte, error) {
	r.Schema = Schema
	r.Notice = Notice
	if r.Signatures == nil {
		r.Signatures = []validate.Signature{}
	}
	if r.EmptyFields == nil {
		r.EmptyFields = []string{}
	}
	if r.Revisions == nil {
		r.Revisions = []pdfsig.Revision{}
	}
	return json.MarshalIndent(r, "", "  ")
}
