package report

import (
	"bytes"
	"encoding/json"
	"io"
	"strings"
	"testing"
	"time"

	"github.com/Refulgo/esign-app/internal/changes"
	"github.com/Refulgo/esign-app/internal/pdfwrite"
	"github.com/Refulgo/esign-app/internal/revocation"
	"github.com/Refulgo/esign-app/internal/validate"
	"github.com/digitorus/pdf"
)

func sample(n int) Report {
	now := time.Date(2026, 12, 4, 10, 0, 0, 0, time.UTC)
	page := 1
	var sigs []validate.Signature
	for i := 0; i < n; i++ {
		sigs = append(sigs, validate.Signature{
			FieldName: "Signature1", Page: &page, SignerName: "Ștefan Țăranu", SignedAt: &now, SignedAtSource: "timestamp",
			Status: validate.Valid, LTV: i%2 == 0, ValidationTime: now, ValidationTimeSource: validate.TimeTimestamp,
			Timestamp: &validate.Timestamp{Time: now, Authority: "Test TSA", Trusted: true},
			Checks:    []validate.Check{{ID: "integrity", Label: "Document integrity", State: validate.Pass, Detail: "The signed content has not been modified."}},
			Chain: []validate.Cert{
				{Role: "root", CommonName: "Root CA", Issuer: "Root CA", Serial: "01", Trusted: true, SHA256: strings.Repeat("AB", 32)},
				{Role: "leaf", CommonName: "Ștefan Țăranu", Issuer: "Root CA", Serial: "02", SHA256: strings.Repeat("CD", 32),
					Revocation: &revocation.Result{Status: revocation.Good, Evidence: &revocation.Evidence{Method: "ocsp", Source: revocation.SourceDSS, Responder: "Root CA", ThisUpdate: now}}},
			},
			Changes: []changes.Change{{Revision: 2, Kind: changes.Annotation, Label: "Comment added", Page: 1, Allowed: true}},
		})
	}
	return Report{App: "Refulgo eSign", Version: "1.0.0", Generated: now, Document: Document{Name: "contract.pdf", SHA256: strings.Repeat("EF", 32), Size: 12345}, Status: validate.Valid, Signatures: sigs, EmptyFields: []string{"Signature2"}}
}

func TestJSON(t *testing.T) {
	b, err := JSON(sample(1))
	if err != nil {
		t.Fatal(err)
	}
	var back Report
	if err := json.Unmarshal(b, &back); err != nil {
		t.Fatal(err)
	}
	if back.Schema != Schema || len(back.Signatures) != 1 || back.Signatures[0].SignerName != "Ștefan Țăranu" || back.Signatures[0].Chain[1].Revocation.Status != revocation.Good {
		t.Fatalf("round trip: %+v", back)
	}
	if back.Notice != Notice {
		t.Fatalf("notice %q", back.Notice)
	}
	if b, _ := JSON(Report{}); !strings.Contains(string(b), `"signatures": []`) {
		t.Fatalf("empty lists are written as []: %s", b)
	}
}

func TestPDF(t *testing.T) {
	for _, n := range []int{1, 12} {
		doc := PDF(sample(n))
		rdr, err := pdf.NewReader(bytes.NewReader(doc), int64(len(doc)))
		if err != nil {
			t.Fatal(err)
		}
		if n > 1 && rdr.NumPage() < 2 {
			t.Fatalf("%d signatures on %d page", n, rdr.NumPage())
		}
		var all strings.Builder
		for i := 1; i <= rdr.NumPage(); i++ {
			b, _ := io.ReadAll(rdr.Page(i).V.Key("Contents").Reader())
			all.Write(b)
		}
		text := all.String()
		enc := pdfwrite.NewEncoder()
		for _, want := range []string{"Signature verification report", "Valid", "Comment added", "page 1 of", Notice} {
			if !strings.Contains(text, string(enc.Encode(want))) {
				t.Errorf("%d signatures: %q missing", n, want)
			}
		}
		// The Romanian letters go through the page's /Differences, not "?".
		if strings.Contains(text, "?tefan") {
			t.Error("Ș written as ?")
		}
	}
}
