//go:build vision && darwin

package ocr

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"strings"
	"testing"

	"github.com/Refulgo/esign-app/internal/pdfcrypt"
	"github.com/Refulgo/esign-app/internal/pdfwrite"
)

// Recognizes rendered text with the real Vision: upright, on a page shown
// rotated, and in scans placed sideways or upside down on an unrotated page
// (go test -tags vision ./internal/ocr).
func TestVisionLive(t *testing.T) {
	if !strings.Contains(strings.Join(Languages(), ","), "en-US") {
		t.Errorf("languages %v", Languages())
	}
	for _, c := range []struct {
		name    string
		rot     int    // the page's /Rotate
		tm      string // the text matrix
		viewRot int    // the view the text reads upright in
		// along and across map the word's place in user space to its
		// distance along and across the text from where it is drawn.
		along, across func(x, y float64) float64
	}{
		{"upright", 0, "1 0 0 1 72 700", 0, func(x, y float64) float64 { return x - 72 }, func(x, y float64) float64 { return y - 700 }},
		{"page rotated", 90, "0 1 -1 0 500 72", 90, func(x, y float64) float64 { return y - 72 }, func(x, y float64) float64 { return 500 - x }},
		{"sideways scan", 0, "0 1 -1 0 500 72", 90, func(x, y float64) float64 { return y - 72 }, func(x, y float64) float64 { return 500 - x }},
		{"scan reading down", 0, "0 -1 1 0 95 770", 270, func(x, y float64) float64 { return 770 - y }, func(x, y float64) float64 { return x - 95 }},
		{"upside down scan", 0, "-1 0 0 -1 523 142", 180, func(x, y float64) float64 { return 523 - x }, func(x, y float64) float64 { return 142 - y }},
	} {
		var d pdfwrite.Document
		content := fmt.Sprintf("BT /F1 36 Tf %s Tm (Invoice number 4521) Tj ET", c.tm)
		d.Add("<< /Type /Catalog /Pages 2 0 R >>")
		d.Add(fmt.Sprintf("<< /Type /Pages /Kids [3 0 R] /Count 1 /Rotate %d >>", c.rot))
		d.Add("<< /Type /Page /Parent 2 0 R /MediaBox [0 0 595 842] /Resources << /Font << /F1 5 0 R >> >> /Contents 4 0 R >>")
		d.Add(pdfwrite.Stream("", []byte(content)))
		d.Add("<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>")
		doc := d.Bytes(1, "")
		v := NewVision(doc)
		p, err := v.Page(0, 200, []string{"en-US"})
		v.Close()
		if err != nil {
			t.Fatal(err)
		}
		if p.Rot != c.viewRot {
			t.Errorf("%s: read turned %d, want %d", c.name, p.Rot, c.viewRot)
		}
		if len(p.Lines) != 1 || p.Lines[0].Text != "Invoice number 4521" || len(p.Lines[0].Words) != 3 {
			t.Fatalf("%s: lines %+v", c.name, p.Lines)
		}
		// "Invoice" starts where it is drawn, its box's bottom near the
		// baseline.
		w := p.Lines[0].Words[0]
		at := place(p.Box, p.Rot, w.X, w.Y, w.W, w.H)
		if a, b := c.along(at.X, at.Y), c.across(at.X, at.Y); a < -12 || a > 13 || b < -20 || b > 12 {
			t.Errorf("%s: word at %+v (%.0f along, %.0f across)", c.name, at, a, b)
		}
	}
}

// Run with the real Vision adds the recognized words (RDSESIGN_OCR_OUT
// names a file to write the result to, for a look in a viewer).
func TestVisionRun(t *testing.T) {
	var d pdfwrite.Document
	content := "BT /F1 28 Tf 72 700 Td (Factura pentru luna mai) Tj 0 -60 Td (Total de plata 125 lei) Tj ET"
	d.Add("<< /Type /Catalog /Pages 2 0 R >>")
	d.Add("<< /Type /Pages /Kids [3 0 R] /Count 1 >>")
	d.Add("<< /Type /Page /Parent 2 0 R /MediaBox [0 0 595 842] /Resources << /Font << /F1 5 0 R >> >> /Contents 4 0 R >>")
	d.Add(pdfwrite.Stream("", []byte(content)))
	d.Add("<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>")
	doc := d.Bytes(1, "")
	tail, n, err := Run(context.Background(), doc, Options{Pages: []int{0}, Langs: []string{"en-US"}}, nil)
	if err != nil || n != 1 {
		t.Fatal(n, err)
	}
	if !bytes.Contains(tail, []byte("/ToUnicode")) {
		t.Error("no text layer")
	}
	if out := os.Getenv("RDSESIGN_OCR_OUT"); out != "" {
		os.WriteFile(out, append(doc, tail...), 0o644)
	}
}

// CoreGraphics opens a document encrypted here (AES-256) with its open
// password, and not without it.
func TestVisionEncrypted(t *testing.T) {
	h, err := pdfcrypt.New("user pw", "owner pw", pdfcrypt.Perms{})
	if err != nil {
		t.Fatal(err)
	}
	var d pdfwrite.Document
	d.Add("<< /Type /Catalog /Pages 2 0 R >>")
	d.Add("<< /Type /Pages /Kids [3 0 R] /Count 1 >>")
	d.Add("<< /Type /Page /Parent 2 0 R /MediaBox [0 0 595 842] /Resources << /Font << /F1 5 0 R >> >> /Contents 4 0 R >>")
	d.Add(pdfwrite.FlateStream("", []byte("BT /F1 36 Tf 72 700 Td (Invoice number 4521) Tj ET")))
	d.Add("<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>")
	doc, err := d.Encrypted(1, " /ID [<0102> <0102>]", h)
	if err != nil {
		t.Fatal(err)
	}
	v := NewVision(doc)
	if _, err := v.Page(0, 200, []string{"en-US"}); err == nil {
		t.Fatal("recognized without the password")
	}
	v.Close()
	for _, pw := range []string{"user pw", "owner pw"} {
		v := NewVision(doc, "wrong", pw)
		p, err := v.Page(0, 200, []string{"en-US"})
		v.Close()
		if err != nil {
			t.Fatalf("%s: %v", pw, err)
		}
		if len(p.Lines) != 1 || p.Lines[0].Text != "Invoice number 4521" {
			t.Fatalf("%s: lines %+v", pw, p.Lines)
		}
	}
}
