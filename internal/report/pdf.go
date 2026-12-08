package report

import (
	"fmt"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/Refulgo/esign-app/internal/pdfsig"
	"github.com/Refulgo/esign-app/internal/pdfwrite"
	"github.com/Refulgo/esign-app/internal/qualified"
	"github.com/Refulgo/esign-app/internal/revocation"
	"github.com/Refulgo/esign-app/internal/trust"
	"github.com/Refulgo/esign-app/internal/validate"
)

// PDF writes r as an A4 PDF document (Helvetica, no font embedded).
func PDF(r Report) []byte {
	w := &writer{}
	w.newPage()

	w.text(margin, w.y-18, bold, 18, black, "Signature verification report")
	w.y -= 30
	w.row("Document", r.Document.Name)
	w.row("SHA-256", r.Document.SHA256)
	w.row("Size", formatSize(r.Document.Size))
	w.row("Report made", formatTime(r.Generated)+" with "+r.App+" "+r.Version)
	w.row("Settings", settingsText(r.Settings))
	trustLists := "not loaded"
	if r.TrustListsUpdated != nil {
		trustLists = "loaded " + formatTime(*r.TrustListsUpdated)
	}
	w.row("EU trusted lists", trustLists)
	w.gap(8)
	w.para(documentStatus(r.Status, len(r.Signatures)), bold, 12, statusColor(r.Status), 0)

	for i, s := range r.Signatures {
		w.gap(10)
		w.need(80)
		w.rule()
		who := s.SignerName
		if s.DocTimestamp {
			who = "document timestamp by " + who
		}
		w.para(fmt.Sprintf("Signature %d of %d: %s", i+1, len(r.Signatures), who), bold, 12, black, 0)
		w.para(statusText[s.Status], bold, 10, statusColor(s.Status), 0)
		w.gap(4)
		signature(w, s, r.Revisions)
	}

	if len(r.EmptyFields) > 0 {
		w.gap(10)
		w.need(40)
		w.rule()
		w.para("Empty signature fields", bold, 12, black, 0)
		w.para(strings.Join(r.EmptyFields, ", "), regular, 9, black, 0)
	}
	return w.bytes(r.Document.Name)
}

// signature writes one signature's details.
func signature(w *writer, s validate.Signature, revs []pdfsig.Revision) {
	field := s.FieldName
	if s.FieldLabel != "" && s.FieldLabel != s.FieldName {
		field = s.FieldLabel + " (" + s.FieldName + ")"
	}
	if s.Page != nil {
		field += ", page " + strconv.Itoa(*s.Page)
	} else {
		field += ", invisible"
	}
	w.row("Field", field)
	if s.SignedAt != nil {
		src := "the signer's computer clock"
		if s.SignedAtSource == "timestamp" {
			src = "the timestamp"
		}
		w.row("Signed", formatTime(*s.SignedAt)+", from "+src)
	}
	if t := s.Timestamp; t != nil {
		ts := t.Authority + ", " + formatTime(t.Time)
		switch {
		case t.Qualified:
			ts += " (qualified: " + t.Service + ")"
		case !t.Trusted:
			ts += " (not trusted)"
		}
		w.row("Timestamp", ts)
	}
	if !s.DocTimestamp {
		w.row("Qualification", qualificationText(s.Qualified))
	}
	w.row("Trusted via", trustText(s.Trust))
	ltv := "No: checking the signature after its certificates expire needs online revocation data"
	if s.LTV {
		ltv = "Yes: the signature carries the revocation data needed to check it after its certificates expire"
	}
	w.row("Long-term (LTV)", ltv)
	if s.ExpiresAt != nil && !s.LTV {
		w.row("Verifiable until", formatTime(*s.ExpiresAt))
	}
	if s.LTV && s.ProtectedUntil != nil {
		w.row("Protected until", formatTime(*s.ProtectedUntil)+" ("+protectionSource[s.ProtectedBy]+")")
	}
	w.row("Validated as of", formatTime(s.ValidationTime)+" ("+validationSource[s.ValidationTimeSource]+")")
	for _, kv := range [][2]string{{"Reason", s.Reason}, {"Location", s.Location}, {"Contact", s.ContactInfo}} {
		if kv[1] != "" {
			w.row(kv[0], kv[1])
		}
	}
	if s.Coverage == "partial" {
		w.row("Coverage", "The signature covers an earlier revision of the document")
	}

	w.subheading("Checks")
	for _, c := range s.Checks {
		if c.State == validate.NA {
			continue
		}
		w.item(checkState[c.State], checkColor(c.State), c.Label+": "+c.Detail)
	}

	if len(s.Chain) > 0 {
		w.subheading("Certificate chain (signer first)")
		chain := slices.Clone(s.Chain)
		slices.Reverse(chain)
		for _, c := range chain {
			w.need(36)
			name := c.CommonName
			if c.Organization != "" && c.Organization != c.CommonName {
				name += " (" + c.Organization + ")"
			}
			role := c.Role
			if c.Trusted {
				role += ", trust anchor"
			}
			w.para(name+": "+role, bold, 9, black, indent)
			w.para(fmt.Sprintf("Issued by %s · serial %s · valid %s to %s", c.Issuer, c.Serial, formatDate(c.ValidFrom), formatDate(c.ValidTo)), regular, 8, gray, indent)
			w.para("SHA-256 "+c.SHA256, regular, 8, gray, indent)
			if c.Revocation != nil {
				w.para("Revocation: "+revocationText(c.Revocation), regular, 8, revocationColor(c.Revocation.Status), indent)
			}
		}
	}

	if len(s.Changes) > 0 {
		w.subheading("Changes after signing")
		for _, c := range s.Changes {
			state, color := "Allowed", green
			switch {
			case c.Forbidden:
				state, color = "Forbidden", red
			case !c.Allowed:
				state, color = "Not allowed", amber
			}
			label := fmt.Sprintf("%s (%s", c.Label, revisionLabel(revs, c.Revision))
			if c.Page > 0 {
				label += fmt.Sprintf(", page %d", c.Page)
			}
			w.item(state, color, label+")")
		}
	}
}

// revisionLabel names revision number n of the file as the app does.
func revisionLabel(revs []pdfsig.Revision, n int) string {
	for _, r := range revs {
		if r.Number == n {
			return r.Label
		}
	}
	return fmt.Sprintf("Revision %d", n)
}

var statusText = map[string]string{
	validate.Valid:   "Valid",
	validate.Unknown: "Needs review: the signer or a timestamp could not be confirmed",
	validate.Invalid: "Invalid",
}

func documentStatus(status string, n int) string {
	switch status {
	case validate.Valid:
		if n == 1 {
			return "The signature is valid."
		}
		return fmt.Sprintf("All %d signatures are valid.", n)
	case validate.Invalid:
		return "At least one signature is invalid."
	case validate.Unknown:
		return "At least one signature needs review."
	}
	return "The document is not signed."
}

var checkState = map[string]string{validate.Pass: "Passed", validate.Warn: "Warning", validate.Fail: "Failed", validate.Info: "Note"}

var validationSource = map[string]string{
	validate.TimeTimestamp:   "the trusted timestamp",
	validate.TimeSigningTime: "the signing time the signer claims",
	validate.TimeCurrent:     "the current time",
}

func settingsText(s Settings) string {
	parts := []string{validate.ProfileName(s.Profile) + " profile"}
	if s.CurrentTime {
		parts = append(parts, "signatures checked at the current time")
	} else {
		parts = append(parts, "signatures checked at their signing time")
	}
	if s.RequireTimestamp {
		parts = append(parts, "timestamps required")
	}
	if s.OnlineRevocation {
		parts = append(parts, "online revocation checks on")
	} else {
		parts = append(parts, "online revocation checks off")
	}
	return strings.Join(parts, "; ")
}

// protectionSource explains Signature.ProtectedBy.
var protectionSource = map[string]string{
	validate.ByDocTimestamp: "the newest document timestamp's authority certificate expires",
	validate.ByTimestamp:    "its timestamp authority's certificate expires; add a document timestamp before then",
	validate.ByCertificate:  "its certificates expire; add a document timestamp before then",
}

func qualificationText(q qualified.Result) string {
	var s string
	switch q.Level {
	case "qes":
		s = "Qualified electronic signature (QES)"
	case "qeseal":
		s = "Qualified electronic seal (QESeal)"
	case "qc":
		s = "Advanced signature with a qualified certificate"
	default:
		if q.Detail != "" {
			return q.Detail
		}
		return "Not qualified"
	}
	if q.Service != "" {
		s += ", issued by " + q.Service
		if q.Country != "" {
			s += " (" + q.Country + ")"
		}
	}
	return s
}

func trustText(t *trust.Source) string {
	switch {
	case t == nil:
		return "Not trusted: the chain does not reach the EU trusted lists or a certificate you trust"
	case t.Kind == trust.SourceEUTL:
		return "EU trusted lists: " + t.Detail
	}
	return "Your trusted certificates: " + t.Detail
}

func revocationText(r *revocation.Result) string {
	s := r.Status
	switch r.Status {
	case revocation.Revoked:
		if r.RevokedAt != nil {
			s += " on " + formatTime(*r.RevokedAt)
		}
	case revocation.Unavailable:
		if r.Detail != "" {
			s += ": " + r.Detail
		}
	}
	if e := r.Evidence; e != nil {
		source := map[string]string{revocation.SourceCMS: "in the signature", revocation.SourceDSS: "in the document", revocation.SourceOnline: "fetched online"}[e.Source]
		s += fmt.Sprintf(" (%s %s, %s, issued %s)", strings.ToUpper(e.Method), source, e.Responder, formatTime(e.ThisUpdate))
	}
	return s
}

func formatTime(t time.Time) string { return t.Local().Format("2 Jan 2006 15:04:05 MST") }
func formatDate(t time.Time) string { return t.Local().Format("2 Jan 2006") }

func formatSize(n int64) string {
	switch {
	case n >= 1<<20:
		return fmt.Sprintf("%.1f MB (%d bytes)", float64(n)/(1<<20), n)
	case n >= 1<<10:
		return fmt.Sprintf("%.1f KB (%d bytes)", float64(n)/(1<<10), n)
	}
	return fmt.Sprintf("%d bytes", n)
}

// ---- layout ------------------------------------------------------------------

type rgb [3]float64

var (
	black = rgb{0.1, 0.1, 0.1}
	gray  = rgb{0.42, 0.42, 0.45}
	green = rgb{0.09, 0.5, 0.24}
	amber = rgb{0.7, 0.45, 0}
	red   = rgb{0.78, 0.1, 0.1}
)

func statusColor(s string) rgb {
	switch s {
	case validate.Valid:
		return green
	case validate.Invalid:
		return red
	case validate.Unknown:
		return amber
	}
	return black
}

func checkColor(state string) rgb {
	switch state {
	case validate.Pass:
		return green
	case validate.Warn:
		return amber
	case validate.Fail:
		return red
	}
	return gray
}

func revocationColor(status string) rgb {
	switch status {
	case revocation.Good:
		return black
	case revocation.Revoked:
		return red
	}
	return amber
}

const (
	pageW, pageH = 595.0, 842.0 // A4
	margin       = 50.0
	bottom       = 60.0 // room for the footer
	labelW       = 110.0
	indent       = 12.0
)

type font struct {
	res   string  // resource name
	base  string  // standard font
	width float64 // Helvetica widths scaled for the style
}

var (
	regular = font{"F1", "Helvetica", 1}
	bold    = font{"F2", "Helvetica-Bold", 1.08}
)

// page is one page being written: its own encoder, since an encoder holds
// at most 31 letters beyond WinAnsi.
type page struct {
	enc *pdfwrite.Encoder
	ops strings.Builder
}

type writer struct {
	pages []*page
	y     float64 // the top of the next line
}

func (w *writer) cur() *page { return w.pages[len(w.pages)-1] }

func (w *writer) newPage() {
	w.pages = append(w.pages, &page{enc: pdfwrite.NewEncoder()})
	w.y = pageH - margin
}

// need starts a new page unless h points fit above the footer.
func (w *writer) need(h float64) {
	if w.y-h < bottom {
		w.newPage()
	}
}

func (w *writer) gap(h float64) { w.y -= h }

func (w *writer) text(x, y float64, f font, size float64, c rgb, s string) {
	w.cur().text(x, y, f, size, c, s)
}

func (p *page) text(x, y float64, f font, size float64, c rgb, s string) {
	fmt.Fprintf(&p.ops, "BT /%s %s Tf %s rg %s Td %s Tj ET\n", f.res, num(size), pdfwrite.Nums(c[:]), pdfwrite.Nums([]float64{x, y}), pdfwrite.Literal(p.enc.Encode(s)))
}

// wrap breaks s into lines at most width points wide.
func (w *writer) wrap(s string, f font, size, width float64) []string {
	enc := w.cur().enc
	measure := func(t string) float64 { return enc.Width(enc.Encode(t)) * size * f.width }
	var lines []string
	for _, para := range strings.Split(s, "\n") {
		line := ""
		for _, word := range strings.Fields(para) {
			// A word wider than the line (a hash) is cut where it fills it.
			for measure(word) > width {
				if line != "" {
					lines, line = append(lines, line), ""
				}
				runes, used, n := []rune(word), 0.0, 0
				for n < len(runes)-1 {
					c := measure(string(runes[n]))
					if used+c > width {
						break
					}
					used += c
					n++
				}
				n = max(n, 1)
				lines = append(lines, string(runes[:n]))
				word = string(runes[n:])
			}
			switch {
			case line == "":
				line = word
			case measure(line+" "+word) <= width:
				line += " " + word
			default:
				lines, line = append(lines, line), word
			}
		}
		lines = append(lines, line)
	}
	return lines
}

// para writes wrapped text at the left margin plus x.
func (w *writer) para(s string, f font, size float64, c rgb, x float64) {
	lead := size * 1.35
	for _, line := range w.wrap(s, f, size, pageW-2*margin-x) {
		w.need(lead)
		w.text(margin+x, w.y-size, f, size, c, line)
		w.y -= lead
	}
}

// row writes a label and its wrapped value beside it.
func (w *writer) row(label, value string) { w.labelled(label, regular, gray, labelW, value) }

// item writes a state tag and its wrapped text.
func (w *writer) item(state string, c rgb, s string) { w.labelled(state, bold, c, 62, s) }

// labelled writes label in a column col points wide, and s wrapped beside it.
func (w *writer) labelled(label string, f font, c rgb, col float64, s string) {
	const size, lead = 9.0, 12.5
	lines := w.wrap(s, regular, size, pageW-2*margin-col)
	w.need(lead * float64(min(len(lines), 3)))
	w.text(margin, w.y-size, f, size, c, label)
	for _, line := range lines {
		w.need(lead)
		w.text(margin+col, w.y-size, regular, size, black, line)
		w.y -= lead
	}
}

func (w *writer) subheading(s string) {
	w.gap(6)
	w.need(40)
	w.para(s, bold, 10, black, 0)
	w.gap(2)
}

func (w *writer) rule() {
	fmt.Fprintf(&w.cur().ops, "0.85 0.85 0.87 RG 0.5 w %s m %s l S\n", pdfwrite.Nums([]float64{margin, w.y}), pdfwrite.Nums([]float64{pageW - margin, w.y}))
	w.y -= 10
}

// bytes finishes the pages (with their footers) and writes the document.
func (w *writer) bytes(docName string) []byte {
	var d pdfwrite.Document
	catalog := d.Reserve()
	pages := d.Reserve()
	var kids []string
	for i, p := range w.pages {
		footer := fmt.Sprintf("Verification report · %s · page %d of %d", docName, i+1, len(w.pages))
		p.text(margin, 46, regular, 7.5, gray, Notice)
		p.text(margin, 34, regular, 7.5, gray, footer)
		content := d.Add(pdfwrite.FlateStream("", []byte(p.ops.String())))
		res := fmt.Sprintf("<< /Font << /F1 %s /F2 %s >> >>", p.enc.Font(regular.base), p.enc.Font(bold.base))
		kids = append(kids, pdfwrite.ObjRef(d.Add(fmt.Sprintf("<< /Type /Page /Parent %s /MediaBox [0 0 %s %s] /Resources %s /Contents %s >>",
			pdfwrite.ObjRef(pages), num(pageW), num(pageH), res, pdfwrite.ObjRef(content)))))
	}
	d.Set(pages, fmt.Sprintf("<< /Type /Pages /Kids [%s] /Count %d >>", strings.Join(kids, " "), len(kids)))
	d.Set(catalog, "<< /Type /Catalog /Pages "+pdfwrite.ObjRef(pages)+" >>")
	info := d.Add("<< /Title " + pdfwrite.Text("Verification report: "+docName) + " /Producer " + pdfwrite.Text("Refulgo eSign") + " >>")
	return d.Bytes(catalog, " /Info "+pdfwrite.ObjRef(info))
}

func num(f float64) string { return strconv.FormatFloat(f, 'f', -1, 64) }
