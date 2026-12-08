package sign

import (
	"crypto/x509"
	"encoding/asn1"
	"fmt"
	"strings"
	"time"
	"unicode"

	"github.com/Refulgo/esign-app/internal/eutl"
	"github.com/Refulgo/esign-app/internal/pdfwrite"
	"github.com/digitorus/pdf"
)

// appearanceText is what a visible signature shows: the signer's
// handwritten signature when there is one, else the name in large type,
// then smaller detail lines.
type appearanceText struct {
	Name    string
	Drawing *pdfwrite.Drawing
	Scale   float64 // the drawing's size in its box (pdfwrite.ClampScale)
	Details []string
}

func appearanceLines(cert *x509.Certificate, now time.Time, req Request) appearanceText {
	name := eutl.DisplayName(cert)
	t := appearanceText{Name: name, Drawing: req.Drawing, Scale: pdfwrite.ClampScale(req.DrawingScale), Details: []string{
		"Digitally signed by " + name,
		"Date: " + now.Format("2006.01.02 15:04:05 -07'00'"),
	}}
	if req.Reason != "" {
		t.Details = append(t.Details, "Reason: "+req.Reason)
	}
	if req.Location != "" {
		t.Details = append(t.Details, "Location: "+req.Location)
	}
	return t
}

// addAppearance adds the appearance stream for a widget of the given
// rectangle on a page shown rotated by rotate degrees; none for an
// invisible (zero-area) one. On a rotated page the text is laid out in the
// box as the reader sees it and turned back by the form's /Matrix, so it
// reads upright (the widget's /MK /R says the same to form editors).
func addAppearance(u *pdfwrite.Update, rect [4]float64, rotate int, content contentFunc) (pdf.Ptr, bool) {
	w, h := rect[2]-rect[0], rect[3]-rect[1]
	if w < 1 || h < 1 {
		return pdf.Ptr{}, false
	}
	w, h = readerSize(w, h, rotate)
	ops, resources := content(w, h)
	dict := fmt.Sprintf("/Type /XObject /Subtype /Form /BBox [0 0 %s] /Resources %s", pdfwrite.Nums([]float64{w, h}), resources)
	if m, ok := rotation[rotate]; ok {
		dict += " /Matrix [" + m + "]"
	}
	return u.Add(pdfwrite.FlateStream(dict, []byte(ops))), true
}

// readerSize is a w × h box of a page shown rotated by rotate degrees, as
// the reader sees it.
func readerSize(w, h float64, rotate int) (float64, float64) {
	if rotate == 90 || rotate == 270 {
		return h, w
	}
	return w, h
}

// contentFunc draws an appearance in a w × h box (as the reader sees it)
// and returns its content and resources.
type contentFunc func(w, h float64) (string, string)

// boxContent draws an empty signature box: a light dashed frame and "Sign
// here", so it shows in any viewer and on paper.
func boxContent(w, h float64) (string, string) {
	return labelledBox("Sign here", w, h)
}

// labelledBox is a dashed frame with text in its middle.
func labelledBox(text string, w, h float64) (string, string) {
	e := pdfwrite.NewEncoder()
	label := e.Encode(text)
	size := min(h*0.3, w*0.8/e.Width(label), 11)
	var b strings.Builder
	fmt.Fprintf(&b, "q 0.55 G 0.75 w [3 2] 0 d 0.5 0.5 %.2f %.2f re S Q\n", w-1, h-1)
	if size >= 4 {
		fmt.Fprintf(&b, "BT /F1 %.2f Tf 0.55 g 1 0 0 1 %.2f %.2f Tm %s Tj ET", size, (w-size*e.Width(label))/2, (h-size*0.7)/2, pdfwrite.Literal(label))
	}
	return b.String(), e.Resources()
}

// initialsBoxContent draws an empty initials box for another signer: a
// dashed frame with "Initials".
func initialsBoxContent(w, h float64) (string, string) {
	return labelledBox("Initials", w, h)
}

// rotation turns an appearance counter-clockwise by a page's rotation.
var rotation = map[int]string{90: "0 1 -1 0 0 0", 180: "-1 0 0 -1 0 0", 270: "0 -1 1 0 0 0"}

// widgetMK is the widget's /MK entry for a page rotation, "" for none.
func widgetMK(rotate int) string {
	if rotate == 0 {
		return ""
	}
	return fmt.Sprintf("<< /R %d >>", rotate)
}

// content lays the appearance out in a w × h box. A wide box gets two
// columns, as Acrobat draws them: the handwritten signature (or the name)
// on the left, the details on the right. A narrower one stacks them. It
// returns the content and the resources naming its font.
func (t appearanceText) content(w, h float64) (string, string) {
	const pad, leading = 0.04, 1.2
	e := pdfwrite.NewEncoder()
	name := e.Encode(t.Name)
	details := make([][]byte, len(t.Details))
	widest := 0.1
	for i, d := range t.Details {
		details[i] = e.Encode(d)
		widest = max(widest, e.Width(details[i]))
	}
	nameWidth := max(e.Width(name), 0.1)
	innerH := h * (1 - 2*pad)
	block := float64(len(details)) * leading // detail lines, in units of their size
	drawn := !t.Drawing.Empty()

	var b strings.Builder
	b.WriteString("q\n")
	if w >= 2.5*h {
		// Two columns, each vertically centred.
		split := w * 0.45
		if drawn {
			b.WriteString(t.drawing(w*pad, h*pad, split-w*pad, h*(1-pad)))
		}
		b.WriteString("BT 0 g\n")
		if !drawn {
			nameSize := min(innerH*0.6, (split-2*w*pad)/nameWidth)
			fmt.Fprintf(&b, "/F1 %.2f Tf 1 0 0 1 %.2f %.2f Tm %s Tj\n", nameSize, w*pad, (h-nameSize*0.7)/2, pdfwrite.Literal(name))
		}
		size := min((w-split-w*pad)/widest, innerH/block)
		top := (h+size*block)/2 - size
		writeLines(&b, details, size, leading, split, top)
	} else {
		inner := w * (1 - 2*pad)
		nameSize := min(h*0.4, inner/nameWidth)
		top := h * (1 - pad) // where the next part starts, going down
		if drawn {
			dh := innerH * 0.55
			b.WriteString(t.drawing(w*pad, top-dh, w*(1-pad), top))
			top -= dh + innerH*0.03
		}
		b.WriteString("BT 0 g\n")
		if !drawn {
			fmt.Fprintf(&b, "/F1 %.2f Tf 1 0 0 1 %.2f %.2f Tm %s Tj\n", nameSize, w*pad, top-nameSize, pdfwrite.Literal(name))
			top -= nameSize * leading
		}
		size := min(inner/widest, (top-h*pad)/block, nameSize*0.6)
		writeLines(&b, details, size, leading, w*pad, top-size)
	}
	b.WriteString("ET Q")
	return b.String(), e.Resources()
}

// drawing draws the handwritten signature at its scale, centred in the box.
func (t appearanceText) drawing(x0, y0, x1, y1 float64) string {
	k := (1 - t.Scale) / 2
	dx, dy := (x1-x0)*k, (y1-y0)*k
	return t.Drawing.Ops(x0+dx, y0+dy, x1-dx, y1-dy)
}

// writeLines writes lines at size from (x, y) downwards.
func writeLines(b *strings.Builder, lines [][]byte, size, leading, x, y float64) {
	if size < 1 || len(lines) == 0 {
		return
	}
	fmt.Fprintf(b, "/F1 %.2f Tf %.2f TL 1 0 0 1 %.2f %.2f Tm\n", size, size*leading, x, y)
	for i, l := range lines {
		if i > 0 {
			b.WriteString("T* ")
		}
		b.WriteString(pdfwrite.Literal(l) + " Tj\n")
	}
}

// content draws the initials: the handwritten ones, else the text (or the
// certificate's initials) in type, centred in the box.
func (in *Initials) content(cert *x509.Certificate) contentFunc {
	return func(w, h float64) (string, string) {
		const pad = 0.08
		text := in.text(cert)
		if text == "" {
			return in.Drawing.Ops(w*pad, h*pad, w*(1-pad), h*(1-pad)), "<< >>"
		}
		e := pdfwrite.NewEncoder()
		b := e.Encode(text)
		size := min(h*0.55, w*(1-2*pad)/max(e.Width(b), 0.1))
		ops := fmt.Sprintf("BT /F1 %.2f Tf 0 g 1 0 0 1 %.2f %.2f Tm %s Tj ET", size, (w-size*e.Width(b))/2, (h-size*0.7)/2, pdfwrite.Literal(b))
		return ops, e.Resources()
	}
}

// text is what the initials say in type: "" when they are drawn (or when
// nothing can be shown, which blank reports).
func (in *Initials) text(cert *x509.Certificate) string {
	switch {
	case !in.Drawing.Empty():
		return ""
	case in.Text != "":
		return in.Text
	}
	return InitialsOf(cert)
}

// blank reports whether the initials would show nothing: no drawing, and
// no text from the request or the certificate.
func (in *Initials) blank(cert *x509.Certificate) bool {
	return in.Drawing.Empty() && in.text(cert) == ""
}

// InitialsOf is the certificate holder's initials ("R.A." for Rareș
// Ailincăi): from the given name and surname, else the common name's words.
func InitialsOf(cert *x509.Certificate) string {
	if cert == nil {
		return ""
	}
	var words []string
	if g, sn := strings.Join(nameAttr(cert, oidGivenName), " "), strings.Join(nameAttr(cert, oidSurname), " "); g != "" && sn != "" {
		words = append(strings.Fields(g), strings.Fields(sn)...)
	} else {
		words = strings.Fields(cert.Subject.CommonName)
	}
	var b strings.Builder
	for _, w := range words {
		r := []rune(w)
		if len(r) > 0 && unicode.IsLetter(r[0]) {
			b.WriteString(strings.ToUpper(string(r[0])) + ".")
		}
	}
	return b.String()
}

var (
	oidGivenName = asn1.ObjectIdentifier{2, 5, 4, 42}
	oidSurname   = asn1.ObjectIdentifier{2, 5, 4, 4}
)

// nameAttr is the values of a subject attribute.
func nameAttr(cert *x509.Certificate, oid asn1.ObjectIdentifier) []string {
	var out []string
	for _, n := range cert.Subject.Names {
		if v, ok := n.Value.(string); ok && n.Type.Equal(oid) {
			out = append(out, v)
		}
	}
	return out
}
