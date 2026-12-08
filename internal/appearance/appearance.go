// Package appearance makes the display copy of a document in which legacy
// layered signature appearances show the validation result, as Acrobat does:
// the /n1 status layer (a "?" in the file) becomes a check mark for a valid
// signature or a cross for an invalid one, drawn behind the signature text.
//
// The copy only feeds the viewer. It is the original file plus one appended
// incremental update (the "tail") that redefines the /n1 objects; the
// original file is never changed and is what validation, printing and saving
// use.
package appearance

import (
	"errors"
	"fmt"
	"io"
	"math"
	"strings"

	"github.com/Refulgo/esign-app/internal/pdfsig"
	"github.com/Refulgo/esign-app/internal/pdfwrite"
)

// Glyph replaces one /n1 layer.
type Glyph struct {
	Layers *pdfsig.Layers
	Valid  bool // a check mark when true, a cross when false
}

// Patch returns the incremental update to append to the document (size bytes
// read from r) so the glyphs replace the /n1 layers.
func Patch(r io.ReaderAt, size int64, glyphs []Glyph) ([]byte, error) {
	if len(glyphs) == 0 {
		return nil, errors.New("nothing to patch")
	}
	u, err := pdfwrite.NewUpdate(r, size)
	if err != nil {
		return nil, err
	}
	for _, g := range glyphs {
		n1 := g.Layers.N1
		u.Set(n1.Ptr, form(n1, "<< >>", glyph(n1.BBox, g.Valid)))
		if n4 := g.Layers.N4; n4 != nil {
			content, resources := statusText(n4.BBox, g.Valid)
			u.Set(n4.Ptr, form(*n4, resources, content))
		}
	}
	return u.Bytes()
}

// form writes layer l again as a form XObject drawing content.
func form(l pdfsig.Layer, resources, content string) string {
	dict := fmt.Sprintf("/Type /XObject /Subtype /Form /BBox [%s] /Resources %s", pdfwrite.Nums(l.BBox[:]), resources)
	if len(l.Matrix) == 6 {
		dict += fmt.Sprintf(" /Matrix [%s]", pdfwrite.Nums(l.Matrix))
	}
	return pdfwrite.Stream(dict, []byte(content))
}

// glyph draws a check mark or a cross filling the middle of bbox.
func glyph(bbox [4]float64, valid bool) string {
	x0, y0 := min(bbox[0], bbox[2]), min(bbox[1], bbox[3])
	w, h := math.Abs(bbox[2]-bbox[0]), math.Abs(bbox[3]-bbox[1])
	side := min(w, h) * 0.8
	ox, oy := x0+(w-side)/2, y0+(h-side)/2
	pt := func(x, y float64) string { return fmt.Sprintf("%.2f %.2f", ox+x*side, oy+y*side) }
	var path string
	var dark, light string
	if valid {
		path = pt(0.1, 0.5) + " m " + pt(0.38, 0.18) + " l " + pt(0.92, 0.88) + " l S"
		dark, light = "0.05 0.45 0.15 RG", "0.2 0.75 0.3 RG"
	} else {
		path = pt(0.15, 0.15) + " m " + pt(0.85, 0.85) + " l S " + pt(0.15, 0.85) + " m " + pt(0.85, 0.15) + " l S"
		dark, light = "0.55 0.05 0.05 RG", "0.9 0.15 0.15 RG"
	}
	lw := side * 0.16
	return strings.Join([]string{
		"q 1 J 1 j",
		dark, fmt.Sprintf("%.2f w", lw*1.35), path,
		light, fmt.Sprintf("%.2f w", lw), path,
		"Q",
	}, "\n")
}

// statusText writes "Signature valid" or "Signature invalid" across the top
// of the /n4 layer, as Acrobat does, sized to fit its width.
// It returns the content and the resources naming its font.
func statusText(bbox [4]float64, valid bool) (string, string) {
	text := "Signature valid"
	if !valid {
		text = "Signature invalid"
	}
	e := pdfwrite.NewEncoder()
	enc := e.Encode(text)
	x0, y1 := min(bbox[0], bbox[2]), max(bbox[1], bbox[3])
	width, height := math.Abs(bbox[2]-bbox[0]), math.Abs(bbox[3]-bbox[1])
	size := min(height*0.9, width*0.95/e.Width(enc))
	if size <= 0 {
		return "", e.Resources()
	}
	return fmt.Sprintf("BT /F1 %.2f Tf 0 g %.2f %.2f Td %s Tj ET", size, x0+width*0.02, y1-size, pdfwrite.Literal(enc)), e.Resources()
}
