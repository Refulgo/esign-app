package pages

import (
	"fmt"
	"math"
	"strconv"
	"strings"

	"github.com/Refulgo/esign-app/internal/pdfsig"
	"github.com/Refulgo/esign-app/internal/pdfwrite"
	"github.com/digitorus/pdf"
)

// ErrNotSigned refuses removing the signatures of a document that has
// none.
var ErrNotSigned = &Refusal{"This document has no signatures to remove."}

// Unsign writes a copy of src without its signatures: each signed field's
// appearance (and its initials) drawn into the page as plain content, the
// fields removed, and nothing of the earlier revisions kept. The copy
// keeps src's encryption. Refused as CheckUnsign refuses.
func Unsign(src Source) ([]byte, error) {
	docs, err := openSources([]Source{src}, false)
	if err != nil {
		return nil, err
	}
	d := docs[0]
	fields := pdfsig.ReadWith(d.rdr, src.R, src.Size)
	if err := CheckUnsign(d.rdr, fields); err != nil {
		return nil, err
	}
	flatten, blank := map[pdf.Ptr]bool{}, map[pdf.Ptr]bool{}
	for _, f := range fields {
		if !f.Signed {
			continue
		}
		for _, w := range f.Widgets {
			if w.Kind() == pdf.Dict && w.GetPtr().GetID() != 0 {
				flatten[w.GetPtr()] = true
			}
		}
		// The status layers say what a viewer found when it last checked:
		// nothing is checked any more.
		if l := f.Layers; l != nil {
			blank[l.N1.Ptr] = true
			if l.N4 != nil {
				blank[l.N4.Ptr] = true
			}
		}
	}
	return assembleWith(docs, allPages(len(d.pages)), Options{Flatten: flatten, Stream: emptyForms(blank)})
}

// emptyForms is an Options.Stream copying the forms listed as empty forms
// with their box.
func emptyForms(forms map[pdf.Ptr]bool) func(pdf.Value, []byte) (map[string]string, []byte, error) {
	return func(v pdf.Value, _ []byte) (map[string]string, []byte, error) {
		if !forms[v.GetPtr()] {
			return nil, nil, nil
		}
		return map[string]string{"Resources": "", "Filter": "", "DecodeParms": ""}, []byte{}, nil
	}
}

// CheckUnsign says why the signatures of a document cannot be removed:
// it has none, it is a dynamic XFA form (the form draws its pages), or its
// permissions do not allow writing it anew.
func CheckUnsign(rdr *pdf.Reader, fields []pdfsig.Field) error {
	if signed, _ := pdfsig.Summary(fields); signed == 0 {
		return ErrNotSigned
	}
	if err := checkXFA(rdr); err != nil {
		return err
	}
	return checkAssemble(rdr)
}

// flatForm is a widget's appearance drawn into its page: a form XObject
// under a name free in the page's resources, placed by a matrix.
type flatForm struct {
	name, ref string
	cm        [6]float64
}

// flatPage collects the flattened widgets of page p (none on a page used
// again).
func (a *assembler) flatPage(src *source, p pdf.Value, dup bool) ([]flatForm, error) {
	if len(src.flatten) == 0 || dup {
		return nil, nil
	}
	res, _ := pdfsig.Inherited(p, "Resources")
	used := res.Key("XObject")
	var out []flatForm
	annots := p.Key("Annots")
	for i := 0; i < annots.Len(); i++ {
		an := annots.Index(i)
		if an.Kind() != pdf.Dict || !src.flatten[an.GetPtr()] || pdfsig.Hidden(an) {
			continue
		}
		ap := an.Key("AP").Key("N")
		if ap.Kind() == pdf.Dict {
			ap = ap.Key(an.Key("AS").Name()) // a state's appearance
		}
		if ap.Kind() != pdf.Stream || ap.GetPtr().GetID() == 0 {
			continue
		}
		cm, ok := formPlacement(numbers(ap.Key("BBox"), 4), numbers(ap.Key("Matrix"), 6), numbers(an.Key("Rect"), 4))
		if !ok {
			continue
		}
		ref, err := a.ref(src, ap)
		if err != nil {
			return nil, err
		}
		name := ""
		for n := len(out) + 1; ; n++ {
			name = "RDSFlat" + strconv.Itoa(n)
			if used.Key(name).IsNull() {
				break
			}
		}
		out = append(out, flatForm{name, ref, cm})
	}
	return out, nil
}

// flatEntries writes page p's /Contents, with the flattened appearances
// drawn after its own content (in a q … Q pair: it may leave the graphics
// state changed), and its /Resources with them added to its /XObject.
func (a *assembler) flatEntries(src *source, p pdf.Value, forms []flatForm) (string, error) {
	if a.qRef == "" {
		a.qRef = pdfwrite.ObjRef(a.doc.Add(pdfwrite.Stream("", []byte("q"))))
	}
	parts := []string{a.qRef}
	c := p.Key("Contents")
	switch c.Kind() {
	case pdf.Stream:
		s, err := a.value(src, c, p.GetPtr(), 1)
		if err != nil {
			return "", err
		}
		parts = append(parts, s)
	case pdf.Array:
		for i := 0; i < c.Len(); i++ {
			s, err := a.value(src, c.Index(i), c.GetPtr(), 2)
			if err != nil {
				return "", err
			}
			parts = append(parts, s)
		}
	}
	var ops strings.Builder
	ops.WriteString("Q\n")
	for _, f := range forms {
		fmt.Fprintf(&ops, "q %s cm /%s Do Q\n", pdfwrite.Nums(f.cm[:]), f.name)
	}
	parts = append(parts, pdfwrite.ObjRef(a.doc.Add(pdfwrite.FlateStream("", []byte(ops.String())))))

	var b strings.Builder
	b.WriteString(" /Contents [" + strings.Join(parts, " ") + "] /Resources <<")
	res, holder := pdfsig.Inherited(p, "Resources")
	xo := res.Key("XObject")
	for _, k := range res.Keys() {
		if k == "XObject" {
			continue
		}
		s, err := a.value(src, res.Key(k), parentOf(res, holder), 2)
		if err != nil {
			return "", err
		}
		b.WriteString(" " + pdfwrite.Name(k) + " " + s)
	}
	b.WriteString(" /XObject <<")
	for _, k := range xo.Keys() {
		s, err := a.value(src, xo.Key(k), parentOf(xo, holder), 3)
		if err != nil {
			return "", err
		}
		b.WriteString(" " + pdfwrite.Name(k) + " " + s)
	}
	for _, f := range forms {
		b.WriteString(" /" + f.name + " " + f.ref)
	}
	b.WriteString(" >> >>")
	return b.String(), nil
}

// parentOf is the object a dictionary read from holder is stored in: its
// own when it is an object of its own, else holder's.
func parentOf(v, holder pdf.Value) pdf.Ptr {
	if v.GetPtr().GetID() != 0 {
		return v.GetPtr()
	}
	return holder.GetPtr()
}

// formPlacement is the matrix that places an annotation's appearance
// (a form of box bbox and matrix m, nil for identity) on its rectangle
// rect, as ISO 32000-1 12.5.5 says: the box transformed by m is mapped
// onto rect. The form's own /Matrix is applied by Do, so the result is
// what precedes it (cm). false when the box or rectangle is empty.
func formPlacement(bbox, m, rect []float64) ([6]float64, bool) {
	if len(bbox) != 4 || len(rect) != 4 {
		return [6]float64{}, false
	}
	if len(m) != 6 {
		m = []float64{1, 0, 0, 1, 0, 0}
	}
	xmin, ymin, xmax, ymax := math.Inf(1), math.Inf(1), math.Inf(-1), math.Inf(-1)
	for _, c := range [][2]float64{{bbox[0], bbox[1]}, {bbox[2], bbox[1]}, {bbox[0], bbox[3]}, {bbox[2], bbox[3]}} {
		x := m[0]*c[0] + m[2]*c[1] + m[4]
		y := m[1]*c[0] + m[3]*c[1] + m[5]
		xmin, xmax = math.Min(xmin, x), math.Max(xmax, x)
		ymin, ymax = math.Min(ymin, y), math.Max(ymax, y)
	}
	rx0, rx1 := math.Min(rect[0], rect[2]), math.Max(rect[0], rect[2])
	ry0, ry1 := math.Min(rect[1], rect[3]), math.Max(rect[1], rect[3])
	bw, bh := xmax-xmin, ymax-ymin
	if bw < 1e-6 || bh < 1e-6 || rx1-rx0 < 1e-6 || ry1-ry0 < 1e-6 {
		return [6]float64{}, false
	}
	sx, sy := (rx1-rx0)/bw, (ry1-ry0)/bh
	return [6]float64{sx, 0, 0, sy, rx0 - xmin*sx, ry0 - ymin*sy}, true
}

// numbers reads an array of n numbers, or nil.
func numbers(v pdf.Value, n int) []float64 {
	if v.Kind() != pdf.Array || v.Len() != n {
		return nil
	}
	out := make([]float64, n)
	for i := range out {
		x := v.Index(i)
		if x.Kind() != pdf.Integer && x.Kind() != pdf.Real {
			return nil
		}
		out[i] = x.Float64()
	}
	return out
}
