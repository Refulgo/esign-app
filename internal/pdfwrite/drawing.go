package pdfwrite

import (
	"errors"
	"fmt"
	"math"
	"strings"
)

// Drawing is a handwritten signature: pen strokes recorded on a Width ×
// Height pad, each a list of points with y pointing down (as on screen),
// and filled shapes (closed outlines in the same space, filled with the
// nonzero rule: holes run the other way), as a sketch traced from a
// picture gives them.
type Drawing struct {
	Width   float64        `json:"width"`
	Height  float64        `json:"height"`
	Strokes [][][2]float64 `json:"strokes"`
	Shapes  [][][2]float64 `json:"shapes,omitempty"`
}

// PenRatio is the pen width as a fraction of the pad's height; the drawing
// pad and its previews use the same.
const PenRatio = 0.0125

// A drawing's size in the room an appearance gives it: from MinScale to 1
// (filling it).
const (
	MinScale     = 0.3
	DefaultScale = 0.4
)

// ClampScale brings a scale into MinScale–1; 0 (unset) is DefaultScale.
func ClampScale(k float64) float64 {
	if k == 0 || math.IsNaN(k) {
		return DefaultScale
	}
	return min(max(k, MinScale), 1)
}

// Limits of a drawing: a few seconds of signing fit easily.
const (
	maxPad     = 4000
	maxStrokes = 500
	MaxShapes  = 2000
	MaxPoints  = 50000
)

// Validate checks a drawing read from outside (the pad, a file).
func (d *Drawing) Validate() error {
	if !(d.Width > 0 && d.Width <= maxPad && d.Height > 0 && d.Height <= maxPad) {
		return errors.New("the signature pad size is out of range")
	}
	if len(d.Strokes)+len(d.Shapes) == 0 || len(d.Strokes) > maxStrokes || len(d.Shapes) > MaxShapes {
		return errors.New("the signature has no strokes or too many")
	}
	n := 0
	inside := func(lines [][][2]float64) error {
		for _, st := range lines {
			n += len(st)
			for _, p := range st {
				if !(p[0] >= 0 && p[0] <= d.Width && p[1] >= 0 && p[1] <= d.Height) { // also rejects NaN
					return errors.New("a signature point is outside the pad")
				}
			}
		}
		return nil
	}
	if err := inside(d.Strokes); err != nil {
		return err
	}
	if err := inside(d.Shapes); err != nil {
		return err
	}
	for _, sh := range d.Shapes {
		if len(sh) < 3 {
			return errors.New("a signature shape has too few points")
		}
	}
	if n == 0 || n > MaxPoints {
		return errors.New("the signature has no points or too many")
	}
	return nil
}

// bounds is the box the strokes (the pen's width included) and the shapes
// cover.
func (d *Drawing) bounds() (x0, y0, x1, y1 float64, ok bool) {
	if d == nil {
		return 0, 0, 0, 0, false
	}
	x0, y0, x1, y1 = math.Inf(1), math.Inf(1), math.Inf(-1), math.Inf(-1)
	half := d.Height * PenRatio / 2
	for _, s := range d.Strokes {
		for _, p := range s {
			x0, y0, x1, y1 = min(x0, p[0]-half), min(y0, p[1]-half), max(x1, p[0]+half), max(y1, p[1]+half)
		}
	}
	for _, s := range d.Shapes {
		if len(s) < 3 {
			continue
		}
		for _, p := range s {
			x0, y0, x1, y1 = min(x0, p[0]), min(y0, p[1]), max(x1, p[0]), max(y1, p[1])
		}
	}
	if math.IsInf(x0, 1) {
		return 0, 0, 0, 0, false
	}
	return x0, y0, x1, y1, true
}

// Empty reports whether there is nothing to draw.
func (d *Drawing) Empty() bool {
	_, _, _, _, ok := d.bounds()
	return !ok
}

// Ops returns content-stream operators drawing d, trimmed to its strokes,
// as large as fits centred in the box (x0, y0)–(x1, y1) of PDF space.
// Strokes are smoothed through the midpoints of their points, as the pad
// draws them.
func (d *Drawing) Ops(x0, y0, x1, y1 float64) string {
	bx0, by0, bx1, by1, ok := d.bounds()
	if !ok || x1 <= x0 || y1 <= y0 {
		return ""
	}
	bw, bh := max(bx1-bx0, 1e-6), max(by1-by0, 1e-6)
	s := min((x1-x0)/bw, (y1-y0)/bh)
	ox, oy := x0+((x1-x0)-bw*s)/2, y0+((y1-y0)-bh*s)/2
	pt := func(p [2]float64) string { return fmt.Sprintf("%.2f %.2f", ox+(p[0]-bx0)*s, oy+(by1-p[1])*s) }

	var b strings.Builder
	fmt.Fprintf(&b, "q 0 G %.2f w 1 J 1 j\n", max(d.Height*PenRatio*s, 0.6)) // never hairline
	strokeOps(&b, d.Strokes, pt)
	if shapeOps(&b, d.Shapes, pt) {
		b.WriteString("0 g f\n")
	}
	b.WriteString("Q\n")
	return b.String()
}

// shapeOps writes each shape as a closed path through pt, smoothed through
// the midpoints of its points as strokes are, and reports whether it wrote
// any; the caller fills them together, so holes stay empty.
func shapeOps(b *strings.Builder, shapes [][][2]float64, pt func([2]float64) string) bool {
	wrote := false
	mid := func(a, c [2]float64) [2]float64 { return [2]float64{(a[0] + c[0]) / 2, (a[1] + c[1]) / 2} }
	for _, sh := range shapes {
		n := len(sh)
		if n < 3 {
			continue
		}
		wrote = true
		cur := mid(sh[n-1], sh[0])
		b.WriteString(pt(cur) + " m")
		for i := range n {
			c, e := sh[i], mid(sh[i], sh[(i+1)%n])
			c1 := [2]float64{cur[0] + 2.0/3*(c[0]-cur[0]), cur[1] + 2.0/3*(c[1]-cur[1])}
			c2 := [2]float64{e[0] + 2.0/3*(c[0]-e[0]), e[1] + 2.0/3*(c[1]-e[1])}
			fmt.Fprintf(b, " %s %s %s c", pt(c1), pt(c2), pt(e))
			cur = e
		}
		b.WriteString(" h\n")
	}
	return wrote
}

// StrokeOps returns the operators stroking each stroke (points in PDF
// space), smoothed as Drawing.Ops smooths them, without setting the pen.
func StrokeOps(strokes [][][2]float64) string {
	var b strings.Builder
	strokeOps(&b, strokes, func(p [2]float64) string { return fmt.Sprintf("%.2f %.2f", p[0], p[1]) })
	return b.String()
}

// strokeOps writes the strokes through pt, which places a point.
func strokeOps(b *strings.Builder, strokes [][][2]float64, pt func([2]float64) string) {
	for _, st := range strokes {
		if len(st) == 0 {
			continue
		}
		b.WriteString(pt(st[0]) + " m")
		if len(st) == 1 {
			b.WriteString(" " + pt(st[0]) + " l S\n") // a dot: the round cap draws it
			continue
		}
		cur := st[0]
		for i := 1; i < len(st)-1; i++ {
			// A quadratic through the point to the next midpoint, as a cubic.
			c, e := st[i], [2]float64{(st[i][0] + st[i+1][0]) / 2, (st[i][1] + st[i+1][1]) / 2}
			c1 := [2]float64{cur[0] + 2.0/3*(c[0]-cur[0]), cur[1] + 2.0/3*(c[1]-cur[1])}
			c2 := [2]float64{e[0] + 2.0/3*(c[0]-e[0]), e[1] + 2.0/3*(c[1]-e[1])}
			fmt.Fprintf(b, " %s %s %s c", pt(c1), pt(c2), pt(e))
			cur = e
		}
		b.WriteString(" " + pt(st[len(st)-1]) + " l S\n")
	}
}
