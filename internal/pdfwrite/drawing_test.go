package pdfwrite

import (
	"fmt"
	"strings"
	"testing"
)

func TestDrawingOps(t *testing.T) {
	if !(&Drawing{Width: 10, Height: 10}).Empty() || (*Drawing)(nil).Ops(0, 0, 1, 1) != "" {
		t.Fatal("an empty drawing draws")
	}
	// One horizontal line on a 100 × 100 pad, at y = 20 (from the top).
	d := &Drawing{Width: 100, Height: 100, Strokes: [][][2]float64{{{10, 20}, {50, 20}, {90, 20}}}}
	ops := d.Ops(0, 0, 200, 100)
	// Trimmed to the stroke (80 + pen 1.25 wide), scaled to the box's width
	// (×2.47), centred vertically: y = 50.
	if !strings.Contains(ops, fmt.Sprintf("%.2f 50.00 m", 1.25/2*200/81.25)) || !strings.Contains(ops, " c ") || !strings.HasSuffix(ops, "Q\n") {
		t.Fatalf("ops:\n%s", ops)
	}
}

func TestClampScale(t *testing.T) {
	for in, want := range map[float64]float64{0: DefaultScale, 0.1: MinScale, 0.55: 0.55, 3: 1} {
		if got := ClampScale(in); got != want {
			t.Errorf("ClampScale(%v) = %v", in, got)
		}
	}
}

func TestDrawingShapes(t *testing.T) {
	// A square ring traced from a sketch: an outer outline and a hole the
	// other way round, no strokes.
	d := &Drawing{Width: 100, Height: 100, Strokes: [][][2]float64{}, Shapes: [][][2]float64{
		{{10, 10}, {90, 10}, {90, 90}, {10, 90}},
		{{30, 30}, {30, 70}, {70, 70}, {70, 30}},
	}}
	if err := d.Validate(); err != nil || d.Empty() {
		t.Fatalf("Validate = %v, empty %v", err, d.Empty())
	}
	ops := d.Ops(0, 0, 100, 100)
	// Trimmed to the outline (80 wide, no pen), fitted to 100: the first
	// point is the midpoint of the last and first corners, at x = 0.
	if strings.Count(ops, " h\n") != 2 || !strings.Contains(ops, "0 g f\n") || !strings.HasPrefix(ops, "q 0 G") || !strings.Contains(ops, "0.00 50.00 m") {
		t.Fatalf("ops:\n%s", ops)
	}
	bad := &Drawing{Width: 100, Height: 100, Shapes: [][][2]float64{{{1, 1}, {2, 2}}}}
	if bad.Validate() == nil {
		t.Fatal("a two-point shape validates")
	}
	if (&Drawing{Width: 100, Height: 100}).Validate() == nil {
		t.Fatal("an empty drawing validates")
	}
}
