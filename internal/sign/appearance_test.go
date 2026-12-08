package sign

import (
	"strings"
	"testing"

	"github.com/Refulgo/esign-app/internal/pdfwrite"
)

// The drawing's scale shrinks it around the centre of its column.
func TestDrawingScale(t *testing.T) {
	d := &pdfwrite.Drawing{Width: 100, Height: 100, Strokes: [][][2]float64{{{0, 50}, {100, 50}}}}
	full := appearanceText{Drawing: d, Scale: 1}.drawing(0, 0, 100, 40)
	half := appearanceText{Drawing: d, Scale: 0.5}.drawing(0, 0, 100, 40)
	// A horizontal line spanning the box at 100%, from x = 25 at 50%.
	if !strings.Contains(full, "0.62 20.00 m") || !strings.Contains(half, "25.31 20.00 m") {
		t.Fatalf("full:\n%s\nhalf:\n%s", full, half)
	}
}
