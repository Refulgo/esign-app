package sketch

import (
	"errors"
	"math"
	"math/rand"
	"testing"
)

// picture returns a white w × h picture with ink where draw says.
func picture(w, h int, draw func(x, y int) bool) []byte {
	g := make([]byte, w*h)
	for y := range h {
		for x := range w {
			g[y*w+x] = 255
			if draw(x, y) {
				g[y*w+x] = 10
			}
		}
	}
	return g
}

func TestTraceRing(t *testing.T) {
	// A ring: an outline and a hole, run opposite ways.
	g := picture(200, 200, func(x, y int) bool {
		d := math.Hypot(float64(x)-100, float64(y)-100)
		return d >= 50 && d <= 70
	})
	d, err := Trace(g, 200, 200, 300, 200)
	if err != nil {
		t.Fatal(err)
	}
	if err := d.Validate(); err != nil {
		t.Fatal(err)
	}
	if len(d.Shapes) != 2 {
		t.Fatalf("%d shapes, want 2", len(d.Shapes))
	}
	a0, a1 := area(d.Shapes[0]), area(d.Shapes[1])
	if a0*a1 >= 0 {
		t.Fatalf("outline and hole run the same way: %v %v", a0, a1)
	}
	// Fitted into the pad's height less its margins, centred.
	x0, y0, x1, y1 := math.Inf(1), math.Inf(1), math.Inf(-1), math.Inf(-1)
	for _, s := range d.Shapes {
		for _, p := range s {
			x0, y0, x1, y1 = min(x0, p[0]), min(y0, p[1]), max(x1, p[0]), max(y1, p[1])
		}
	}
	if math.Abs(y0-8) > 0.5 || math.Abs(y1-192) > 0.5 || math.Abs((x0+x1)/2-150) > 0.5 {
		t.Fatalf("bounds %v %v %v %v", x0, y0, x1, y1)
	}
}

func TestTraceBlobs(t *testing.T) {
	// Two squares and a speck; diagonal pixels touching stay apart.
	g := picture(100, 50, func(x, y int) bool {
		return x >= 10 && x < 30 && y >= 10 && y < 30 ||
			x >= 30 && x < 50 && y >= 30 && y < 45 ||
			x == 80 && y == 5
	})
	d, err := Trace(g, 100, 50, 520, 200)
	if err != nil {
		t.Fatal(err)
	}
	if len(d.Shapes) != 2 {
		t.Fatalf("%d shapes, want 2", len(d.Shapes))
	}
	for _, s := range d.Shapes {
		if len(s) != 4 {
			t.Fatalf("a square traced with %d points: %v", len(s), s)
		}
	}
}

func TestTraceBlank(t *testing.T) {
	g := picture(50, 50, func(x, y int) bool { return false })
	if _, err := Trace(g, 50, 50, 300, 200); !errors.Is(err, ErrNoInk) {
		t.Fatalf("blank: %v", err)
	}
	faint := make([]byte, 2500)
	for i := range faint {
		faint[i] = 230
	}
	if _, err := Trace(faint, 50, 50, 300, 200); !errors.Is(err, ErrNoInk) {
		t.Fatalf("faint: %v", err)
	}
}

func TestTraceNoise(t *testing.T) {
	// A large noisy picture still fits a drawing's limits.
	rng := rand.New(rand.NewSource(1))
	g := picture(1500, 1000, func(x, y int) bool { return rng.Intn(3) == 0 })
	d, err := Trace(g, 1500, 1000, 520, 200)
	if errors.Is(err, ErrTooComplex) {
		return
	}
	if err != nil {
		t.Fatal(err)
	}
	if err := d.Validate(); err != nil {
		t.Fatal(err)
	}
}

func TestTracePhotoShadow(t *testing.T) {
	// A photo: paper lit unevenly, darker to the right (down to grey 60),
	// with grain, and a pen stroke across it, partly in the shadow.
	const w, h = 600, 400
	rng := rand.New(rand.NewSource(2))
	g := make([]byte, w*h)
	for y := range h {
		for x := range w {
			v := 235.0
			if x > 250 {
				v -= float64(x-250) / float64(w-250) * 175
			}
			v += rng.Float64()*16 - 8
			// The stroke: a band 6 px thick along y = 200 + 60·sin(x/50),
			// from x 100 to 450.
			if x >= 100 && x <= 450 && math.Abs(float64(y)-200-60*math.Sin(float64(x)/50)) <= 3 {
				v = v * 0.25
			}
			g[y*w+x] = byte(min(max(v, 0), 255))
		}
	}
	d, err := Trace(g, w, h, 520, 200)
	if err != nil {
		t.Fatal(err)
	}
	if len(d.Shapes) != 1 {
		t.Fatalf("%d shapes, want the stroke alone", len(d.Shapes))
	}
}
