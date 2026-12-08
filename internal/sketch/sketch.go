// Package sketch turns a picture of a handwritten signature (a Continuity
// Sketch drawn on an iPhone or iPad, or a photo) into a pdfwrite.Drawing
// of filled outlines, so it is drawn as vector paths like one made on the
// pad, with the pen's varying width kept.
package sketch

import (
	"errors"
	"math"
	"math/bits"
	"slices"
	"sort"

	"github.com/Refulgo/esign-app/internal/pdfwrite"
)

// ErrNoInk says the picture has nothing drawn on it.
var ErrNoInk = errors.New("sketch: nothing is drawn in the picture")

// ErrTooComplex says the picture's ink cannot be traced within a
// drawing's limits.
var ErrTooComplex = errors.New("sketch: the picture is too detailed to use as a signature")

// Limits of the traced drawing: pdfwrite.Drawing's, with room to spare
// for points.
const (
	maxPoints = pdfwrite.MaxPoints * 4 / 5
	margin    = 0.04 // of the pad, on each side
)

// A pixel is ink when at most inkRatio % as bright as the paper around it,
// and darker by inkContrast at least (the grain of a photo's shadows is
// not).
const (
	inkRatio    = 65
	inkContrast = 30
)

// Trace finds the ink in a grey picture (w × h bytes, row by row, 0 black,
// 255 white: drawn over white) and returns its outlines fitted, centred,
// into a padW × padH pad.
func Trace(gray []byte, w, h int, padW, padH float64) (*pdfwrite.Drawing, error) {
	if w <= 0 || h <= 0 || len(gray) < w*h || padW <= 0 || padH <= 0 {
		return nil, errors.New("sketch: bad picture")
	}
	ink, ok := threshold(gray[:w*h], w, h)
	if !ok {
		return nil, ErrNoInk
	}
	// Specks are noise (a photo's grain, dust); holes that small too.
	minArea := max(6, float64(w*h)*1e-5)
	type sized struct {
		pts  [][2]float64
		area float64
	}
	var big []sized
	for _, l := range contours(ink, w, h) {
		if a := math.Abs(area(l)); a >= minArea {
			big = append(big, sized{l, a})
		}
	}
	if len(big) == 0 {
		return nil, ErrNoInk
	}
	if len(big) > pdfwrite.MaxShapes { // keep the largest
		sort.Slice(big, func(i, j int) bool { return big[i].area > big[j].area })
		big = big[:pdfwrite.MaxShapes]
	}
	kept := make([][][2]float64, len(big))
	for i, b := range big {
		kept[i] = b.pts
	}
	for eps := 0.75; eps < 64; eps *= 1.5 {
		shapes, n := make([][][2]float64, 0, len(kept)), 0
		for _, l := range kept {
			s := simplify(l, eps)
			if len(s) >= 3 {
				shapes = append(shapes, s)
				n += len(s)
			}
		}
		if n <= maxPoints {
			if len(shapes) == 0 {
				return nil, ErrNoInk
			}
			return fit(shapes, padW, padH), nil
		}
	}
	return nil, ErrTooComplex
}

// threshold marks the ink: pixels well darker than the paper around them.
// The paper's brightness is estimated per pixel (the brightest nearby
// pixels, smoothed), so a photo's shadows and uneven light are paper, not
// ink, as a scan's white is.
func threshold(gray []byte, w, h int) ([]bool, bool) {
	// Fast path: no pixel can be ink unless darker than inkRatio % of white.
	if !slices.ContainsFunc(gray, func(g byte) bool { return int(g) <= 255*inkRatio/100 }) {
		return nil, false
	}
	// Wider than a pen stroke, so the paper's brightness covers it: rows
	// then columns of the brightest within r, then of their mean, through
	// two buffers in turn.
	r := max(15, max(w, h)/30)
	a, paper := make([]byte, len(gray)), make([]byte, len(gray))
	slideMax(gray, a, w, h, 1, w, r)
	slideMax(a, paper, h, w, w, 1, r)
	slideMean(paper, a, w, h, 1, w, r)
	slideMean(a, paper, h, w, w, 1, r)
	ink, any := make([]bool, len(gray)), false
	for i, g := range gray {
		p := int(paper[i])
		if int(g) <= p*inkRatio/100 && p-int(g) >= inkContrast {
			ink[i], any = true, true
		}
	}
	return ink, any
}

// slideMax writes into dst the maximum over [i-r, i+r] along lines of n
// pixels a step apart, lines starting stride apart (lines of them).
func slideMax(src, dst []byte, n, lines, step, stride, r int) {
	q := make([]int, n) // a deque of indices along the line, values decreasing
	for l := range lines {
		base := l * stride
		at := func(i int) byte { return src[base+i*step] }
		head, tail, next := 0, 0, 0
		for i := range n {
			for ; next < n && next <= i+r; next++ {
				for tail > head && at(q[tail-1]) <= at(next) {
					tail--
				}
				q[tail] = next
				tail++
			}
			for q[head] < i-r {
				head++
			}
			dst[base+i*step] = at(q[head])
		}
	}
}

// slideMean writes into dst the mean over [i-r, i+r] (within the line)
// along lines laid out as slideMax's.
func slideMean(src, dst []byte, n, lines, step, stride, r int) {
	for l := range lines {
		base := l * stride
		sum := 0
		for i := 0; i < min(r, n); i++ {
			sum += int(src[base+i*step])
		}
		for i := range n {
			if j := i + r; j < n {
				sum += int(src[base+j*step])
			}
			if j := i - r - 1; j >= 0 {
				sum -= int(src[base+j*step])
			}
			dst[base+i*step] = byte(sum / (min(i+r, n-1) - max(i-r, 0) + 1))
		}
	}
}

// contours follows the edges between ink and paper pixels into closed
// loops of pixel corners, ink on the right of the way they run (y down):
// outlines run one way, holes the other.
func contours(ink []bool, w, h int) [][][2]float64 {
	at := func(x, y int) bool { return x >= 0 && y >= 0 && x < w && y < h && ink[y*w+x] }
	W := w + 1
	// The edges leaving each corner (y·W+x), one bit per direction: 0
	// right, 1 down, 2 left, 3 up. At most two leave a corner (where ink
	// touches diagonally).
	out := make([]uint8, W*(h+1))
	step := [4]int{1, W, -1, -W}
	for y := range h {
		for x := range w {
			if !ink[y*w+x] {
				continue
			}
			if !at(x, y-1) {
				out[y*W+x] |= 1 << 0
			}
			if !at(x+1, y) {
				out[y*W+x+1] |= 1 << 1
			}
			if !at(x, y+1) {
				out[(y+1)*W+x+1] |= 1 << 2
			}
			if !at(x-1, y) {
				out[(y+1)*W+x] |= 1 << 3
			}
		}
	}
	var loops [][][2]float64
	for s := range out { // corners in order: the result is deterministic
		for out[s] != 0 {
			var loop [][2]float64
			v, dir := s, -1
			for out[v] != 0 {
				// Where two edges leave, take the right turn: diagonal ink
				// pixels then belong to separate outlines.
				d := bits.TrailingZeros8(out[v])
				if bits.OnesCount8(out[v]) > 1 && rightTurn(out[v], dir) {
					d = (dir + 1) % 4
				}
				out[v] &^= 1 << d
				if d != dir { // a corner of the outline
					loop = append(loop, [2]float64{float64(v % W), float64(v / W)})
				}
				v, dir = v+step[d], d
				// Back at the start: stop, unless the start is a crossing
				// whose remaining edge is the right turn taken anyway.
				if v == s && !rightTurn(out[v], dir) {
					break
				}
			}
			if len(loop) >= 3 {
				loops = append(loops, loop)
			}
		}
	}
	return loops
}

// rightTurn reports whether the edges mask of a corner, reached going
// dir, has the edge turning right.
func rightTurn(mask uint8, dir int) bool {
	return dir >= 0 && mask&(1<<((dir+1)%4)) != 0
}

// area is a loop's signed area (shoelace).
func area(l [][2]float64) float64 {
	a := 0.0
	for i, p := range l {
		q := l[(i+1)%len(l)]
		a += p[0]*q[1] - q[0]*p[1]
	}
	return a / 2
}

// simplify drops points within eps of the line their neighbours make
// (Douglas–Peucker on a closed loop, split at the point farthest from the
// first).
func simplify(l [][2]float64, eps float64) [][2]float64 {
	if len(l) < 4 {
		return l
	}
	far, fd := 0, -1.0
	for i, p := range l {
		if d := dist2(p, l[0]); d > fd {
			far, fd = i, d
		}
	}
	a := dp(l[:far+1], eps)
	b := dp(append(append([][2]float64{}, l[far:]...), l[0]), eps)
	res := append(a[:len(a)-1:len(a)-1], b[:len(b)-1]...)
	return res
}

func dp(pts [][2]float64, eps float64) [][2]float64 {
	if len(pts) < 3 {
		return pts
	}
	a, b := pts[0], pts[len(pts)-1]
	idx, md := 0, -1.0
	for i := 1; i < len(pts)-1; i++ {
		if d := segDist(pts[i], a, b); d > md {
			idx, md = i, d
		}
	}
	if md <= eps {
		return [][2]float64{a, b}
	}
	l := dp(pts[:idx+1], eps)
	r := dp(pts[idx:], eps)
	return append(l[:len(l)-1:len(l)-1], r...)
}

func dist2(p, q [2]float64) float64 { return (p[0]-q[0])*(p[0]-q[0]) + (p[1]-q[1])*(p[1]-q[1]) }

func segDist(p, a, b [2]float64) float64 {
	l2 := dist2(a, b)
	if l2 == 0 {
		return math.Sqrt(dist2(p, a))
	}
	t := max(0, min(1, ((p[0]-a[0])*(b[0]-a[0])+(p[1]-a[1])*(b[1]-a[1]))/l2))
	return math.Sqrt(dist2(p, [2]float64{a[0] + t*(b[0]-a[0]), a[1] + t*(b[1]-a[1])}))
}

// fit scales the shapes, trimmed to their bounds, into the pad less its
// margin, centred.
func fit(shapes [][][2]float64, padW, padH float64) *pdfwrite.Drawing {
	x0, y0, x1, y1 := math.Inf(1), math.Inf(1), math.Inf(-1), math.Inf(-1)
	for _, s := range shapes {
		for _, p := range s {
			x0, y0, x1, y1 = min(x0, p[0]), min(y0, p[1]), max(x1, p[0]), max(y1, p[1])
		}
	}
	bw, bh := max(x1-x0, 1), max(y1-y0, 1)
	rw, rh := padW*(1-2*margin), padH*(1-2*margin)
	k := min(rw/bw, rh/bh)
	ox, oy := (padW-bw*k)/2, (padH-bh*k)/2
	for _, s := range shapes {
		for i, p := range s {
			s[i] = [2]float64{
				math.Round(min(max(ox+(p[0]-x0)*k, 0), padW)*100) / 100,
				math.Round(min(max(oy+(p[1]-y0)*k, 0), padH)*100) / 100,
			}
		}
	}
	return &pdfwrite.Drawing{Width: padW, Height: padH, Strokes: [][][2]float64{}, Shapes: shapes}
}
