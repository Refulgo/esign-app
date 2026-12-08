// Package predictor undoes the PNG predictors of PDF's Flate and LZW
// filters (ISO 32000-1, 7.4.4.4), for images and cross-reference streams.
package predictor

import "fmt"

// Undo undoes PNG predictors: h rows of stride bytes, each after a filter
// byte, bpp bytes per pixel.
func Undo(raw []byte, stride, h, bpp int) ([]byte, error) {
	if stride <= 0 || h < 0 || len(raw) < h*(stride+1) {
		return nil, fmt.Errorf("PNG predictor: %d bytes for %d rows of %d", len(raw), h, stride)
	}
	out := make([]byte, stride*h)
	prev := make([]byte, stride)
	for y := 0; y < h; y++ {
		in := raw[y*(stride+1):]
		ft, src := in[0], in[1:stride+1]
		cur := out[y*stride : (y+1)*stride]
		for i := range cur {
			var a, b, c byte
			if i >= bpp {
				a, c = cur[i-bpp], prev[i-bpp]
			}
			b = prev[i]
			switch ft {
			case 0:
				cur[i] = src[i]
			case 1:
				cur[i] = src[i] + a
			case 2:
				cur[i] = src[i] + b
			case 3:
				cur[i] = src[i] + byte((int(a)+int(b))/2)
			case 4:
				cur[i] = src[i] + paeth(a, b, c)
			default:
				return nil, fmt.Errorf("PNG filter %d", ft)
			}
		}
		prev = cur
	}
	return out, nil
}

func paeth(a, b, c byte) byte {
	p := int(a) + int(b) - int(c)
	pa, pb, pc := abs(p-int(a)), abs(p-int(b)), abs(p-int(c))
	switch {
	case pa <= pb && pa <= pc:
		return a
	case pb <= pc:
		return b
	}
	return c
}

func abs(x int) int {
	if x < 0 {
		return -x
	}
	return x
}
