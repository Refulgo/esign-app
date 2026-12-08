// Package compress makes smaller copies of documents: images are
// downsampled to at most a resolution over the largest page showing them
// and recompressed as JPEG, and uncompressed streams are compressed. The
// copy is written anew (pages.Rewrite), keeping the document's text,
// fonts, forms, bookmarks and encryption; an image is replaced only when
// the new one is smaller.
package compress

import (
	"bytes"
	"compress/zlib"
	"context"
	"fmt"
	"image"
	"image/color"
	"image/jpeg"
	"io"
	"math"
	"strconv"

	"github.com/Refulgo/esign-app/internal/pages"
	"github.com/Refulgo/esign-app/internal/pdfcrypt"
	"github.com/Refulgo/esign-app/internal/pdfsig"
	"github.com/Refulgo/esign-app/internal/predictor"
	"github.com/digitorus/pdf"
)

// Preset is how far images are reduced: at most DPI pixels per inch over
// the largest page showing them, at JPEG quality Quality.
type Preset struct {
	DPI     float64
	Quality int
}

// Presets by name.
var Presets = map[string]Preset{
	"high":   {DPI: 150, Quality: 85},
	"medium": {DPI: 110, Quality: 70},
	"small":  {DPI: 72, Quality: 55},
}

// maxPixels bounds the images decoded.
const maxPixels = 40 << 20

// minStream is the smallest uncompressed stream worth compressing.
const minStream = 256

// Progress is told how many of the document's images were handled.
type Progress func(done, total int)

// Images returns a smaller copy of src with the named preset. It refuses
// what pages.Rewrite refuses (signed documents, XFA forms, encryption it
// cannot reproduce) and documents whose permissions forbid assembling
// them, as the page tools do; ctx stops it.
func Images(ctx context.Context, src pages.Source, preset string, progress Progress) ([]byte, error) {
	p, ok := Presets[preset]
	if !ok {
		return nil, fmt.Errorf("no compression preset %q", preset)
	}
	c := &compressor{ctx: ctx, preset: p, progress: progress, sides: map[pdf.Ptr]float64{}, seen: map[pdf.Ptr]bool{}}
	return pages.Rewrite(src, func(rdr *pdf.Reader, crypt *pdfcrypt.Handler) (pages.Options, error) {
		if crypt != nil && !crypt.Allowed().Assemble {
			return pages.Options{}, pages.ErrPermissions
		}
		c.survey(rdr)
		if progress != nil {
			progress(0, len(c.sides))
		}
		return pages.Options{Stream: c.stream}, nil
	})
}

type compressor struct {
	ctx      context.Context
	preset   Preset
	progress Progress
	// sides is each image's room: the longer side of the largest page
	// showing it, in points (only these are recompressed).
	sides map[pdf.Ptr]float64
	seen  map[pdf.Ptr]bool // images handled
}

// survey finds the images the pages show, and the room each has.
func (c *compressor) survey(rdr *pdf.Reader) {
	visited, masks := map[pdf.Ptr]bool{}, map[pdf.Ptr]bool{}
	var walk func(res pdf.Value, side float64, depth int)
	walk = func(res pdf.Value, side float64, depth int) {
		xs := res.Key("XObject")
		for _, k := range xs.Keys() {
			x := xs.Key(k)
			ptr := x.GetPtr()
			if ptr.GetID() == 0 {
				continue
			}
			switch x.Key("Subtype").Name() {
			case "Image":
				c.sides[ptr] = max(c.sides[ptr], side)
				for _, m := range []string{"SMask", "Mask"} {
					if mp := x.Key(m).GetPtr(); mp.GetID() != 0 {
						masks[mp] = true
					}
				}
			case "Form":
				if depth < 8 && !visited[ptr] {
					visited[ptr] = true
					walk(x.Key("Resources"), side, depth+1)
				}
			}
		}
	}
	for _, pg := range pdfsig.Pages(rdr) {
		box := pdfsig.PageBox(pg)
		res, _ := pdfsig.Inherited(pg, "Resources")
		clear(visited)
		walk(res, max(math.Abs(box[2]-box[0]), math.Abs(box[3]-box[1])), 0)
	}
	for m := range masks {
		delete(c.sides, m)
	}
}

// stream is pages.Options.Stream.
func (c *compressor) stream(v pdf.Value, data []byte) (map[string]string, []byte, error) {
	if err := c.ctx.Err(); err != nil {
		return nil, nil, err
	}
	if v.Key("Subtype").Name() == "Image" {
		ptr := v.GetPtr()
		// Only the images the pages show: one reached another way (an
		// annotation's appearance, a pattern, a soft-mask group) may be
		// some image's mask, which JPEG would blur.
		if _, ok := c.sides[ptr]; !ok {
			return nil, nil, nil
		}
		if !c.seen[ptr] && c.progress != nil {
			c.seen[ptr] = true
			c.progress(len(c.seen), len(c.sides))
		}
		return c.image(v, data)
	}
	// Other streams stored without compression are compressed.
	if !v.Key("Filter").IsNull() || v.Key("Type").Name() == "Metadata" || len(data) < minStream {
		return nil, nil, nil
	}
	var b bytes.Buffer
	w := zlib.NewWriter(&b)
	w.Write(data)
	w.Close()
	if b.Len() >= len(data) {
		return nil, nil, nil
	}
	return map[string]string{"Filter": "/FlateDecode", "DecodeParms": ""}, b.Bytes(), nil
}

// image returns the image's smaller JPEG, or nil data when it cannot be
// read or would not be smaller.
func (c *compressor) image(v pdf.Value, data []byte) (map[string]string, []byte, error) {
	w, h := int(v.Key("Width").Int64()), int(v.Key("Height").Int64())
	n := components(v.Key("ColorSpace"))
	switch {
	case w <= 0 || h <= 0 || w*h > maxPixels || n == 0:
		return nil, nil, nil
	case v.Key("ImageMask").Bool() || !v.Key("Decode").IsNull() || !v.Key("Mask").IsNull():
		return nil, nil, nil
	}
	px := decode(v, data, w, h, n)
	if px == nil {
		return nil, nil, nil // not an image this package reads: copied as it is
	}
	nw, nh := w, h
	// A soft mask with /Matte must keep the image's size.
	if side := c.sides[v.GetPtr()]; side > 0 && v.Key("SMask").Key("Matte").IsNull() {
		if limit := side / 72 * c.preset.DPI; float64(max(w, h)) > limit {
			f := limit / float64(max(w, h))
			nw, nh = max(1, int(math.Round(float64(w)*f))), max(1, int(math.Round(float64(h)*f)))
		}
	}
	if nw != w || nh != h {
		px = resample(px, w, h, n, nw, nh)
	}
	var img image.Image
	if n == 1 {
		img = &image.Gray{Pix: px, Stride: nw, Rect: image.Rect(0, 0, nw, nh)}
	} else {
		rgba := image.NewRGBA(image.Rect(0, 0, nw, nh))
		for i, j := 0, 0; i < len(px); i, j = i+3, j+4 {
			rgba.Pix[j], rgba.Pix[j+1], rgba.Pix[j+2], rgba.Pix[j+3] = px[i], px[i+1], px[i+2], 0xff
		}
		img = rgba
	}
	var b bytes.Buffer
	if err := jpeg.Encode(&b, img, &jpeg.Options{Quality: c.preset.Quality}); err != nil {
		return nil, nil, nil
	}
	if b.Len() >= len(data)*95/100 {
		return nil, nil, nil
	}
	return map[string]string{
		"Filter":           "/DCTDecode",
		"DecodeParms":      "",
		"Width":            strconv.Itoa(nw),
		"Height":           strconv.Itoa(nh),
		"BitsPerComponent": "8",
	}, b.Bytes(), nil
}

// components is the number of colour components of a grey or RGB colour
// space, 0 for others.
func components(cs pdf.Value) int {
	switch cs.Kind() {
	case pdf.Name:
		switch cs.Name() {
		case "DeviceGray", "G":
			return 1
		case "DeviceRGB", "RGB":
			return 3
		}
	case pdf.Array:
		if cs.Len() == 2 && cs.Index(0).Name() == "ICCBased" {
			if n := cs.Index(1).Key("N").Int64(); n == 1 || n == 3 {
				return int(n)
			}
		}
	}
	return 0
}

// decode reads an image's samples as w × h pixels of n 8-bit components:
// one DCT or Flate filter (PNG predictors), or none; nil for others and
// data it cannot read.
func decode(v pdf.Value, data []byte, w, h, n int) []byte {
	if v.Key("BitsPerComponent").Int64() != 8 {
		return nil
	}
	filter, parms := v.Key("Filter"), v.Key("DecodeParms")
	if filter.Kind() == pdf.Array {
		if filter.Len() != 1 {
			return nil
		}
		filter, parms = filter.Index(0), parms.Index(0)
	}
	switch filter.Name() {
	case "DCTDecode", "DCT":
		img, err := jpeg.Decode(bytes.NewReader(data))
		if err != nil {
			return nil
		}
		if img.Bounds().Dx() != w || img.Bounds().Dy() != h {
			return nil
		}
		return pixels(img, n)
	case "FlateDecode", "Fl":
		zr, err := zlib.NewReader(bytes.NewReader(data))
		if err != nil {
			return nil
		}
		defer zr.Close()
		pred := parms.Key("Predictor").Int64()
		row := w * n
		if pred >= 10 {
			row++ // a filter byte per row
			if c := parms.Key("Colors"); !c.IsNull() && c.Int64() != int64(n) {
				return nil
			}
			if b := parms.Key("BitsPerComponent"); !b.IsNull() && b.Int64() != 8 {
				return nil
			}
			if c := parms.Key("Columns"); !c.IsNull() && c.Int64() != int64(w) {
				return nil
			}
		} else if pred > 1 {
			return nil
		}
		raw := make([]byte, row*h)
		if _, err := io.ReadFull(zr, raw); err != nil {
			return nil
		}
		if pred >= 10 {
			out, err := predictor.Undo(raw, w*n, h, n)
			if err != nil {
				return nil
			}
			return out
		}
		return raw
	case "":
		if len(data) < w*h*n {
			return nil
		}
		return data[:w*h*n]
	}
	return nil
}

// pixels are a decoded JPEG's samples, n per pixel; nil for colours it
// does not convert (CMYK).
func pixels(img image.Image, n int) []byte {
	b := img.Bounds()
	w, h := b.Dx(), b.Dy()
	out := make([]byte, w*h*n)
	switch m := img.(type) {
	case *image.Gray:
		if n != 1 {
			return nil
		}
		for y := 0; y < h; y++ {
			copy(out[y*w:(y+1)*w], m.Pix[y*m.Stride:])
		}
		return out
	case *image.YCbCr:
		if n != 3 {
			return nil
		}
		for y := 0; y < h; y++ {
			for x := 0; x < w; x++ {
				yi, ci := m.YOffset(b.Min.X+x, b.Min.Y+y), m.COffset(b.Min.X+x, b.Min.Y+y)
				r, g, bl := color.YCbCrToRGB(m.Y[yi], m.Cb[ci], m.Cr[ci])
				i := (y*w + x) * 3
				out[i], out[i+1], out[i+2] = r, g, bl
			}
		}
		return out
	}
	return nil
}

// resample scales w × h pixels of n components to nw × nh (smaller) by
// averaging the source pixels each new one covers.
func resample(px []byte, w, h, n, nw, nh int) []byte {
	out := make([]byte, nw*nh*n)
	sum := make([]uint32, n)
	for y := 0; y < nh; y++ {
		y0, y1 := y*h/nh, max((y+1)*h/nh, y*h/nh+1)
		for x := 0; x < nw; x++ {
			x0, x1 := x*w/nw, max((x+1)*w/nw, x*w/nw+1)
			clear(sum)
			for sy := y0; sy < y1; sy++ {
				row := px[(sy*w+x0)*n : (sy*w+x1)*n]
				for i := 0; i < len(row); i += n {
					for k := range n {
						sum[k] += uint32(row[i+k])
					}
				}
			}
			count := uint32((y1 - y0) * (x1 - x0))
			for k := range n {
				out[(y*nw+x)*n+k] = byte((sum[k] + count/2) / count)
			}
		}
	}
	return out
}
