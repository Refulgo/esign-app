package xfa

import (
	"bytes"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"image"
	"image/draw"
	_ "image/gif"  // embedded GIF images
	_ "image/jpeg" // embedded JPEG images
	_ "image/png"  // embedded PNG images
	"strings"

	"github.com/Refulgo/esign-app/internal/pdfwrite"
)

// maxPixels bounds an embedded image's size (a crafted header must not
// make the app allocate gigabytes).
const maxPixels = 40 << 20

// pdfImage is a decoded image, ready to write as an image XObject.
type pdfImage struct {
	w, h    int
	palette []byte // RGB triples, for an indexed image
	data    []byte // one byte per pixel (indexed) or three (RGB), rows top first
}

// body writes the image XObject.
func (im *pdfImage) body() string {
	cs := "/DeviceRGB"
	if im.palette != nil {
		cs = fmt.Sprintf("[/Indexed /DeviceRGB %d <%X>]", len(im.palette)/3-1, im.palette)
	}
	return pdfwrite.FlateStream(fmt.Sprintf("/Type /XObject /Subtype /Image /Width %d /Height %d /BitsPerComponent 8 /ColorSpace %s", im.w, im.h, cs), im.data)
}

// decodeImage decodes an <image>'s content: base64 BMP, PNG, JPEG or GIF.
func decodeImage(contentType, content string) (*pdfImage, error) {
	data, err := base64.StdEncoding.DecodeString(strings.Join(strings.Fields(content), ""))
	if err != nil {
		return nil, err
	}
	if bytes.HasPrefix(data, []byte("BM")) {
		return decodeBMP(data)
	}
	cfg, _, err := image.DecodeConfig(bytes.NewReader(data))
	if err != nil {
		return nil, fmt.Errorf("%s image: %w", contentType, err)
	}
	if cfg.Width <= 0 || cfg.Height <= 0 || cfg.Width*cfg.Height > maxPixels {
		return nil, errors.New("image too large")
	}
	img, _, err := image.Decode(bytes.NewReader(data))
	if err != nil {
		return nil, err
	}
	// Drawn over white paper, transparent pixels included.
	b := img.Bounds()
	rgba := image.NewRGBA(image.Rect(0, 0, b.Dx(), b.Dy()))
	draw.Draw(rgba, rgba.Bounds(), image.White, image.Point{}, draw.Src)
	draw.Draw(rgba, rgba.Bounds(), img, b.Min, draw.Over)
	out := &pdfImage{w: b.Dx(), h: b.Dy(), data: make([]byte, 0, b.Dx()*b.Dy()*3)}
	for i := 0; i < len(rgba.Pix); i += 4 {
		out.data = append(out.data, rgba.Pix[i], rgba.Pix[i+1], rgba.Pix[i+2])
	}
	return out, nil
}

// decodeBMP decodes an uncompressed Windows bitmap: 1, 4 or 8 bits per
// pixel with a palette, or 24 or 32 bits.
func decodeBMP(b []byte) (*pdfImage, error) {
	if len(b) < 54 {
		return nil, errors.New("bitmap too short")
	}
	le := binary.LittleEndian
	offset := int(le.Uint32(b[10:]))
	hdr := int(le.Uint32(b[14:]))
	w := int(int32(le.Uint32(b[18:])))
	h := int(int32(le.Uint32(b[22:])))
	bpp := int(le.Uint16(b[28:]))
	compression := le.Uint32(b[30:])
	colors := int(le.Uint32(b[46:]))
	topDown := h < 0
	if topDown {
		h = -h
	}
	if w <= 0 || h <= 0 || w*h > maxPixels {
		return nil, errors.New("bitmap size not supported")
	}
	if compression != 0 && !(compression == 3 && bpp == 32) {
		return nil, fmt.Errorf("compressed bitmaps (%d) are not supported", compression)
	}
	stride := (w*bpp + 31) / 32 * 4
	if bpp <= 8 && (colors == 0 || colors > 1<<bpp) {
		colors = 1 << bpp
	}
	// Some writers leave the pixels' offset 0: they follow the header and
	// the palette (or the bit masks).
	if offset < 14+hdr {
		offset = 14 + hdr
		switch {
		case bpp <= 8:
			offset += 4 * colors
		case compression == 3 && hdr == 40:
			offset += 12
		}
	}
	if hdr < 12 || offset > len(b) || len(b)-offset < stride*h {
		return nil, errors.New("bitmap data truncated")
	}
	out := &pdfImage{w: w, h: h}
	switch bpp {
	case 1, 4, 8:
		pal := 14 + hdr
		if pal+4*colors > len(b) {
			return nil, errors.New("bitmap palette truncated")
		}
		for i := range colors {
			p := b[pal+4*i:]
			out.palette = append(out.palette, p[2], p[1], p[0])
		}
		out.data = make([]byte, 0, w*h)
		for row := range h {
			src := b[offset+rowIndex(row, h, topDown)*stride:]
			for x := range w {
				var idx byte
				switch bpp {
				case 8:
					idx = src[x]
				case 4:
					idx = src[x/2] >> (4 * (1 - x%2)) & 0x0f
				case 1:
					idx = src[x/8] >> (7 - x%8) & 1
				}
				if int(idx) >= colors {
					idx = 0
				}
				out.data = append(out.data, idx)
			}
		}
	case 24, 32:
		n := bpp / 8
		out.data = make([]byte, 0, w*h*3)
		for row := range h {
			src := b[offset+rowIndex(row, h, topDown)*stride:]
			for x := range w {
				p := src[x*n:]
				out.data = append(out.data, p[2], p[1], p[0])
			}
		}
	default:
		return nil, fmt.Errorf("%d-bit bitmaps are not supported", bpp)
	}
	return out, nil
}

// rowIndex is the stored row of image row (top first) in a bitmap.
func rowIndex(row, h int, topDown bool) int {
	if topDown {
		return row
	}
	return h - 1 - row
}
