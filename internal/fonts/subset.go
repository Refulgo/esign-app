package fonts

import (
	"bytes"
	"encoding/binary"
	"errors"
	"maps"
	"slices"
)

// glyphData is glyph g's outline in the glyf table (nil for an empty one).
func (f *Face) glyphData(g int) []byte {
	loca, glyf := f.tables["loca"], f.tables["glyf"]
	var start, end int
	if f.longLoca {
		if 4*g+8 > len(loca) {
			return nil
		}
		start, end = int(be.Uint32(loca[4*g:])), int(be.Uint32(loca[4*g+4:]))
	} else {
		if 2*g+4 > len(loca) {
			return nil
		}
		start, end = 2*int(be.Uint16(loca[2*g:])), 2*int(be.Uint16(loca[2*g+2:]))
	}
	if start >= end || end > len(glyf) {
		return nil
	}
	return glyf[start:end]
}

// components are the glyphs a composite glyph is made of.
func components(data []byte) []int {
	if len(data) < 10 || int16(be.Uint16(data)) >= 0 {
		return nil
	}
	var out []int
	for p := 10; p+4 <= len(data); {
		flags := be.Uint16(data[p:])
		out = append(out, int(be.Uint16(data[p+2:])))
		p += 4
		if flags&0x0001 != 0 { // ARG_1_AND_2_ARE_WORDS
			p += 4
		} else {
			p += 2
		}
		switch {
		case flags&0x0008 != 0: // WE_HAVE_A_SCALE
			p += 2
		case flags&0x0040 != 0: // WE_HAVE_AN_X_AND_Y_SCALE
			p += 4
		case flags&0x0080 != 0: // WE_HAVE_A_TWO_BY_TWO
			p += 8
		}
		if flags&0x0020 == 0 { // MORE_COMPONENTS
			break
		}
	}
	return out
}

// Subset returns the font with only the outlines of glyphs (and of the
// glyphs they are made of, and .notdef): the others are emptied, so glyph
// numbers stay the same. The tables a PDF viewer needs are kept.
func (f *Face) Subset(glyphs []uint16) ([]byte, error) {
	keep := map[int]bool{}
	stack := []int{0}
	for _, g := range glyphs {
		stack = append(stack, int(g))
	}
	for len(stack) > 0 {
		g := stack[len(stack)-1]
		stack = stack[:len(stack)-1]
		if g >= f.numGlyphs || keep[g] {
			continue
		}
		keep[g] = true
		for _, c := range components(f.glyphData(g)) {
			if !keep[c] {
				stack = append(stack, c)
			}
		}
	}
	var glyf bytes.Buffer
	loca := make([]byte, 4*(f.numGlyphs+1))
	for g := range f.numGlyphs {
		be.PutUint32(loca[4*g:], uint32(glyf.Len()))
		if keep[g] {
			glyf.Write(f.glyphData(g))
			for glyf.Len()%4 != 0 {
				glyf.WriteByte(0)
			}
		}
	}
	be.PutUint32(loca[4*f.numGlyphs:], uint32(glyf.Len()))
	tables := map[string][]byte{"glyf": glyf.Bytes(), "loca": loca}
	head := slices.Clone(f.tables["head"])
	be.PutUint32(head[8:], 0)  // checkSumAdjustment, set below
	be.PutUint16(head[50:], 1) // long offsets
	tables["head"] = head
	for _, t := range []string{"hhea", "hmtx", "maxp", "cvt ", "fpgm", "prep", "OS/2", "post", "name", "cmap"} {
		if b, ok := f.tables[t]; ok {
			tables[t] = b
		}
	}
	if t := tables["post"]; len(t) >= 32 {
		// Glyph names are not needed (version 3: none).
		p := slices.Clone(t[:32])
		be.PutUint32(p, 0x00030000)
		tables["post"] = p
	}
	return WriteSfnt(tables)
}

// WriteSfnt writes a TrueType font of tables (a head table among them),
// with its table directory and checksums.
func WriteSfnt(tables map[string][]byte) ([]byte, error) {
	if len(tables["head"]) < 12 {
		return nil, errors.New("the font has no head table")
	}
	tags := slices.Sorted(maps.Keys(tables))
	n := len(tags)
	entry := 0
	for 1<<(entry+1) <= n {
		entry++
	}
	var out bytes.Buffer
	binary.Write(&out, be, uint32(0x00010000))
	binary.Write(&out, be, []uint16{uint16(n), uint16(16 << entry), uint16(entry), uint16(16*n - 16<<entry)})
	offset := 12 + 16*n
	var body bytes.Buffer
	headAt := 0
	for _, t := range tags {
		data := tables[t]
		out.WriteString(t)
		binary.Write(&out, be, []uint32{checksum(data), uint32(offset + body.Len()), uint32(len(data))})
		if t == "head" {
			headAt = offset + body.Len()
		}
		body.Write(data)
		for body.Len()%4 != 0 {
			body.WriteByte(0)
		}
	}
	out.Write(body.Bytes())
	font := out.Bytes()
	be.PutUint32(font[headAt+8:], 0xB1B0AFBA-checksum(font))
	return font, nil
}

func checksum(b []byte) uint32 {
	var sum uint32
	for i := 0; i < len(b); i += 4 {
		var w [4]byte
		copy(w[:], b[i:])
		sum += be.Uint32(w[:])
	}
	return sum
}
