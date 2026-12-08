// Package fonts reads TrueType fonts (installed on the system, or given
// as bytes), measures text with them, and embeds the glyphs a document
// uses into a PDF (a subset of the font, as a Type0 font with Identity-H
// encoding). Only TrueType outlines (glyf) are read: CFF-based OpenType
// fonts are left out, so callers fall back to a standard font.
package fonts

import (
	"bytes"
	"encoding/binary"
	"errors"
	"slices"
	"sort"
	"unicode/utf16"
	"unicode/utf8"

	"golang.org/x/text/unicode/norm"
)

var be = binary.BigEndian

// Face is one TrueType font (a style of a family).
type Face struct {
	PostScriptName string
	Family         string
	Bold, Italic   bool

	tables    map[string][]byte
	upem      float64
	advances  []uint16 // by glyph
	numGlyphs int
	longLoca  bool
	cmap      cmapLookup

	// Metrics in thousandths of an em, as a PDF font descriptor gives them.
	Ascent, Descent, CapHeight float64
	BBox                       [4]float64
	ItalicAngle                float64
	// Embeddable is false when the font's licence forbids embedding it
	// (OS/2 fsType restricted, or bitmap only).
	Embeddable bool
}

var errNotTrueType = errors.New("not a TrueType font")

// tableDir reads the table directory of the font at offset in data (a
// collection's index'th font for a TTC).
func tableDir(data []byte, index int) (map[string][]byte, error) {
	if len(data) < 12 {
		return nil, errNotTrueType
	}
	off := 0
	if string(data[:4]) == "ttcf" {
		n := int(be.Uint32(data[8:]))
		if index < 0 || index >= n || len(data) < 12+4*(index+1) {
			return nil, errors.New("no such font in the collection")
		}
		off = int(be.Uint32(data[12+4*index:]))
	}
	if off+12 > len(data) {
		return nil, errNotTrueType
	}
	switch be.Uint32(data[off:]) {
	case 0x00010000, 0x74727565: // TrueType, 'true'
	default:
		return nil, errNotTrueType // CFF ('OTTO') or not a font
	}
	n := int(be.Uint16(data[off+4:]))
	if off+12+16*n > len(data) {
		return nil, errNotTrueType
	}
	tables := map[string][]byte{}
	for i := range n {
		rec := data[off+12+16*i:]
		start, length := int(be.Uint32(rec[8:])), int(be.Uint32(rec[12:]))
		if start < 0 || length < 0 || start+length > len(data) || start+length < start {
			return nil, errors.New("a table is outside the font")
		}
		tables[string(rec[:4])] = data[start : start+length]
	}
	return tables, nil
}

// Parse reads the index'th font of data (0 unless data is a TrueType
// collection).
func Parse(data []byte, index int) (*Face, error) {
	tables, err := tableDir(data, index)
	if err != nil {
		return nil, err
	}
	for _, t := range []string{"head", "hhea", "hmtx", "maxp", "cmap", "loca", "glyf"} {
		if tables[t] == nil {
			return nil, errNotTrueType
		}
	}
	if string(data[:4]) == "ttcf" {
		// Keep this face's tables, not the whole collection.
		for t, b := range tables {
			tables[t] = bytes.Clone(b)
		}
	}
	f := &Face{tables: tables}
	head, hhea, maxp := tables["head"], tables["hhea"], tables["maxp"]
	if len(head) < 54 || len(hhea) < 36 || len(maxp) < 6 {
		return nil, errNotTrueType
	}
	f.upem = float64(be.Uint16(head[18:]))
	if f.upem < 16 {
		return nil, errNotTrueType
	}
	scale := func(v int16) float64 { return float64(v) * 1000 / f.upem }
	f.BBox = [4]float64{scale(int16(be.Uint16(head[36:]))), scale(int16(be.Uint16(head[38:]))), scale(int16(be.Uint16(head[40:]))), scale(int16(be.Uint16(head[42:])))}
	mac := be.Uint16(head[44:])
	f.Bold, f.Italic = mac&1 != 0, mac&2 != 0
	f.longLoca = be.Uint16(head[50:]) == 1
	f.Ascent, f.Descent = scale(int16(be.Uint16(hhea[4:]))), scale(int16(be.Uint16(hhea[6:])))
	f.CapHeight = f.Ascent
	f.numGlyphs = int(be.Uint16(maxp[4:]))
	nh := int(be.Uint16(hhea[34:]))
	hmtx := tables["hmtx"]
	if nh == 0 || nh > f.numGlyphs || len(hmtx) < 4*nh {
		return nil, errNotTrueType
	}
	f.advances = make([]uint16, f.numGlyphs)
	for g := range f.numGlyphs {
		f.advances[g] = be.Uint16(hmtx[4*min(g, nh-1):])
	}
	f.Embeddable = true
	if os2 := tables["OS/2"]; len(os2) >= 10 {
		fsType := be.Uint16(os2[8:])
		f.Embeddable = fsType&0x0002 == 0 && fsType&0x0200 == 0
		if be.Uint16(os2) >= 2 && len(os2) >= 90 {
			if ch := scale(int16(be.Uint16(os2[88:]))); ch > 0 {
				f.CapHeight = ch
			}
		}
	}
	if post := tables["post"]; len(post) >= 8 {
		f.ItalicAngle = float64(int32(be.Uint32(post[4:]))) / 65536
	}
	if f.cmap, err = readCmap(tables["cmap"]); err != nil {
		return nil, err
	}
	f.Family, _, f.PostScriptName = names(tables["name"])
	if f.PostScriptName == "" {
		f.PostScriptName = "Font"
	}
	return f, nil
}

// Glyph is the glyph showing r, and whether the font has one.
func (f *Face) Glyph(r rune) (uint16, bool) {
	g := f.cmap.lookup(r)
	return g, g != 0 && int(g) < f.numGlyphs
}

// GlyphOrBase is r's glyph, else its base letter's (ș without the comma
// is s), else .notdef (0).
func (f *Face) GlyphOrBase(r rune) uint16 {
	if g, ok := f.Glyph(r); ok {
		return g
	}
	if d, _ := utf8.DecodeRuneInString(norm.NFD.String(string(r))); d != r {
		if g, ok := f.Glyph(d); ok {
			return g
		}
	}
	return 0
}

// Advance is glyph g's advance at size 1 (in ems).
func (f *Face) Advance(g uint16) float64 {
	if int(g) >= len(f.advances) {
		return 0
	}
	return float64(f.advances[g]) / f.upem
}

// cmapLookup maps characters to glyphs: format 4 segments or format 12
// groups of the subtable sub.
type cmapLookup struct {
	sub    []byte
	groups []group // sorted by start
}

// group is a format 12 group (glyphs from first) or a format 4 segment
// (delta added to the character, or to the glyph read at idRangeOffset
// ro from at, when ro is not 0).
type group struct {
	start, end rune
	first      uint32 // format 12
	delta      uint16 // format 4
	ro, at     int
	format12   bool
}

func (c cmapLookup) lookup(r rune) uint16 {
	i := sort.Search(len(c.groups), func(i int) bool { return c.groups[i].end >= r })
	if i == len(c.groups) || c.groups[i].start > r {
		return 0
	}
	g := c.groups[i]
	switch {
	case g.format12:
		return uint16(g.first + uint32(r-g.start))
	case g.ro == 0:
		return uint16(r) + g.delta
	}
	p := g.at + g.ro + 2*int(r-g.start)
	if p+2 > len(c.sub) {
		return 0
	}
	if gl := be.Uint16(c.sub[p:]); gl != 0 {
		return gl + g.delta
	}
	return 0
}

// readCmap reads the Unicode cmap subtable: (3,10) or (0,4+) format 12,
// else (3,1) or (0,x) format 4.
func readCmap(cmap []byte) (cmapLookup, error) {
	if len(cmap) < 4 {
		return cmapLookup{}, errNotTrueType
	}
	n := int(be.Uint16(cmap[2:]))
	var best []byte
	bestRank := 0
	for i := range n {
		rec := 4 + 8*i
		if rec+8 > len(cmap) {
			break
		}
		platform, encoding := be.Uint16(cmap[rec:]), be.Uint16(cmap[rec+2:])
		off := int(be.Uint32(cmap[rec+4:]))
		if off+4 > len(cmap) {
			continue
		}
		sub := cmap[off:]
		format := be.Uint16(sub)
		rank := 0
		switch {
		case format == 12 && (platform == 3 && encoding == 10 || platform == 0):
			rank = 2
		case format == 4 && (platform == 3 && encoding == 1 || platform == 0):
			rank = 1
		}
		if rank > bestRank {
			best, bestRank = sub, rank
		}
	}
	switch bestRank {
	case 2:
		return cmap12(best)
	case 1:
		return cmap4(best)
	}
	return cmapLookup{}, errors.New("the font has no Unicode character map")
}

func cmap4(sub []byte) (cmapLookup, error) {
	if len(sub) < 14 {
		return cmapLookup{}, errNotTrueType
	}
	segs := int(be.Uint16(sub[6:])) / 2
	if 16+8*segs > len(sub) {
		return cmapLookup{}, errNotTrueType
	}
	ends, starts := sub[14:], sub[16+2*segs:]
	deltas, ranges := sub[16+4*segs:], sub[16+6*segs:]
	out := cmapLookup{sub: sub}
	for i := range segs {
		start, end := rune(be.Uint16(starts[2*i:])), rune(be.Uint16(ends[2*i:]))
		delta := be.Uint16(deltas[2*i:])
		ro := int(be.Uint16(ranges[2*i:]))
		if start > end || start == 0xFFFF {
			continue
		}
		// at: where idRangeOffset[i] is
		out.groups = append(out.groups, group{start: start, end: end, delta: delta, ro: ro, at: 16 + 6*segs + 2*i})
	}
	slices.SortFunc(out.groups, func(a, b group) int { return int(a.start - b.start) })
	return out, nil
}

func cmap12(sub []byte) (cmapLookup, error) {
	if len(sub) < 16 {
		return cmapLookup{}, errNotTrueType
	}
	n := int(be.Uint32(sub[12:]))
	if n < 0 || 16+12*n > len(sub) {
		return cmapLookup{}, errNotTrueType
	}
	var out cmapLookup
	for i := range n {
		g := sub[16+12*i:]
		start, end, first := rune(be.Uint32(g)), rune(be.Uint32(g[4:])), be.Uint32(g[8:])
		if start > end {
			continue
		}
		out.groups = append(out.groups, group{start: start, end: end, first: first, format12: true})
	}
	slices.SortFunc(out.groups, func(a, b group) int { return int(a.start - b.start) })
	return out, nil
}

// names reads a name table's family, subfamily and PostScript name.
func names(name []byte) (family, sub, ps string) {
	if len(name) < 6 {
		return "", "", ""
	}
	n := int(be.Uint16(name[2:]))
	strs := int(be.Uint16(name[4:]))
	found := map[uint16]string{}
	rank := map[uint16]int{}
	for i := range n {
		rec := 6 + 12*i
		if rec+12 > len(name) {
			break
		}
		platform, encoding, lang, id := be.Uint16(name[rec:]), be.Uint16(name[rec+2:]), be.Uint16(name[rec+4:]), be.Uint16(name[rec+6:])
		if id != 1 && id != 2 && id != 6 {
			continue
		}
		length, off := int(be.Uint16(name[rec+8:])), int(be.Uint16(name[rec+10:]))
		if strs+off+length > len(name) {
			continue
		}
		raw := name[strs+off : strs+off+length]
		var s string
		r := 0
		switch {
		case platform == 3 && (encoding == 1 || encoding == 10):
			s, r = utf16BE(raw), 2
			if lang == 0x409 {
				r = 3
			}
		case platform == 0:
			s, r = utf16BE(raw), 2
		case platform == 1 && encoding == 0:
			s, r = string(bytes.ToValidUTF8(raw, nil)), 1
		}
		if s != "" && r > rank[id] {
			found[id], rank[id] = s, r
		}
	}
	// The family of up to four styles (Arial Black is a family of its
	// own, not Arial's bold).
	return found[1], found[2], found[6]
}

func utf16BE(b []byte) string {
	u := make([]uint16, len(b)/2)
	for i := range u {
		u[i] = be.Uint16(b[2*i:])
	}
	return string(utf16.Decode(u))
}
