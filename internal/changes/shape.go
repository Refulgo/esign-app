package changes

import (
	"bytes"
	"compress/zlib"
	"fmt"
	"io"
	"maps"
	"math"
	"strconv"

	"github.com/Refulgo/esign-app/internal/predictor"
	"github.com/digitorus/pdf"
)

// The bytes after the signed revision are accepted only in the shape PDF
// writers produce: revisions of objects, each closed by one cross-reference
// section (a classic table and its trailer, or a cross-reference stream),
// startxref with that section's offset, and %%EOF. The reader
// (digitorus/pdf) and PDF.js are different parsers; on these bytes they read
// the same objects, while rules on what they may disagree about can always
// be walked around. Anything else is reported as a change (shapeProblem).

// maxAppended bounds the bytes after the signed revision read at once.
const maxAppended = 1 << 30

// shapeProblem says why the bytes after the signed revision (ending at
// signedEnd, its section at signedStart) are not in the accepted shape, or
// "" when they are. full reads the whole file.
func shapeProblem(r io.ReaderAt, size, signedEnd, signedStart int64, full *pdf.Reader) string {
	if size-signedEnd > maxAppended {
		return "the update is too large to check"
	}
	b := make([]byte, size-signedEnd)
	if n, _ := r.ReadAt(b, signedEnd); n != len(b) {
		return "the update could not be read"
	}
	s := shape{lexer: lexer{b: b, base: signedEnd}, full: full, prev: signedStart, heads: map[int64][2]int64{}, objStms: map[int64][]int64{}}
	return s.run()
}

type shape struct {
	lexer
	full *pdf.Reader
	// prev is the last section's offset (the signed revision's at first).
	prev int64
	// heads are the objects written: header offset → number, generation.
	heads map[int64][2]int64
	// objStms are the members of the object streams read so far, in order.
	objStms map[int64][]int64
	// rev are the object numbers written in the current revision, section
	// its cross-reference section's offset (0 until there is one).
	rev     map[int64]bool
	section int64
}

func (s *shape) run() string {
	s.rev = map[int64]bool{}
	for {
		if p := s.space(); p != "" {
			return p
		}
		if s.i == len(s.b) {
			break
		}
		at := s.base + int64(s.i)
		var p string
		switch {
		case s.word("xref"):
			p = s.table(at)
		case s.word("startxref"):
			p = s.startxref()
		case isDigit(s.b[s.i]):
			p = s.object(at)
		default:
			p = fmt.Sprintf("unexpected bytes at %d", at)
		}
		if p != "" {
			return p
		}
	}
	if len(s.rev) > 0 || s.section != 0 {
		return "objects after the last %%EOF"
	}
	if s.prev != s.full.XrefInformation.StartPos {
		return "the last startxref is not the one the reader follows"
	}
	return ""
}

// object reads "N G obj" value ["stream" … "endstream"] "endobj".
func (s *shape) object(at int64) string {
	num, ok1 := s.integer()
	gen, ok2 := s.integer()
	if !ok1 || !ok2 || s.space() != "" || !s.word("obj") {
		return fmt.Sprintf("unexpected bytes at %d", at)
	}
	if s.section != 0 {
		return fmt.Sprintf("object %d after the cross-reference section", num)
	}
	if s.rev[num] {
		return fmt.Sprintf("object %d written twice in one revision", num)
	}
	s.rev[num] = true
	s.heads[at] = [2]int64{num, gen}
	v, p := s.value(0)
	if p != "" {
		return p
	}
	if p := s.space(); p != "" {
		return p
	}
	var data []byte
	if s.word("stream") {
		if data, p = s.streamData(v); p != "" {
			return fmt.Sprintf("object %d: %s", num, p)
		}
		if p := s.space(); p != "" {
			return p
		}
	}
	if !s.word("endobj") {
		return fmt.Sprintf("object %d is not closed by endobj", num)
	}
	switch {
	case v.k == 'd' && v.d["Type"].s == "XRef":
		return s.xrefStream(at, v, data)
	case v.k == 'd' && v.d["Type"].s == "ObjStm":
		return s.objStream(num, v, data)
	}
	return ""
}

// streamData reads a stream's data: /Length bytes after the end of line
// that follows "stream", then "endstream". PDF.js searches for endstream
// when /Length is wrong; the reader trusts it: they must agree.
func (s *shape) streamData(dict val) ([]byte, string) {
	switch {
	case bytes.HasPrefix(s.b[s.i:], []byte("\r\n")):
		s.i += 2
	case bytes.HasPrefix(s.b[s.i:], []byte("\n")):
		s.i++
	default:
		return nil, "no end of line after stream"
	}
	l := dict.d["Length"]
	n := l.n
	switch l.k {
	case 'i':
	case 'r':
		num := l.ref[0]
		if num <= 0 || num > math.MaxUint32 {
			return nil, "its /Length cannot be read"
		}
		v, err := s.full.GetObject(uint32(num))
		if err != nil || v.Kind() != pdf.Integer {
			return nil, "its /Length cannot be read"
		}
		n = v.Int64()
	default:
		return nil, "no /Length"
	}
	if n < 0 || n > math.MaxInt32 || n > int64(len(s.b)-s.i) {
		return nil, "its /Length runs past the end"
	}
	data := s.b[s.i : s.i+int(n)]
	s.i += int(n)
	for _, eol := range []string{"\r\n", "\n", "\r"} {
		if bytes.HasPrefix(s.b[s.i:], []byte(eol)) {
			s.i += len(eol)
			break
		}
	}
	if !bytes.HasPrefix(s.b[s.i:], []byte("endstream")) {
		return nil, "its /Length does not end at endstream"
	}
	s.i += len("endstream")
	return data, ""
}

// trailerKeys and xrefStreamKeys are the entries a section may have: the
// writers' own, and nothing that points elsewhere (/XRefStm).
var (
	// /DocChecksum: LibreOffice's, a name, carried on by later writers.
	trailerKeys    = map[string]byte{"Size": 'i', "Prev": 'i', "Root": 'r', "Info": 'r', "Encrypt": 'r', "ID": 'a', "DocChecksum": 'n'}
	xrefStreamKeys = func() map[string]byte {
		m := maps.Clone(trailerKeys)
		maps.Copy(m, map[string]byte{"Type": 'n', "Index": 'a', "W": 'a', "Length": 0, "Filter": 0, "DecodeParms": 0})
		return m
	}()
)

// sectionOK checks a section's trailer (or stream dictionary) d: its keys,
// /Prev naming the previous section, and /Size covering the objects the
// revision writes (the reader leaves out those beyond it, other apps not).
func (s *shape) sectionOK(d val, allowed map[string]byte, what string) string {
	for _, k := range d.keys {
		want, ok := allowed[k]
		if !ok {
			return fmt.Sprintf("%s has /%s", what, k)
		}
		if want != 0 && d.d[k].k != want {
			return fmt.Sprintf("%s's /%s is not a plain value", what, k)
		}
	}
	if d.d["Prev"].n != s.prev {
		return fmt.Sprintf("%s does not follow the previous one (/Prev)", what)
	}
	for num := range s.rev {
		if num >= d.d["Size"].n {
			return fmt.Sprintf("object %d is beyond %s's /Size", num, what)
		}
	}
	return ""
}

// table reads a classic section: subsections of 20-byte entries, then the
// trailer.
func (s *shape) table(at int64) string {
	if s.section != 0 {
		return "two cross-reference sections in one revision"
	}
	type entry struct{ num, off, gen int64 }
	var used []entry
	for {
		if p := s.space(); p != "" {
			return p
		}
		if s.word("trailer") {
			break
		}
		first, ok1 := s.integer()
		count, ok2 := s.integer()
		if !ok1 || !ok2 || count < 0 || count > 1<<24 {
			return fmt.Sprintf("unreadable cross-reference table at %d", at)
		}
		for k := int64(0); k < count; k++ {
			if s.space() != "" {
				return "unreadable cross-reference entry"
			}
			// nnnnnnnnnn ggggg n|f, then two bytes of end of line.
			e := s.b[s.i:]
			if len(e) < 20 || !allDigits(e[:10]) || e[10] != ' ' || !allDigits(e[11:16]) || e[16] != ' ' || e[17] != 'n' && e[17] != 'f' {
				return fmt.Sprintf("unreadable cross-reference entry at %d", s.base+int64(s.i))
			}
			off, _ := strconv.ParseInt(string(e[:10]), 10, 64)
			gen, _ := strconv.ParseInt(string(e[11:16]), 10, 64)
			if e[17] == 'n' {
				used = append(used, entry{first + k, off, gen})
			}
			s.i += 18
		}
	}
	tr, p := s.value(0)
	if p != "" {
		return p
	}
	if tr.k != 'd' {
		return "unreadable trailer"
	}
	if p := s.sectionOK(tr, trailerKeys, "the trailer"); p != "" {
		return p
	}
	for _, e := range used {
		if p := s.points(e.num, e.off, e.gen); p != "" {
			return p
		}
	}
	s.section = at
	return ""
}

// xrefStream checks a cross-reference stream (written at at, its
// dictionary d, its encoded data), which closes its revision. Its entries
// are decoded here: the reader resolves only streams it lists.
func (s *shape) xrefStream(at int64, d val, data []byte) string {
	if s.section != 0 {
		return "two cross-reference sections in one revision"
	}
	if p := s.sectionOK(d, xrefStreamKeys, "the cross-reference stream"); p != "" {
		return p
	}
	rows, w, p := xrefRows(d, data)
	if p != "" {
		return "the cross-reference stream: " + p
	}
	var index [][2]int64
	if ix := d.d["Index"].a; len(ix) > 0 {
		for i := 0; i+1 < len(ix); i += 2 {
			if ix[i].k != 'i' || ix[i+1].k != 'i' {
				return "the cross-reference stream's /Index is not plain"
			}
			index = append(index, [2]int64{ix[i].n, ix[i+1].n})
		}
	} else {
		index = [][2]int64{{0, d.d["Size"].n}}
	}
	problem := ""
	complete := xrefEntries(rows, w, index, func(oid, typ, f2, f3 int64) bool {
		switch typ {
		case 1:
			if w[2] == 0 {
				f3 = -1 // no generation given
			}
			problem = s.points(oid, f2, f3)
		case 2:
			problem = s.member(oid, f2, f3)
		}
		return problem == ""
	})
	if problem != "" {
		return problem
	}
	if !complete {
		return "the cross-reference stream is shorter than its /Index"
	}
	s.section = at
	return ""
}

// xrefRows decodes a cross-reference stream's data and returns its field
// widths.
func xrefRows(d val, data []byte) (rows []byte, w [3]int, problem string) {
	ws := d.d["W"].a
	if len(ws) != 3 {
		return nil, w, "no /W"
	}
	for i, v := range ws {
		if v.k != 'i' || v.n < 0 || v.n > 8 {
			return nil, w, "unreadable /W"
		}
		w[i] = int(v.n)
	}
	rows, problem = decode(d, data, w[0]+w[1]+w[2])
	return rows, w, problem
}

// decode decodes a stream's data: Flate, with a PNG predictor (of cols
// columns unless /Columns says), or none.
func decode(d val, data []byte, cols int) ([]byte, string) {
	filter := d.d["Filter"]
	if filter.k == 'a' && len(filter.a) == 1 {
		filter = filter.a[0]
	}
	var out []byte
	switch {
	case filter.k == 0:
		out = data
	case filter.k == 'n' && filter.s == "FlateDecode":
		zr, err := zlib.NewReader(bytes.NewReader(data))
		if err != nil {
			return nil, "unreadable data"
		}
		out, err = io.ReadAll(io.LimitReader(zr, 64<<20))
		if err != nil && len(out) == 0 {
			return nil, "unreadable data"
		}
	default:
		return nil, "an unexpected filter"
	}
	parms := d.d["DecodeParms"]
	if parms.k == 'a' && len(parms.a) == 1 {
		parms = parms.a[0]
	}
	if pred := parms.d["Predictor"]; pred.k == 'i' && pred.n >= 10 {
		if c := parms.d["Columns"]; c.k == 'i' {
			if c.n <= 0 || c.n > 1<<16 {
				return nil, "unreadable predictor"
			}
			cols = int(c.n)
		}
		if cols <= 0 || len(out)%(cols+1) != 0 {
			return nil, "unreadable predictor"
		}
		var err error
		if out, err = predictor.Undo(out, cols, len(out)/(cols+1), 1); err != nil {
			return nil, "unreadable predictor"
		}
	} else if pred.k == 'i' && pred.n > 1 {
		return nil, "an unexpected predictor"
	}
	return out, ""
}

// members reads an object stream's header (/N pairs of object number and
// offset before /First): its members' numbers, in order. A header that
// lists an object twice, or whose offsets do not rise, is a problem: the
// reader and other apps pick different members then.
func members(data []byte, n, first int64) ([]int64, string) {
	if n < 0 || n > 1<<20 || first < 0 || first > int64(len(data)) {
		return nil, "an unreadable header"
	}
	l := lexer{b: data[:first]}
	var nums []int64
	seen := map[int64]bool{}
	last := int64(-1)
	for k := int64(0); k < n; k++ {
		num, ok1 := l.integer()
		off, ok2 := l.integer()
		if !ok1 || !ok2 || off <= last && k > 0 || first+off > int64(len(data)) {
			return nil, "an unreadable header"
		}
		if seen[num] {
			return nil, fmt.Sprintf("object %d listed twice", num)
		}
		seen[num], last = true, off
		nums = append(nums, num)
	}
	return nums, ""
}

// objStream checks an object stream written after the signature (object
// num, dictionary d, encoded data) and records its members for the
// cross-reference entries naming them.
func (s *shape) objStream(num int64, d val, data []byte) string {
	if _, ok := d.d["Extends"]; ok {
		return fmt.Sprintf("object stream %d extends another", num)
	}
	nv, fv := d.d["N"], d.d["First"]
	if nv.k != 'i' || fv.k != 'i' {
		return fmt.Sprintf("object stream %d has no plain /N or /First", num)
	}
	raw, p := decode(d, data, 1)
	if p != "" {
		return fmt.Sprintf("object stream %d: %s", num, p)
	}
	nums, p := members(raw, nv.n, fv.n)
	if p != "" {
		return fmt.Sprintf("object stream %d: %s", num, p)
	}
	s.objStms[num] = nums
	return ""
}

// member checks a cross-reference entry placing object oid at index idx of
// object stream stm: the stream's header must name it there. A stream
// written before the signature is read through the reader.
func (s *shape) member(oid, stm, idx int64) string {
	nums, ok := s.objStms[stm]
	if !ok {
		if stm <= 0 || stm > math.MaxUint32 {
			return fmt.Sprintf("the entry for object %d names no object stream", oid)
		}
		v, err := s.full.GetObject(uint32(stm))
		if err != nil || v.Kind() != pdf.Stream || v.Key("Extends").Kind() != pdf.Null {
			return fmt.Sprintf("the entry for object %d names an unreadable object stream", oid)
		}
		rc := v.Reader()
		raw, _ := io.ReadAll(io.LimitReader(rc, 64<<20))
		rc.Close()
		var p string
		if nums, p = members(raw, v.Key("N").Int64(), v.Key("First").Int64()); p != "" {
			return fmt.Sprintf("object stream %d: %s", stm, p)
		}
		s.objStms[stm] = nums
	}
	if idx < 0 || idx >= int64(len(nums)) || nums[idx] != oid {
		return fmt.Sprintf("the entry for object %d does not point at it in object stream %d", oid, stm)
	}
	return ""
}

// xrefEntries calls fn with each entry of a cross-reference stream's
// decoded rows (fields of widths w; the type 1 when its width is 0), for
// the object ranges of index, until fn returns false. complete is false
// when the rows end before index does.
func xrefEntries(rows []byte, w [3]int, index [][2]int64, fn func(oid, typ, f2, f3 int64) bool) (complete bool) {
	stride := w[0] + w[1] + w[2]
	if stride == 0 {
		return false
	}
	field := func(row []byte, from, n int) int64 {
		var v int64
		for _, c := range row[from : from+n] {
			v = v<<8 | int64(c)
		}
		return v
	}
	k := 0
	for _, rg := range index {
		for n := int64(0); n < rg[1]; n, k = n+1, k+1 {
			if (k+1)*stride > len(rows) {
				return false
			}
			row := rows[k*stride : (k+1)*stride]
			typ := int64(1)
			if w[0] > 0 {
				typ = field(row, 0, w[0])
			}
			if !fn(rg[0]+n, typ, field(row, w[0], w[1]), field(row, w[0]+w[1], w[2])) {
				return true
			}
		}
	}
	return true
}

// points checks a cross-reference entry for an object stored at off: in
// the appended bytes, it must be where that object was written (both
// readers then read it there); before them, both read the signed bytes.
func (s *shape) points(num, off, gen int64) string {
	if off < s.base {
		return ""
	}
	h, ok := s.heads[off]
	if !ok || h[0] != num || gen >= 0 && h[1] != gen {
		return fmt.Sprintf("the entry for object %d does not point at it", num)
	}
	return ""
}

// startxref reads "startxref" offset "%%EOF", closing the revision.
func (s *shape) startxref() string {
	if s.section == 0 {
		return "startxref without a cross-reference section"
	}
	if s.space() != "" {
		return "unreadable startxref"
	}
	off, ok := s.integer()
	if !ok || off != s.section {
		return "startxref does not point at the revision's cross-reference section"
	}
	// %%EOF is a comment to the lexer: read it as it is.
	for s.i < len(s.b) && isSpace(s.b[s.i]) {
		s.i++
	}
	if !bytes.HasPrefix(s.b[s.i:], []byte("%%EOF")) {
		return "no %%EOF after startxref"
	}
	s.i += len("%%EOF")
	if s.i < len(s.b) && !isSpace(s.b[s.i]) {
		return "bytes after %%EOF on its line"
	}
	s.prev, s.section, s.rev = s.section, 0, map[int64]bool{}
	return ""
}

// ---- lexer ---------------------------------------------------------------------

// lexer reads PDF tokens from b, which starts at offset base in the file.
type lexer struct {
	b    []byte
	i    int
	base int64
}

// val is a parsed value: k is 'i' (integer, n), 'f' (real), 'r' (reference,
// ref), 'n' (name, s), 's' (string), 'd' (dictionary, d and keys in order),
// 'a' (array, a) or 'x' (a keyword, s).
type val struct {
	k    byte
	n    int64
	ref  [2]int64
	s    string
	d    map[string]val
	keys []string
	a    []val
}

// commentWords may not appear in a comment: a comment holding them is how
// one parser is made to see a structure the other does not.
var commentWords = [][]byte{[]byte("xref"), []byte("trailer"), []byte("obj"), []byte("stream"), []byte("EOF")}

// space skips white space and comments; a comment naming a structure is a
// problem.
func (l *lexer) space() string {
	for l.i < len(l.b) {
		switch c := l.b[l.i]; {
		case isSpace(c):
			l.i++
		case c == '%':
			j := l.i
			for j < len(l.b) && l.b[j] != '\n' && l.b[j] != '\r' {
				j++
			}
			for _, w := range commentWords {
				if bytes.Contains(l.b[l.i:j], w) {
					return fmt.Sprintf("a comment at %d names a structure", l.base+int64(l.i))
				}
			}
			l.i = j
		default:
			return ""
		}
	}
	return ""
}

// word reads keyword w, which must end there.
func (l *lexer) word(w string) bool {
	if !bytes.HasPrefix(l.b[l.i:], []byte(w)) {
		return false
	}
	if j := l.i + len(w); j < len(l.b) && !isSpace(l.b[j]) && !isDelim(l.b[j]) {
		return false
	}
	l.i += len(w)
	return true
}

// integer reads an unsigned integer after white space.
func (l *lexer) integer() (int64, bool) {
	if l.space() != "" {
		return 0, false
	}
	j := l.i
	for j < len(l.b) && isDigit(l.b[j]) {
		j++
	}
	if j == l.i || j-l.i > 18 || j < len(l.b) && !isSpace(l.b[j]) && !isDelim(l.b[j]) {
		return 0, false
	}
	n, _ := strconv.ParseInt(string(l.b[l.i:j]), 10, 64)
	l.i = j
	return n, true
}

// value reads one value, nested depth deep.
func (l *lexer) value(depth int) (val, string) {
	if p := l.space(); p != "" {
		return val{}, p
	}
	if l.i >= len(l.b) || depth > 64 {
		return val{}, "unexpected end of a value"
	}
	start := l.i
	bad := func() (val, string) { return val{}, fmt.Sprintf("unreadable value at %d", l.base+int64(start)) }
	switch c := l.b[l.i]; {
	case c == '/':
		j := l.i + 1
		for j < len(l.b) && !isSpace(l.b[j]) && !isDelim(l.b[j]) {
			j++
		}
		v := val{k: 'n', s: string(l.b[l.i+1 : j])}
		l.i = j
		return v, ""
	case c == '<' && l.i+1 < len(l.b) && l.b[l.i+1] == '<':
		l.i += 2
		v := val{k: 'd', d: map[string]val{}}
		for {
			if p := l.space(); p != "" {
				return val{}, p
			}
			if bytes.HasPrefix(l.b[l.i:], []byte(">>")) {
				l.i += 2
				return v, ""
			}
			key, p := l.value(depth + 1)
			if p != "" || key.k != 'n' {
				return bad()
			}
			e, p := l.value(depth + 1)
			if p != "" {
				return val{}, p
			}
			if _, dup := v.d[key.s]; dup {
				return val{}, fmt.Sprintf("a dictionary at %d has /%s twice", l.base+int64(start), key.s)
			}
			v.d[key.s] = e
			v.keys = append(v.keys, key.s)
		}
	case c == '<':
		j := bytes.IndexByte(l.b[l.i:], '>')
		if j < 0 {
			return bad()
		}
		l.i += j + 1
		return val{k: 's'}, ""
	case c == '(':
		n := 0
		for ; l.i < len(l.b); l.i++ {
			switch l.b[l.i] {
			case '\\':
				l.i++
			case '(':
				n++
			case ')':
				if n--; n == 0 {
					l.i++
					return val{k: 's'}, ""
				}
			}
		}
		return bad()
	case c == '[':
		l.i++
		v := val{k: 'a'}
		for {
			if p := l.space(); p != "" {
				return val{}, p
			}
			if l.i < len(l.b) && l.b[l.i] == ']' {
				l.i++
				return v, ""
			}
			e, p := l.value(depth + 1)
			if p != "" {
				return val{}, p
			}
			v.a = append(v.a, e)
		}
	case isDigit(c) || c == '+' || c == '-' || c == '.':
		j := l.i + 1
		for j < len(l.b) && (isDigit(l.b[j]) || l.b[j] == '.') {
			j++
		}
		tok := string(l.b[l.i:j])
		l.i = j
		n, err := strconv.ParseInt(tok, 10, 64)
		if err != nil || c == '+' || c == '-' {
			return val{k: 'f'}, ""
		}
		// N G R is a reference.
		save := l.i
		if g, ok := l.integer(); ok && l.space() == "" && l.word("R") {
			return val{k: 'r', ref: [2]int64{n, g}}, ""
		}
		l.i = save
		return val{k: 'i', n: n}, ""
	default:
		j := l.i
		for j < len(l.b) && !isSpace(l.b[j]) && !isDelim(l.b[j]) {
			j++
		}
		w := string(l.b[l.i:j])
		switch w {
		case "true", "false", "null":
			l.i = j
			return val{k: 'x', s: w}, ""
		}
		return bad()
	}
}

func isDigit(c byte) bool { return c >= '0' && c <= '9' }

func allDigits(b []byte) bool {
	for _, c := range b {
		if !isDigit(c) {
			return false
		}
	}
	return true
}
