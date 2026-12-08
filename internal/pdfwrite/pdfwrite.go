// Package pdfwrite appends incremental updates to PDF files: new or
// redefined objects, a cross-reference section and a trailer pointing back
// at the previous one. The original bytes are never touched. It serves
// signing (internal/sign), the viewer's display copy (internal/appearance)
// and the test fixtures.
package pdfwrite

import (
	"bytes"
	"cmp"
	"compress/zlib"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"maps"
	"slices"
	"strconv"
	"strings"

	"github.com/Refulgo/esign-app/internal/pdfcrypt"
	"github.com/digitorus/pdf"
)

// Update collects the objects of one incremental update.
type Update struct {
	r    io.ReaderAt
	size int64
	rdr  *pdf.Reader
	next uint32 // next free object number
	objs map[pdf.Ptr]string
	free []pdf.Ptr
	// crypt encrypts the update's objects, for an encrypted document.
	crypt *pdfcrypt.Handler
}

// ErrEncrypted is NewUpdate's refusal of encrypted documents (NewUpdateWith
// updates them).
var ErrEncrypted = errors.New("encrypted documents cannot be updated")

// NewUpdate prepares an update to the document (size bytes read from r).
// Encrypted documents are refused (ErrEncrypted): their objects would need
// encrypting.
func NewUpdate(r io.ReaderAt, size int64) (*Update, error) {
	rdr, err := pdf.NewReader(r, size)
	if errors.Is(err, pdf.ErrInvalidPassword) {
		return nil, ErrEncrypted // it needs a password to open
	}
	if err != nil {
		return nil, err
	}
	if rdr.IsEncrypted() {
		return nil, ErrEncrypted
	}
	return newUpdate(r, size, rdr, nil)
}

// NewUpdateWith prepares an update to an encrypted document, read by rdr
// (opened with its password), whose objects h encrypts: strings and
// streams of the objects added or redefined. Objects whose content must
// stay plain (signature dictionaries) are refused when the update is
// written.
func NewUpdateWith(r io.ReaderAt, size int64, rdr *pdf.Reader, h *pdfcrypt.Handler) (*Update, error) {
	if !rdr.IsEncrypted() {
		h = nil
	}
	return newUpdate(r, size, rdr, h)
}

func newUpdate(r io.ReaderAt, size int64, rdr *pdf.Reader, h *pdfcrypt.Handler) (*Update, error) {
	n := rdr.Trailer().Key("Size").Int64()
	if n <= 0 || rdr.Trailer().Key("Root").GetPtr().GetID() == 0 {
		return nil, errors.New("unexpected trailer")
	}
	return &Update{r: r, size: size, rdr: rdr, next: uint32(n), objs: map[pdf.Ptr]string{}, crypt: h}, nil
}

// Reader reads the document as it was before the update.
func (u *Update) Reader() *pdf.Reader { return u.rdr }

// Root is the document catalog's reference.
func (u *Update) Root() pdf.Ptr { return u.rdr.Trailer().Key("Root").GetPtr() }

// Set redefines object ptr with body (the text between "obj" and "endobj").
func (u *Update) Set(ptr pdf.Ptr, body string) { u.objs[ptr] = body }

// Free marks object ptr free (deleted) in the update's cross-reference
// table.
func (u *Update) Free(ptr pdf.Ptr) { u.free = append(u.free, ptr) }

// Add defines a new object and returns its reference.
func (u *Update) Add(body string) pdf.Ptr {
	ptr := pdf.NewPtr(u.next, 0)
	u.next++
	u.objs[ptr] = body
	return ptr
}

// Bytes returns the update to append to the document. Its cross-reference
// section has the same form as the document's last one: a classic table, or
// a cross-reference stream for documents that use them (a table after a
// stream is not valid PDF, though many readers accept it).
func (u *Update) Bytes() ([]byte, error) {
	if len(u.objs) == 0 && len(u.free) == 0 {
		return nil, errors.New("empty update")
	}
	var buf bytes.Buffer
	last := make([]byte, 1)
	if _, err := u.r.ReadAt(last, u.size-1); err != nil || last[0] != '\n' {
		buf.WriteByte('\n')
	}
	var entries []xrefEntry
	for _, p := range slices.SortedFunc(maps.Keys(u.objs), func(a, b pdf.Ptr) int { return cmp.Compare(a.GetID(), b.GetID()) }) {
		body := u.objs[p]
		if u.crypt != nil {
			var err error
			if body, err = u.crypt.EncryptBody(body, int(p.GetID()), int(p.GetGen())); err != nil {
				return nil, fmt.Errorf("object %d: %w", p.GetID(), err)
			}
		}
		entries = append(entries, xrefEntry{p, u.size + int64(buf.Len()), false})
		fmt.Fprintf(&buf, "%d %d obj\n%s\nendobj\n", p.GetID(), p.GetGen(), body)
	}
	for _, p := range u.free {
		entries = append(entries, xrefEntry{p, 0, true})
	}
	xref := u.size + int64(buf.Len())
	trailer := u.trailer()
	if u.streamXref() {
		// The stream lists itself too.
		self := pdf.NewPtr(u.next, 0)
		entries = append(entries, xrefEntry{self, xref, false})
		data, index := xrefStreamData(entries)
		dict := fmt.Sprintf("/Type /XRef /Size %d /W [1 8 2] /Index [%s] %s", u.next+1, index, trailer)
		fmt.Fprintf(&buf, "%d 0 obj\n%s\nendobj\n", self.GetID(), Stream(dict, data))
	} else {
		buf.WriteString("xref\n")
		for _, e := range entries {
			if e.free {
				fmt.Fprintf(&buf, "%d 1\n0000000000 %05d f \n", e.ptr.GetID(), e.ptr.GetGen()+1)
			} else {
				fmt.Fprintf(&buf, "%d 1\n%010d %05d n \n", e.ptr.GetID(), e.offset, e.ptr.GetGen())
			}
		}
		fmt.Fprintf(&buf, "trailer\n<< /Size %d %s >>\n", u.next, trailer)
	}
	fmt.Fprintf(&buf, "startxref\n%d\n%%%%EOF\n", xref)
	return buf.Bytes(), nil
}

type xrefEntry struct {
	ptr    pdf.Ptr
	offset int64
	free   bool
}

// trailer is the trailer entries every update carries besides /Size.
func (u *Update) trailer() string {
	t := u.rdr.Trailer()
	s := fmt.Sprintf("/Root %s /Prev %d", Ref(u.Root()), u.rdr.XrefInformation.StartPos)
	if info := t.Key("Info"); info.Kind() == pdf.Dict && info.GetPtr().GetID() != 0 {
		s += " /Info " + Ref(info.GetPtr())
	}
	if u.crypt != nil {
		if p := t.Key("Encrypt").GetPtr(); p.GetID() != 0 {
			s += " /Encrypt " + Ref(p)
		} else {
			s += " /Encrypt " + u.crypt.Dict()
		}
	}
	if id := t.Key("ID"); id.Kind() == pdf.Array {
		var b strings.Builder
		if serialize(&b, id, t.GetPtr(), 1) == nil {
			s += " /ID " + b.String()
		}
	}
	return s
}

// streamXref reports whether the document's last cross-reference section
// is a stream (it does not start with the "xref" keyword).
func (u *Update) streamXref() bool {
	head := make([]byte, 16)
	n, _ := u.r.ReadAt(head, u.rdr.XrefInformation.StartPos)
	return !bytes.HasPrefix(bytes.TrimLeft(head[:n], " \t\r\n"), []byte("xref"))
}

// xrefStreamData encodes entries as cross-reference stream rows with
// /W [1 8 2], and their /Index.
func xrefStreamData(entries []xrefEntry) ([]byte, string) {
	slices.SortFunc(entries, func(a, b xrefEntry) int { return cmp.Compare(a.ptr.GetID(), b.ptr.GetID()) })
	var data []byte
	index := make([]string, 0, len(entries))
	for _, e := range entries {
		typ, field2, gen := byte(1), uint64(e.offset), uint16(e.ptr.GetGen())
		if e.free {
			typ, field2, gen = 0, 0, gen+1
		}
		data = append(data, typ)
		data = binary.BigEndian.AppendUint64(data, field2)
		data = binary.BigEndian.AppendUint16(data, gen)
		index = append(index, fmt.Sprintf("%d 1", e.ptr.GetID()))
	}
	return data, strings.Join(index, " ")
}

// Concat reads size bytes of r followed by tail: a document with an update
// appended, without copying it.
func Concat(r io.ReaderAt, size int64, tail []byte) io.ReaderAt { return concat{r, size, tail} }

type concat struct {
	f    io.ReaderAt
	size int64
	tail []byte
}

func (c concat) ReadAt(p []byte, off int64) (int, error) {
	n := 0
	if off < c.size {
		want := p[:min(int64(len(p)), c.size-off)]
		m, err := c.f.ReadAt(want, off)
		n += m
		if err != nil && err != io.EOF {
			return n, err
		}
		if m < len(want) {
			return n, io.ErrUnexpectedEOF
		}
		off += int64(m)
	}
	t := off - c.size
	if n < len(p) && t < int64(len(c.tail)) {
		n += copy(p[n:], c.tail[t:])
	}
	if n < len(p) {
		return n, io.EOF
	}
	return n, nil
}

// Stream returns an object body for a stream with dict entries extra (e.g.
// "/Type /XObject /Subtype /Form") and the given data, uncompressed.
func Stream(extra string, data []byte) string {
	return fmt.Sprintf("<< %s /Length %d >>\nstream\n%s\nendstream", extra, len(data), data)
}

// FlateStream is Stream with the data Flate-compressed (appearance paths
// shrink several times).
func FlateStream(extra string, data []byte) string {
	var b bytes.Buffer
	w := zlib.NewWriter(&b)
	w.Write(data) // a bytes.Buffer does not fail
	w.Close()
	return Stream(extra+" /Filter /FlateDecode", b.Bytes())
}

// Ref writes a reference.
func Ref(p pdf.Ptr) string { return fmt.Sprintf("%d %d R", p.GetID(), p.GetGen()) }

// ArrayWith writes array v, read from a document (null for none), with
// items appended. Elements the document holds as references stay
// references.
func ArrayWith(v pdf.Value, items ...string) (string, error) {
	return arrayEdit(v, nil, items...)
}

// arrayEdit writes array v as ArrayWith does, without the elements drop
// (when set) selects.
func arrayEdit(v pdf.Value, drop func(pdf.Value) bool, items ...string) (string, error) {
	var b strings.Builder
	b.WriteByte('[')
	for i := 0; i < v.Len(); i++ {
		if drop != nil && drop(v.Index(i)) {
			continue
		}
		if err := serialize(&b, v.Index(i), v.GetPtr(), 1); err != nil {
			return "", err
		}
		b.WriteByte(' ')
	}
	b.WriteString(strings.Join(items, " "))
	b.WriteByte(']')
	return b.String(), nil
}

// SerializeWith writes dictionary v, read from a document, with some entries
// replaced (or added, when absent); a replacement of "" removes the entry.
// Entries the document holds as references stay references (a child
// resolved to a different object than its parent was referenced). Streams
// cannot be serialized.
func SerializeWith(v pdf.Value, replace map[string]string) (string, error) {
	if v.Kind() != pdf.Dict {
		return "", errors.New("not a dictionary")
	}
	var b strings.Builder
	b.WriteString("<<")
	keys := v.Keys()
	for k := range replace {
		if !slices.Contains(keys, k) {
			keys = append(keys, k)
		}
	}
	slices.Sort(keys)
	for _, k := range keys {
		val, ok := replace[k]
		if ok && val == "" {
			continue
		}
		b.WriteString(" " + Name(k) + " ")
		if ok {
			b.WriteString(val)
			continue
		}
		if err := serialize(&b, v.Key(k), v.GetPtr(), 1); err != nil {
			return "", err
		}
	}
	b.WriteString(" >>")
	return b.String(), nil
}

func serialize(b *strings.Builder, v pdf.Value, parent pdf.Ptr, depth int) error {
	if depth > 0 && v.GetPtr() != parent && v.GetPtr().GetID() != 0 {
		b.WriteString(Ref(v.GetPtr()))
		return nil
	}
	if depth > 32 {
		return errors.New("value nested too deeply")
	}
	switch v.Kind() {
	case pdf.Null:
		b.WriteString("null")
	case pdf.Bool:
		b.WriteString(strconv.FormatBool(v.Bool()))
	case pdf.Integer:
		b.WriteString(strconv.FormatInt(v.Int64(), 10))
	case pdf.Real:
		b.WriteString(strconv.FormatFloat(v.Float64(), 'f', -1, 64))
	case pdf.String:
		b.WriteString("<" + hex.EncodeToString([]byte(v.RawString())) + ">")
	case pdf.Name:
		b.WriteString(Name(v.Name()))
	case pdf.Array:
		b.WriteString("[")
		for i := 0; i < v.Len(); i++ {
			if i > 0 {
				b.WriteByte(' ')
			}
			if err := serialize(b, v.Index(i), v.GetPtr(), depth+1); err != nil {
				return err
			}
		}
		b.WriteString("]")
	case pdf.Dict:
		b.WriteString("<<")
		for _, k := range v.Keys() {
			b.WriteString(" " + Name(k) + " ")
			if err := serialize(b, v.Key(k), v.GetPtr(), depth+1); err != nil {
				return err
			}
		}
		b.WriteString(" >>")
	default:
		return fmt.Errorf("cannot serialize a %v", v.Kind())
	}
	return nil
}

// Name writes a PDF name, escaping characters outside the regular set.
func Name(s string) string {
	var b strings.Builder
	b.WriteByte('/')
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c < '!' || c > '~' || strings.IndexByte("#()<>[]{}/%", c) >= 0 {
			fmt.Fprintf(&b, "#%02X", c)
		} else {
			b.WriteByte(c)
		}
	}
	return b.String()
}

// Text writes a text string (UTF-16BE with a byte order mark when needed).
func Text(s string) string {
	ascii := true
	for _, r := range s {
		if r > 0x7e {
			ascii = false
		}
	}
	if ascii {
		return "<" + hex.EncodeToString([]byte(s)) + ">"
	}
	var b bytes.Buffer
	b.Write([]byte{0xfe, 0xff})
	for _, r := range s {
		if r > 0xffff {
			r = '?'
		}
		b.Write([]byte{byte(r >> 8), byte(r)})
	}
	return "<" + hex.EncodeToString(b.Bytes()) + ">"
}

// Indirect reports whether child is stored as its own object, not inside
// parent.
func Indirect(child, parent pdf.Value) bool {
	return child.GetPtr().GetID() != 0 && child.GetPtr() != parent.GetPtr()
}

// SetWith redefines object v (a dictionary) with some entries replaced.
func (u *Update) SetWith(v pdf.Value, repl map[string]string) error {
	body, err := SerializeWith(v, repl)
	if err != nil {
		return err
	}
	u.Set(v.GetPtr(), body)
	return nil
}

// AppendTo appends items to the array under key in holder. An array stored
// as its own object is redefined in place ("" returned); otherwise the new
// array is returned for the caller to put under key.
func (u *Update) AppendTo(holder pdf.Value, key string, items ...string) (string, error) {
	return u.EditArray(holder, key, nil, items...)
}

// EditArray is AppendTo, also leaving out the elements drop (when set)
// selects.
func (u *Update) EditArray(holder pdf.Value, key string, drop func(pdf.Value) bool, items ...string) (string, error) {
	arr := holder.Key(key)
	s, err := arrayEdit(arr, drop, items...)
	if err != nil {
		return "", err
	}
	if Indirect(arr, holder) {
		u.Set(arr.GetPtr(), s)
		return "", nil
	}
	return s, nil
}

// EditAnnots rewrites page's /Annots, wherever it is stored, without the
// annotations drop (when set) selects and with refs appended.
func (u *Update) EditAnnots(page pdf.Value, drop func(pdf.Value) bool, refs ...string) error {
	arr, err := u.EditArray(page, "Annots", drop, refs...)
	if err != nil || arr == "" {
		return err
	}
	return u.SetWith(page, map[string]string{"Annots": arr})
}

// DictWith replaces entries of the dictionary under key in parent. A
// dictionary stored as its own object is redefined in place ("" returned);
// otherwise it returns what parent's key should hold: the dictionary
// written inline, or a reference to a new object when parent had none.
func (u *Update) DictWith(parent pdf.Value, key string, repl map[string]string) (string, error) {
	child := parent.Key(key)
	switch {
	case child.Kind() != pdf.Dict:
		var b strings.Builder
		b.WriteString("<<")
		for _, k := range slices.Sorted(maps.Keys(repl)) {
			if repl[k] != "" {
				b.WriteString(" " + Name(k) + " " + repl[k])
			}
		}
		b.WriteString(" >>")
		return Ref(u.Add(b.String())), nil
	case Indirect(child, parent):
		return "", u.SetWith(child, repl)
	}
	return SerializeWith(child, repl)
}

// SetIn replaces entries of the dictionary under key in parent (an
// indirect object), wherever that dictionary is stored (see DictWith).
func (u *Update) SetIn(parent pdf.Value, key string, repl map[string]string) error {
	s, err := u.DictWith(parent, key, repl)
	if err != nil || s == "" {
		return err
	}
	return u.SetWith(parent, map[string]string{key: s})
}

// Nums writes numbers separated by spaces, without exponents.
func Nums(v []float64) string {
	s := make([]string, len(v))
	for i, f := range v {
		s[i] = strconv.FormatFloat(f, 'f', -1, 64)
	}
	return strings.Join(s, " ")
}
