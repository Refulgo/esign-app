package pdfwrite

import (
	"bytes"
	"fmt"

	"github.com/Refulgo/esign-app/internal/pdfcrypt"
)

// Document writes a new PDF from scratch (not an update of one), with a
// classic cross-reference table. Objects are numbered from 1 as they are
// added or reserved.
type Document struct {
	objs []string
}

// Reserve allocates the next object number, for a body Set later (a page
// tree that lists pages written after it).
func (d *Document) Reserve() int {
	d.objs = append(d.objs, "null")
	return len(d.objs)
}

// Set gives object n its body.
func (d *Document) Set(n int, body string) { d.objs[n-1] = body }

// Add adds an object and returns its number.
func (d *Document) Add(body string) int {
	n := d.Reserve()
	d.Set(n, body)
	return n
}

// ObjRef is a reference to object n of a Document.
func ObjRef(n int) string { return fmt.Sprintf("%d 0 R", n) }

// Bytes serializes the document, with object root as its catalog and
// trailer the trailer's other entries (may be empty).
func (d *Document) Bytes(root int, trailer string) []byte {
	b, _ := d.bytes(root, trailer, nil) // nothing fails unencrypted
	return b
}

// Encrypted is Bytes with every object's strings and streams encrypted by
// h, and h's /Encrypt dictionary added. trailer must carry the /ID (for
// h of revision 2–4, the one starting with h.ID0()).
func (d *Document) Encrypted(root int, trailer string, h *pdfcrypt.Handler) ([]byte, error) {
	return d.bytes(root, trailer, h)
}

func (d *Document) bytes(root int, trailer string, h *pdfcrypt.Handler) ([]byte, error) {
	n := len(d.objs)
	if h != nil {
		n++ // the /Encrypt dictionary, last
		trailer += fmt.Sprintf(" /Encrypt %d 0 R", n)
	}
	var buf bytes.Buffer
	buf.WriteString("%PDF-1.7\n%\xe2\xe3\xcf\xd3\n")
	offsets := make([]int, n)
	for i := range n {
		var body string
		switch {
		case i == len(d.objs):
			body = h.Dict() // written plain
		case h != nil:
			var err error
			if body, err = h.EncryptBody(d.objs[i], i+1, 0); err != nil {
				return nil, fmt.Errorf("object %d: %w", i+1, err)
			}
		default:
			body = d.objs[i]
		}
		offsets[i] = buf.Len()
		fmt.Fprintf(&buf, "%d 0 obj\n%s\nendobj\n", i+1, body)
	}
	xref := buf.Len()
	fmt.Fprintf(&buf, "xref\n0 %d\n0000000000 65535 f \n", n+1)
	for _, off := range offsets {
		fmt.Fprintf(&buf, "%010d 00000 n \n", off)
	}
	fmt.Fprintf(&buf, "trailer\n<< /Size %d /Root %s%s >>\nstartxref\n%d\n%%%%EOF\n", n+1, ObjRef(root), trailer, xref)
	return buf.Bytes(), nil
}
