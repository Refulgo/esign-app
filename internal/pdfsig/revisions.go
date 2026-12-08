package pdfsig

import (
	"bytes"
	"crypto/x509"
	"fmt"
	"io"
	"slices"

	"github.com/Refulgo/esign-app/internal/pdfread"
	"github.com/digitorus/pdf"
)

// Revisions returns where the document's revisions end, in order: offsets
// just past each "%%EOF" (and its line end) where the file up to that point
// reads as a document, then the file size. Only ends after from are kept,
// which also skips the first-page section of linearized files when from is a
// signature's signed range.
func Revisions(r io.ReaderAt, size, from int64) []int64 {
	var ends []int64
	const chunk = 1 << 20
	marker := []byte("%%EOF")
	buf := make([]byte, chunk+len(marker))
	c := make([]byte, 1)
	for off := int64(0); off < size; off += chunk {
		n, _ := r.ReadAt(buf, off)
		b := buf[:n]
		for i := 0; ; {
			k := bytes.Index(b[i:], marker)
			if k < 0 || i+k >= chunk && off+chunk < size {
				break // a marker starting in the overlap is found in the next chunk
			}
			end := off + int64(i+k+len(marker))
			for end < size {
				if _, err := r.ReadAt(c, end); err != nil || (c[0] != '\r' && c[0] != '\n') {
					break
				}
				end++
			}
			ends = append(ends, end)
			i += k + len(marker)
		}
	}
	var out []int64
	for _, e := range ends {
		if e <= from+2 || e > size {
			continue
		}
		if e < size {
			if _, err := pdfread.Reader(io.NewSectionReader(r, 0, e), e); err != nil {
				continue
			}
		}
		out = append(out, e)
	}
	if size > from+2 && (len(out) == 0 || out[len(out)-1] != size) {
		// Trailing bytes after the last marker belong to the last revision.
		if len(out) > 0 && onlyWhitespaceAfter(r, out[len(out)-1], size) {
			out[len(out)-1] = size
		} else {
			out = append(out, size)
		}
	}
	return out
}

// DSS is the document security store (ISO 32000-2 12.8.4.3): validation
// data added after signing.
type DSS struct {
	OCSPs [][]byte
	CRLs  [][]byte
	Certs []*x509.Certificate
	// VRI lists the keys of the per-signature entries (uppercase hex SHA-1
	// of the signature's /Contents).
	VRI []string
}

// maxDSSItem bounds one OCSP response, CRL or certificate read from the DSS.
const maxDSSItem = 32 << 20

// ReadDSS reads the document's DSS; a document without one gives an empty DSS.
func ReadDSS(rdr *pdf.Reader) DSS {
	var d DSS
	dss := rdr.Trailer().Key("Root").Key("DSS")
	if dss.Kind() != pdf.Dict {
		return d
	}
	d.OCSPs = streams(dss.Key("OCSPs"))
	d.CRLs = streams(dss.Key("CRLs"))
	for _, b := range streams(dss.Key("Certs")) {
		if c, err := x509.ParseCertificate(b); err == nil {
			d.Certs = append(d.Certs, c)
		}
	}
	d.VRI = dss.Key("VRI").Keys()
	return d
}

func streams(arr pdf.Value) [][]byte {
	var out [][]byte
	for i := 0; i < arr.Len(); i++ {
		s := arr.Index(i)
		if s.Kind() != pdf.Stream {
			continue
		}
		rc := s.Reader()
		b, err := io.ReadAll(io.LimitReader(rc, maxDSSItem+1))
		rc.Close()
		if err == nil && len(b) > 0 && len(b) <= maxDSSItem {
			out = append(out, b)
		}
	}
	return out
}

// LaterRevision is the index in ends (Revisions) of the first revision
// written after a signature whose signed range ends at signedEnd (allowing
// for the end-of-line after %%EOF), or len(ends) when there is none. The
// signature's own revision is the one before it.
func LaterRevision(ends []int64, signedEnd int64) int {
	i := slices.IndexFunc(ends, func(e int64) bool { return e > signedEnd+2 })
	if i < 0 {
		return len(ends)
	}
	return i
}

// Revision is one revision of the file: its first End bytes.
type Revision struct {
	// Number counts the file's revisions from 1 (the original document),
	// as changes.Change.Revision does.
	Number int   `json:"number"`
	End    int64 `json:"end"`
	// Signature is the field whose signature this revision added; empty
	// for an unsigned update.
	Signature string `json:"signature,omitempty"`
	// Label names the revision for people: "Rev. 2" for a signed one (as
	// signatures are numbered, Field.Revision), "Original", "Update after
	// Rev. 1" ("Update 2 after Rev. 1" when there are several), or "Update
	// 2" before any signature.
	Label string `json:"label"`
}

// History lists the file's revisions (size bytes of r), with the
// signatures among fields that made them.
func History(r io.ReaderAt, size int64, fields []Field) []Revision {
	ends := Revisions(r, size, 0)
	revs := make([]Revision, len(ends))
	sigRev := make([]int, len(ends)) // the signature's Field.Revision, 0 for none
	for i, e := range ends {
		revs[i] = Revision{Number: i + 1, End: e}
	}
	for _, f := range fields {
		if f.Signed && f.End > 0 {
			i := max(LaterRevision(ends, f.End)-1, 0)
			revs[i].Signature, sigRev[i] = f.Name, f.Revision
		}
	}
	// Unsigned updates are numbered within the run after each signature;
	// a run of one needs no number.
	lastSig, run := 0, 0
	for i := range revs {
		switch {
		case sigRev[i] > 0:
			revs[i].Label = fmt.Sprintf("Rev. %d", sigRev[i])
			lastSig, run = sigRev[i], 0
		case i == 0:
			revs[i].Label = "Original"
		default:
			run++
			lone := run == 1 && (i+1 == len(revs) || sigRev[i+1] > 0)
			switch {
			case lastSig == 0:
				revs[i].Label = fmt.Sprintf("Update %d", run)
			case lone:
				revs[i].Label = fmt.Sprintf("Update after Rev. %d", lastSig)
			default:
				revs[i].Label = fmt.Sprintf("Update %d after Rev. %d", run, lastSig)
			}
		}
	}
	return revs
}
