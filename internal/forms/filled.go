package forms

import (
	"fmt"
	"io"

	"github.com/Refulgo/esign-app/internal/pdfread"
	"github.com/digitorus/pdf"
)

// Filled lists the fully qualified names of the document's fields that
// hold a value (/V, inherited, or a button widget's on state), whatever
// their kind, those List leaves out included (multiple-choice lists, push
// buttons): what a signature locks for the next signers. Signature fields
// are left out.
func Filled(r io.ReaderAt, size int64) (out []string, err error) {
	defer func() {
		if v := recover(); v != nil { // the PDF reader panics on some input
			err = fmt.Errorf("could not read the form fields: %v", v)
		}
	}()
	rdr, err := pdfread.Reader(r, size)
	if err != nil {
		return nil, err
	}
	w := walker{visited: map[pdf.Ptr]bool{}, each: func(f, _ pdf.Value, name string, in inherited) {
		if in.ft != "Sig" && name != "" && (holds(in.v) || in.ft == "Btn" && in.v.IsNull() && buttonOn(f)) {
			out = append(out, name)
		}
	}}
	w.walk(rdr.Trailer().Key("Root").Key("AcroForm").Key("Fields"), "", inherited{}, 0)
	return out, nil
}

// EachTerminal calls fn for every terminal field of the document's
// AcroForm (signature fields included), as Filled and List walk them:
// the field, the array holding it, its fully qualified name, and its
// inherited /FT and /Ff.
func EachTerminal(rdr *pdf.Reader, fn func(f, kids pdf.Value, name, ft string, ff int64)) {
	w := walker{visited: map[pdf.Ptr]bool{}, each: func(f, kids pdf.Value, name string, in inherited) {
		fn(f, kids, name, in.ft, in.ff)
	}}
	w.walk(rdr.Trailer().Key("Root").Key("AcroForm").Key("Fields"), "", inherited{}, 0)
}

// holds reports whether a field value is set: not absent, empty or Off.
func holds(v pdf.Value) bool {
	switch v.Kind() {
	case pdf.Null:
		return false
	case pdf.Name:
		return v.Name() != "Off"
	case pdf.String:
		return v.RawString() != ""
	case pdf.Array:
		return v.Len() > 0
	}
	return true
}

// buttonOn reports whether a button without a value shows one of its
// widgets on (/AS), as List reads it.
func buttonOn(f pdf.Value) bool {
	widgets := []pdf.Value{f}
	for kids, i := f.Key("Kids"), 0; i < kids.Len(); i++ {
		widgets = append(widgets, kids.Index(i))
	}
	for _, w := range widgets {
		if as := w.Key("AS"); as.Kind() == pdf.Name && as.Name() != "Off" {
			return true
		}
	}
	return false
}
