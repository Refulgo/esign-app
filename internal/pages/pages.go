// Package pages rearranges documents: it organizes the pages of one
// (reorder, rotate, delete, duplicate), merges several, and splits one into
// parts. Each writes a new document from scratch (Assemble). Signed
// documents are refused: any of these would invalidate their signatures.
package pages

import (
	"errors"
	"fmt"
	"io"
	"strconv"
	"strings"

	"github.com/Refulgo/esign-app/internal/pdfcrypt"
	"github.com/Refulgo/esign-app/internal/pdfread"
	"github.com/Refulgo/esign-app/internal/pdfsig"
	"github.com/Refulgo/esign-app/internal/xfa"
	"github.com/digitorus/pdf"
)

// Refusal is a reason a document cannot be changed, for the user.
type Refusal struct{ Reason string }

func (r *Refusal) Error() string { return r.Reason }

var (
	ErrSigned    = &Refusal{"Signed documents can't be changed: it would invalidate their signatures."}
	ErrEncrypted = &Refusal{"This document's encryption isn't supported for changes: it can be read and its signatures verified, but not changed here."}
	// ErrPermissions refuses a document whose permissions do not allow
	// changing its pages, opened without its permissions password.
	ErrPermissions = &Refusal{"The document's permissions don't allow changing its pages. Enter its permissions password to change them."}
	// ErrNoModify refuses recognizing text in a document whose permissions
	// do not allow changing it.
	ErrNoModify = &Refusal{"The document's permissions don't allow changing it. Enter its permissions password to recognize its text."}
	// ErrLocked refuses a document the user has not given the password of.
	ErrLocked = &Refusal{"The document is protected with a password."}
	ErrXFA    = &Refusal{"The pages of an XFA form can't be changed: the form draws them."}
	// ErrProtectedSource refuses pages of a protected document in a
	// document that would not keep its protection.
	ErrProtectedSource = &Refusal{"Pages of a password-protected document can only be added to a document with the same protection. Remove its protection first (File › Protect with Password…)."}
)

// Check says why the document (size bytes read from r) cannot be changed
// by page tools or text recognition, or nil.
func Check(r io.ReaderAt, size int64) error {
	rdr, _, err := Open(r, size)
	if err != nil {
		return err
	}
	return CheckWith(rdr, r, size)
}

// Open opens a document with the passwords the user gave (pdfread.Open),
// its encryption as refusals: ErrLocked without its password,
// ErrEncrypted when its encryption cannot be kept.
func Open(r io.ReaderAt, size int64) (*pdf.Reader, *pdfcrypt.Handler, error) {
	rdr, h, err := pdfread.Open(r, size)
	if err != nil {
		return nil, nil, refusal(err)
	}
	return rdr, h, nil
}

// CheckWith is Check on an open reader.
func CheckWith(rdr *pdf.Reader, r io.ReaderAt, size int64) error {
	return CheckFields(rdr, pdfsig.ReadWith(rdr, r, size))
}

// CheckFields is CheckWith with the document's fields already read.
func CheckFields(rdr *pdf.Reader, fields []pdfsig.Field) error {
	if err := CheckRewrite(rdr, fields); err != nil {
		return err
	}
	return checkAssemble(rdr)
}

// checkAssemble says why the document's permissions do not allow writing
// it anew, or nil.
func checkAssemble(rdr *pdf.Reader) error {
	h, err := pdfread.Crypt(rdr)
	if err != nil {
		return refusal(err)
	}
	if !h.Allowed().Assemble {
		return ErrPermissions
	}
	return nil
}

// CheckRewrite says why a document cannot be written anew (signed, or a
// dynamic XFA form), whatever its permissions.
func CheckRewrite(rdr *pdf.Reader, fields []pdfsig.Field) error {
	if signed, _ := pdfsig.Summary(fields); signed > 0 {
		return ErrSigned
	}
	return checkXFA(rdr)
}

// checkXFA refuses a dynamic XFA form: the form draws its pages.
func checkXFA(rdr *pdf.Reader) error {
	if xfa.DetectDynamic(rdr) != nil {
		return ErrXFA
	}
	return nil
}

// CheckModify says why text may not be added to the document's pages:
// its permissions, when opened without its permissions password.
func CheckModify(rdr *pdf.Reader) error {
	h, err := pdfread.Crypt(rdr)
	if err != nil {
		return refusal(err)
	}
	if !h.Allowed().Modify {
		return ErrNoModify
	}
	return nil
}

// CheckRecognize says why text recognition may not add text to the
// document: CheckRewrite, then CheckModify.
func CheckRecognize(rdr *pdf.Reader, fields []pdfsig.Field) error {
	if err := CheckRewrite(rdr, fields); err != nil {
		return err
	}
	return CheckModify(rdr)
}

// refusal turns the errors of reading an encrypted document into
// refusals for the user; others are returned as they are.
func refusal(err error) error {
	switch {
	case errors.Is(err, pdfread.ErrLocked):
		return ErrLocked
	case errors.Is(err, pdfcrypt.ErrUnsupported):
		return ErrEncrypted
	}
	return err
}

// Organize writes the pages of srcs listed in pages, in order: srcs[0] is
// the document organized, the others documents whose pages were inserted.
func Organize(srcs []Source, pages []PageRef) ([]byte, error) {
	docs, err := openSources(srcs, true)
	if err != nil {
		return nil, err
	}
	return assemble(docs, pages)
}

// Merge writes every page of srcs, one document after the other.
func Merge(srcs []Source) ([]byte, error) {
	if len(srcs) < 2 {
		return nil, errors.New("choose at least two documents")
	}
	docs, err := openSources(srcs, true)
	if err != nil {
		return nil, err
	}
	var pages []PageRef
	for i, d := range docs {
		for p := range d.pages {
			pages = append(pages, PageRef{Src: i, Page: p})
		}
	}
	return assemble(docs, pages)
}

// Split writes a document per range of src's pages (from 1, inclusive).
func Split(src Source, ranges []Range) ([][]byte, error) {
	docs, err := openSources([]Source{src}, true)
	if err != nil {
		return nil, err
	}
	if err := ValidRanges(ranges, len(docs[0].pages)); err != nil {
		return nil, err
	}
	var out [][]byte
	for _, rg := range ranges {
		var pages []PageRef
		for p := rg.From; p <= rg.To; p++ {
			pages = append(pages, PageRef{Page: p - 1})
		}
		doc, err := assemble(docs, pages)
		if err != nil {
			return nil, err
		}
		out = append(out, doc)
	}
	return out, nil
}

// Range is pages From to To, counted from 1.
type Range struct {
	From int `json:"from"`
	To   int `json:"to"`
}

// ValidRanges checks ranges against a document of n pages.
func ValidRanges(ranges []Range, n int) error {
	if len(ranges) == 0 {
		return &Refusal{"Give at least one range of pages."}
	}
	for _, r := range ranges {
		if r.From < 1 || r.To < r.From || r.To > n {
			return &Refusal{fmt.Sprintf("Pages %d–%d are not in the document (it has %d).", r.From, r.To, n)}
		}
	}
	return nil
}

// ParseRanges reads ranges written as "1-3, 5, 7-9" (a part per
// comma) for a document of n pages; "8-" runs to the last page.
func ParseRanges(s string, n int) ([]Range, error) {
	var out []Range
	for _, part := range strings.Split(s, ",") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		from, to, isRange := strings.Cut(part, "-")
		a, err := strconv.Atoi(strings.TrimSpace(from))
		if err != nil {
			return nil, &Refusal{fmt.Sprintf("%q is not a page or a range of pages.", part)}
		}
		b := a
		if isRange {
			if t := strings.TrimSpace(to); t == "" {
				b = n
			} else if b, err = strconv.Atoi(t); err != nil {
				return nil, &Refusal{fmt.Sprintf("%q is not a page or a range of pages.", part)}
			}
		}
		out = append(out, Range{a, b})
	}
	if err := ValidRanges(out, n); err != nil {
		return nil, err
	}
	return out, nil
}
