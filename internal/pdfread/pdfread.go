// Package pdfread opens documents for every package that reads them, with
// the passwords the user gave for the documents open in the app: a
// document with an open password reads like any other once unlocked. The
// passwords are kept in memory only, per holder (an open document), and
// dropped when it closes. A password is kept for one document's protection
// (its /Encrypt dictionary's password entries, which copies keeping that
// protection share): another document with the same password still asks for
// it.
package pdfread

import (
	"errors"
	"io"
	"slices"
	"sync"

	"github.com/Refulgo/esign-app/internal/pdfcrypt"
	"github.com/Refulgo/esign-app/internal/pdfwrite"
	"github.com/digitorus/pdf"
)

// ErrLocked says the document needs its password, which the user has not
// given.
var ErrLocked = errors.New("the document is protected with a password")

// kept is a password and the protection it was given for.
type kept struct{ pw, protection string }

var keyring struct {
	sync.Mutex
	byHolder map[string][]kept // holder → passwords, the latest first
	// worked are passwords that opened a document, the latest first: tried
	// first, as most documents read are the ones just opened.
	worked []string
	// handlers caches each encrypted document's handler (by its /Encrypt
	// dictionary and /ID) for the passwords kept now; Keep and Drop clear
	// it. Finding one runs the password hashing for every candidate.
	handlers map[string]*pdfcrypt.Handler
	// gen counts changes to the passwords kept: a handler found with
	// passwords read before a change is not cached.
	gen int
}

// candidates are the passwords to try opening a document with, those that
// worked first, each once: which of them it may be opened with is known
// only once it is parsed (allowed).
func candidates() []string {
	keyring.Lock()
	defer keyring.Unlock()
	var all []string
	for _, ks := range keyring.byHolder {
		for _, k := range ks {
			if !slices.Contains(all, k.pw) {
				all = append(all, k.pw)
			}
		}
	}
	out := make([]string, 0, len(all))
	for _, pw := range keyring.worked {
		if slices.Contains(all, pw) {
			out = append(out, pw)
		}
	}
	for _, pw := range all {
		if !slices.Contains(out, pw) {
			out = append(out, pw)
		}
	}
	return out
}

// allowed are the passwords kept for a protection, each once.
func allowed(protection string) []string {
	keyring.Lock()
	defer keyring.Unlock()
	var out []string
	for _, ks := range keyring.byHolder {
		for _, k := range ks {
			if k.protection == protection && !slices.Contains(out, k.pw) {
				out = append(out, k.pw)
			}
		}
	}
	return out
}

// PasswordsFor are the passwords kept for a document open (with Reader or
// Open), for readers other than digitorus/pdf (CoreGraphics, PDFKit) to
// unlock it with; nil when it is not encrypted.
func PasswordsFor(rdr *pdf.Reader) []string {
	if !rdr.IsEncrypted() {
		return nil
	}
	return allowed(protectionOf(rdr))
}

// Keep keeps for holder (a document id), until Drop, those of passwords
// that open the document (size bytes of r) or unlock its permissions, and
// the passwords kept already for its protection, so that a copy keeping it
// (made by the app from a document unlocked) still opens when that document
// closes.
func Keep(holder string, r io.ReaderAt, size int64, passwords ...string) {
	if len(passwords) == 0 && len(candidates()) == 0 {
		return // nothing to keep (most documents opened): not even parsed
	}
	rdr, err := newReader(r, size, passwords)
	if errors.Is(err, pdf.ErrInvalidPassword) {
		rdr, err = Reader(r, size) // only a copy's passwords may open it
	}
	if err != nil || !rdr.IsEncrypted() {
		return
	}
	protection := protectionOf(rdr)
	var ok []string
	for _, pw := range passwords {
		if pw == "" || slices.Contains(ok, pw) {
			continue
		}
		if _, err := pdfcrypt.Open(rdr, pw); err == nil {
			ok = append(ok, pw)
		}
	}
	keep(holder, protection, append(ok, allowed(protection)...)...)
}

func keep(holder, protection string, passwords ...string) {
	keyring.Lock()
	defer keyring.Unlock()
	if keyring.byHolder == nil {
		keyring.byHolder = map[string][]kept{}
	}
	for _, pw := range slices.Backward(passwords) {
		k := kept{pw, protection}
		ks := slices.DeleteFunc(keyring.byHolder[holder], func(e kept) bool { return e == k })
		keyring.byHolder[holder] = append([]kept{k}, ks...)
	}
	keyring.handlers = nil
	keyring.gen++
}

// Drop forgets the passwords kept for holder.
func Drop(holder string) {
	keyring.Lock()
	defer keyring.Unlock()
	if len(keyring.byHolder[holder]) == 0 {
		return // kept nothing (most documents): the cache stays
	}
	delete(keyring.byHolder, holder)
	keyring.handlers = nil
	keyring.gen++
	keyring.worked = slices.DeleteFunc(keyring.worked, func(p string) bool {
		for _, ks := range keyring.byHolder {
			if slices.ContainsFunc(ks, func(k kept) bool { return k.pw == p }) {
				return false
			}
		}
		return true
	})
}

// Reader opens a document as pdf.NewReader does, with the passwords kept
// for its protection.
func Reader(r io.ReaderAt, size int64) (*pdf.Reader, error) {
	return reader(r, size, candidates())
}

// Open opens a document with the passwords kept for its protection, and
// returns its encryption (nil when it has none), unlocked with the password
// that gives the most rights. ErrLocked when it needs a password none of
// them is.
func Open(r io.ReaderAt, size int64) (*pdf.Reader, *pdfcrypt.Handler, error) {
	rdr, err := Reader(r, size)
	if err != nil {
		return nil, nil, err
	}
	h, err := Crypt(rdr)
	if err != nil {
		return nil, nil, err
	}
	return rdr, h, nil
}

// reader opens r with the first of pws that opens it and was kept for its
// protection: a password kept for another document opens it only when it
// is a copy of that document's protection.
func reader(r io.ReaderAt, size int64, pws []string) (*pdf.Reader, error) {
	for {
		used := ""
		i := 0
		rdr, err := pdf.NewReaderEncrypted(r, size, func() string {
			used = ""
			if i < len(pws) {
				used = pws[i]
				i++
			}
			return used
		})
		if errors.Is(err, pdf.ErrInvalidPassword) {
			return nil, ErrLocked
		}
		if err != nil || used == "" || slices.Contains(allowed(protectionOf(rdr)), used) {
			return rdr, err
		}
		// Another document's password: those not tried yet are.
		pws = pws[i:]
	}
}

// NeedsPassword says whether a document opens only with a password (an
// open password), whatever passwords are kept.
func NeedsPassword(r io.ReaderAt, size int64) bool {
	_, err := newReader(r, size, nil)
	return errors.Is(err, pdf.ErrInvalidPassword)
}

// Update prepares an incremental update to a document, encrypted or not,
// opened with the passwords kept (its added and redefined objects are
// encrypted as the document is), and returns the document's encryption
// (nil for none).
func Update(r io.ReaderAt, size int64) (*pdfwrite.Update, *pdfcrypt.Handler, error) {
	rdr, h, err := Open(r, size)
	if err != nil {
		return nil, nil, err
	}
	u, err := pdfwrite.NewUpdateWith(r, size, rdr, h)
	return u, h, err
}

// Unlock opens a document with password and keeps it for holder when it
// opens the document (as its open or its permissions password).
// pdfcrypt.ErrPassword when it is neither.
func Unlock(r io.ReaderAt, size int64, holder, password string) (*pdfcrypt.Handler, error) {
	rdr, err := newReader(r, size, []string{password})
	if errors.Is(err, pdf.ErrInvalidPassword) {
		return nil, pdfcrypt.ErrPassword
	}
	if err != nil {
		return nil, err
	}
	if !rdr.IsEncrypted() {
		return nil, pdfcrypt.ErrNotEncrypted
	}
	h, err := pdfcrypt.Open(rdr, password)
	if err != nil {
		return nil, err
	}
	keep(holder, protectionOf(rdr), password)
	return h, nil
}

// Crypt is the encryption of a document open (with Reader or Open),
// unlocked with the password kept for its protection that gives the most
// rights; nil when it is not encrypted.
func Crypt(rdr *pdf.Reader) (*pdfcrypt.Handler, error) {
	if !rdr.IsEncrypted() {
		return nil, nil
	}
	fp := fingerprint(rdr)
	keyring.Lock()
	h, ok := keyring.handlers[fp]
	gen := keyring.gen
	keyring.Unlock()
	if ok {
		return h, nil
	}
	// The password that unlocks the most: the permissions password, else
	// the open password, else none.
	var best *pdfcrypt.Handler
	bestPw := ""
	for _, pw := range append(allowed(protectionOf(rdr)), "") {
		h, err := pdfcrypt.Open(rdr, pw)
		if errors.Is(err, pdfcrypt.ErrPassword) {
			continue
		}
		if err != nil {
			return nil, err
		}
		if best == nil || h.Owner && !best.Owner {
			best, bestPw = h, pw
		}
		if h.Owner {
			break
		}
	}
	if best == nil {
		return nil, ErrLocked
	}
	keyring.Lock()
	defer keyring.Unlock()
	if keyring.gen != gen {
		// The passwords changed while these were tried (the permissions
		// password given meanwhile): not cached, so the next call finds the
		// handler they give now.
		return best, nil
	}
	if keyring.handlers == nil {
		keyring.handlers = map[string]*pdfcrypt.Handler{}
	}
	keyring.handlers[fp] = best
	if bestPw != "" {
		keyring.worked = append([]string{bestPw}, slices.DeleteFunc(keyring.worked, func(p string) bool { return p == bestPw })...)
	}
	return best, nil
}

// protectionOf identifies a document's protection: its /Encrypt
// dictionary's password entries and permissions, salted for each document
// protected, and kept by the copies made with the same protection.
func protectionOf(rdr *pdf.Reader) string {
	e := rdr.Trailer().Key("Encrypt")
	return e.Key("O").RawString() + "\x00" + e.Key("U").RawString() + "\x00" + e.Key("P").String()
}

// fingerprint identifies a document's encryption: its protection and the
// /ID its key may depend on.
func fingerprint(rdr *pdf.Reader) string {
	return rdr.Trailer().Key("ID").Index(0).RawString() + "\x00" + protectionOf(rdr)
}

// newReader opens r trying each password after the empty one.
func newReader(r io.ReaderAt, size int64, pws []string) (*pdf.Reader, error) {
	i := 0
	return pdf.NewReaderEncrypted(r, size, func() string {
		for i < len(pws) {
			pw := pws[i]
			i++
			if pw != "" {
				return pw
			}
		}
		return ""
	})
}
