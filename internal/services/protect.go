package services

import (
	"bytes"
	"errors"

	"github.com/Refulgo/esign-app/internal/fsutil"
	"github.com/Refulgo/esign-app/internal/pages"
	"github.com/Refulgo/esign-app/internal/pdfcrypt"
	"github.com/Refulgo/esign-app/internal/pdfread"
	"github.com/digitorus/pdf"
)

// UnlockResult says whether a password opened a document, and whether it
// was its permissions password (or the document restricts nothing).
type UnlockResult struct {
	OK    bool `json:"ok"`
	Owner bool `json:"owner"`
}

// Unlock gives the password of an encrypted document: its open password,
// to read it, or its permissions password, to do what its permissions
// restrict. The password is kept in memory while the document is open.
func (s *DocumentService) Unlock(id, password string) (UnlockResult, error) {
	f, err := s.Docs.Current(id)
	if err != nil {
		return UnlockResult{}, err
	}
	defer f.Close()
	h, err := pdfread.Unlock(f, f.Size, id, password)
	if errors.Is(err, pdfcrypt.ErrPassword) {
		return UnlockResult{}, nil
	}
	if err != nil {
		return UnlockResult{}, err
	}
	s.changed(id) // read again: its fields, refusals and permissions
	return UnlockResult{OK: true, Owner: h.Owner}, nil
}

// ProtectRequest protects a copy of DocID (written to OutPath) with
// AES-256: OpenPassword ("" for none) to open it, and PermissionsPassword
// ("" for no restriction) to lift Perms, what it allows without it. With
// Remove the copy has no protection.
type ProtectRequest struct {
	DocID               string         `json:"docId"`
	OutPath             string         `json:"outPath"`
	OpenPassword        string         `json:"openPassword"`
	PermissionsPassword string         `json:"permissionsPassword"`
	Perms               pdfcrypt.Perms `json:"perms"`
	Remove              bool           `json:"remove"`
}

var (
	errNoPassword    = &pages.Refusal{Reason: "Give a password to open the document, or one to restrict what readers may do."}
	errSamePasswords = &pages.Refusal{Reason: "The permissions password must differ from the password to open the document."}
	errNotOwner      = &pages.Refusal{Reason: "Enter the document's permissions password to change its protection."}
	errNotProtected  = &pages.Refusal{Reason: "The document is not protected."}
)

// ChooseProtectOutput asks where to save the protected copy (or, with
// remove, the copy without protection), next to the document as
// "<name>.protected.pdf" by default. "" means cancelled.
func (s *DocumentService) ChooseProtectOutput(docID string, remove bool) (string, error) {
	what, title := "protected", "Save Protected Copy"
	if remove {
		what, title = "unprotected", "Save Copy Without Protection"
	}
	return chooseCopy(s.Docs, docID, title, func(name string) string { return copyName(name, what, ".pdf") })
}

// Protect writes a copy of the document as it is now with new protection
// (or none) and opens it, its passwords given. Signed documents and
// dynamic XFA forms are refused (the copy is written anew: signatures
// would break), and changing an encrypted document's protection needs its
// permissions password.
func (s *DocumentService) Protect(req ProtectRequest) PagesResult {
	var passwords []string
	err := func() error {
		m, ok := s.Docs.Get(req.DocID)
		if !ok {
			return errNotOpen
		}
		if err := checkOut(s.Docs, req.OutPath, m.Path); err != nil {
			return err
		}
		data, err := s.Docs.Bytes(req.DocID)
		if err != nil {
			return err
		}
		doc, err := pages.Rewrite(bytesSource(data), func(_ *pdf.Reader, crypt *pdfcrypt.Handler) (pages.Options, error) {
			if crypt != nil && !crypt.Owner {
				return pages.Options{}, errNotOwner
			}
			if req.Remove {
				if crypt == nil {
					return pages.Options{}, errNotProtected
				}
				return pages.Options{Plain: true}, nil
			}
			user, owner, perms := req.OpenPassword, req.PermissionsPassword, req.Perms
			switch {
			case owner == "" && user == "":
				return pages.Options{}, errNoPassword
			case owner == "":
				// Nothing restricted: the open password lifts nothing more.
				owner, perms = user, pdfcrypt.AllPerms
			case owner == user:
				return pages.Options{}, errSamePasswords
			}
			h, err := pdfcrypt.New(user, owner, perms)
			if err != nil {
				return pages.Options{}, err
			}
			passwords = []string{user, owner}
			return pages.Options{Protect: h}, nil
		})
		if err != nil {
			return err
		}
		return fsutil.WriteAtomicFrom(req.OutPath, bytes.NewReader(doc), 0o644)
	}()
	var res PagesResult
	if err == nil {
		res.Doc, err = s.openWith(req.OutPath, passwords...)
	}
	if err != nil {
		res.Error = signError(err)
	}
	what := "protect"
	if req.Remove {
		what = "remove-protection"
	}
	logSigning(what, req.OutPath, res.Error, err)
	return res
}
