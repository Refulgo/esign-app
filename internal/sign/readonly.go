package sign

import (
	"strconv"

	"github.com/Refulgo/esign-app/internal/forms"
	"github.com/Refulgo/esign-app/internal/pdfsig"
	"github.com/Refulgo/esign-app/internal/pdfwrite"
	"github.com/digitorus/pdf"
)

// readOnly marks the form fields lock covers read-only, in the update the
// signature makes (so it covers the flags), as Acrobat does when it signs
// a field with a lock: viewers then refuse editing them instead of only
// reporting the change. Signature fields are left alone (the boxes others
// sign), and fields stored inside another object, which an update cannot
// redefine alone.
func (nf *newFields) readOnly(lock *pdfsig.Lock) (err error) {
	forms.EachTerminal(nf.u.Reader(), func(f, kids pdf.Value, name, ft string, ff int64) {
		if err != nil || ft == "Sig" || name == "" || ff&forms.FlagReadOnly != 0 || !lock.Locks(name) || !pdfwrite.Indirect(f, kids) {
			return
		}
		err = nf.u.SetWith(f, map[string]string{"Ff": strconv.FormatInt(ff|forms.FlagReadOnly, 10)})
	})
	return err
}
