package sign

import (
	"crypto/x509"
	"errors"
	"time"

	"github.com/Refulgo/esign-app/internal/eutl"
	"github.com/Refulgo/esign-app/internal/qualified"
	"github.com/Refulgo/esign-app/internal/trust"
	"github.com/Refulgo/esign-app/internal/validate"
)

// Identity sources.
const (
	SourceToken    = "token"    // a smart card or USB token, through the Keychain (CryptoTokenKit)
	SourceKeychain = "keychain" // an identity in the user's keychain
	SourceP12      = "p12"      // a .p12/.pfx file
)

// Candidate is an identity a source offers, before its key is opened.
type Candidate struct {
	ID     string
	Source string
	Label  string            // where it lives: the token's label, the file's name
	Cert   *x509.Certificate // nil for a .p12 until its password opens it
	// NeedsSecret: the key opens with a password (.p12) typed in Refulgo
	// eSign. Keychain and token identities ask through macOS instead.
	NeedsSecret bool
	// Problem is why the source cannot sign with it (its token's PIN is
	// locked); Warning is something to tell before signing (PIN tries
	// running low).
	Problem, Warning string
}

// Errors of the key sources, for the UI to explain.
var (
	ErrCancelled     = errors.New("signing was cancelled")
	ErrWrongPassword = errors.New("the password is not correct")
	ErrTokenMissing  = errors.New("the token is not connected")
)

// PINError is a token refusing or about to refuse the PIN.
type PINError struct {
	Wrong    bool // the PIN was not accepted
	Locked   bool // the PIN is locked; the token cannot be used
	FinalTry bool // one try left: Refulgo eSign refuses to use it
	CountLow bool // tries are running low
}

func (e *PINError) Error() string {
	switch {
	case e.Locked:
		return "the token's PIN is locked"
	case e.FinalTry:
		return "the token has one PIN try left; Refulgo eSign will not use it, to avoid locking the token"
	case e.Wrong && e.CountLow:
		return "the PIN is not correct, and few tries are left"
	case e.Wrong:
		return "the PIN is not correct"
	}
	return "the token refused the PIN"
}

// Anchored returns id embedding the chain the validator will build, up to
// its trust anchor, when store anchors it at now; otherwise id as the
// source gave it.
func (id Identity) Anchored(store *trust.Store, now time.Time) Identity {
	if chain, _, anchor := validate.AnchoredChain(id.Cert, id.Chain, store, now, x509.ExtKeyUsageAny, eutl.TypeCAQC); anchor >= 0 {
		id.Chain = chain[1:]
	}
	return id
}

// Qualification is the eIDAS level (qes, qeseal, qc) a signature with cert
// would have now, judged against the EU trusted lists; "" when they do not
// anchor it.
func Qualification(cert *x509.Certificate, store *trust.Store, now time.Time) string {
	if chain, src, anchor := validate.AnchoredChain(cert, nil, store, now, x509.ExtKeyUsageAny, eutl.TypeCAQC); anchor >= 0 && src.Kind == trust.SourceEUTL {
		return qualified.Signature(chain, now, store).Level
	}
	return ""
}
