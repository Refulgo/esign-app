// Package p12 opens signing identities stored in .p12/.pfx files. The
// password is asked for each time and never kept; only the path is
// remembered (by the caller).
package p12

import (
	"crypto"
	"errors"
	"fmt"
	"os"
	"path/filepath"

	"github.com/Refulgo/esign-app/internal/sign"
	"software.sslmate.com/src/go-pkcs12"
)

// maxSize bounds a .p12 file.
const maxSize = 1 << 20

// Candidate describes the file as an identity; its certificate is known only
// once the password opens it.
func Candidate(path string) sign.Candidate {
	return sign.Candidate{ID: ID(path), Source: sign.SourceP12, Label: filepath.Base(path), NeedsSecret: true}
}

// ID identifies the file's identity.
func ID(path string) string { return "p12:" + path }

// Open decrypts the file with password and returns its identity.
func Open(path, password string) (sign.Identity, error) {
	st, err := os.Stat(path)
	if err != nil {
		return sign.Identity{}, err
	}
	if st.Size() > maxSize {
		return sign.Identity{}, fmt.Errorf("%s is too large for a .p12 file", filepath.Base(path))
	}
	b, err := os.ReadFile(path)
	if err != nil {
		return sign.Identity{}, err
	}
	key, cert, chain, err := pkcs12.DecodeChain(b, password)
	if errors.Is(err, pkcs12.ErrIncorrectPassword) {
		return sign.Identity{}, sign.ErrWrongPassword
	}
	if err != nil {
		return sign.Identity{}, fmt.Errorf("%s cannot be read: %w", filepath.Base(path), err)
	}
	signer, ok := key.(crypto.Signer)
	if !ok {
		return sign.Identity{}, fmt.Errorf("%s holds an unsupported key", filepath.Base(path))
	}
	return sign.Identity{Cert: cert, Chain: chain, Signer: signer}, nil
}
