//go:build !darwin

// Package keychain is macOS-only (keychain.go, items.go). This file lets the
// module build on other systems, such as the Linux runner that GitHub's code
// scanning uses: there are no keychain identities and no TSA password.
package keychain

import (
	"errors"

	"github.com/Refulgo/esign-app/internal/sign"
)

var errUnsupported = errors.New("the macOS keychain is not available on this system")

func List() ([]sign.Candidate, error)               { return nil, nil }
func Open(idStr string) (sign.Identity, error)      { return sign.Identity{}, errUnsupported }
func TSAPassword(account string) (string, error)    { return "", nil }
func SetTSAPassword(account, password string) error { return errUnsupported }
func DeleteTSAPasswords() error                     { return nil }
func DataKey() ([]byte, error)                      { return nil, errUnsupported }
func DeleteDataKey() error                          { return nil }
