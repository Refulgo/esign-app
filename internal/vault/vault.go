// Package vault keeps the files that say what the user worked on (recent
// files, their thumbnails, the signing history) unreadable outside the app:
// sealed with AES-256-GCM under a key kept in the user's keychain. (Their
// folder, appstate's PrivateDir, is kept out of backups by main.)
//
// A sealed file is magic, a 12-byte nonce, then the ciphertext; its file
// name is the associated data, so sealed files cannot be swapped. A plain
// file (a development build's, from before sealing) is read as it is and
// sealed when next written. A nil *Vault reads and writes plain files
// (tests).
package vault

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"time"

	"github.com/Refulgo/esign-app/internal/fsutil"
)

// magic starts every sealed file.
var magic = []byte("SEALED1\x00")

// ErrLocked is a sealed file, or a write, while the key is not available
// (the keychain refused it): nothing is read or replaced then.
var ErrLocked = errors.New("the app's data key is not available")

// ErrDamaged is a sealed file that does not open with the key.
var ErrDamaged = errors.New("the file is damaged or was sealed with another key")

// Vault seals and opens files.
type Vault struct {
	key func() ([]byte, error)

	once sync.Once
	aead cipher.AEAD
	err  error
}

// New returns a vault taking its 32-byte key from key, asked once, on
// first use (so a keychain prompt never delays launch).
func New(key func() ([]byte, error)) *Vault { return &Vault{key: key} }

// cipher is the AEAD, made from the key once; a failure is kept for the
// rest of the run, so a refused keychain prompt is not shown again.
func (v *Vault) cipher() (cipher.AEAD, error) {
	v.once.Do(func() {
		key, err := v.key()
		if err != nil {
			v.err = fmt.Errorf("%w: %v", ErrLocked, err)
			return
		}
		if len(key) != 32 {
			v.err = fmt.Errorf("%w: the key is %d bytes", ErrLocked, len(key))
			return
		}
		block, _ := aes.NewCipher(key)
		v.aead, v.err = cipher.NewGCM(block)
	})
	return v.aead, v.err
}

func sealed(b []byte) bool { return bytes.HasPrefix(b, magic) }

// Read returns the content of the file at path: opened when sealed, as it
// is when plain.
func (v *Vault) Read(path string) ([]byte, error) {
	b, err := os.ReadFile(path)
	if err != nil || v == nil || !sealed(b) {
		return b, err
	}
	a, err := v.cipher()
	if err != nil {
		return nil, err
	}
	rest := b[len(magic):]
	if len(rest) < a.NonceSize() {
		return nil, ErrDamaged
	}
	plain, err := a.Open(nil, rest[:a.NonceSize()], rest[a.NonceSize():], []byte(filepath.Base(path)))
	if err != nil {
		return nil, ErrDamaged
	}
	return plain, nil
}

// Write seals plain into the file at path (atomically, 0600). Without the
// key it writes nothing (ErrLocked): a private file is never written in
// the clear.
func (v *Vault) Write(path string, plain []byte) error {
	if v == nil {
		return fsutil.WriteFileAtomic(path, plain)
	}
	a, err := v.cipher()
	if err != nil {
		return err
	}
	nonce := make([]byte, a.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return err
	}
	head := append(slices.Clone(magic), nonce...)
	return fsutil.WriteFileAtomic(path, a.Seal(head, nonce, plain, []byte(filepath.Base(path))))
}

// ReadJSON decodes the file at path into out, leaving out unchanged when
// the file is missing or not JSON (as fsutil.ReadJSON), or when it is
// sealed and does not open: ErrLocked while the key is not available
// (Write refuses then, so it is never replaced), ErrDamaged when it does
// not open with the key (the caller sets it aside with SetAside before
// writing anew).
func (v *Vault) ReadJSON(path string, out any) error {
	b, err := v.Read(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	_ = json.Unmarshal(b, out) // checks the whole input before decoding
	return nil
}

// SetAside renames the file at path to "<name>.unreadable-<time>", so a
// later write cannot replace what another key might still open (renamed
// back, as the name is sealed with it).
func SetAside(path string) error {
	return os.Rename(path, path+".unreadable-"+time.Now().Format("20060102-150405"))
}

// WriteJSON writes x as JSON to path, sealed.
func (v *Vault) WriteJSON(path string, x any) error {
	b, err := json.Marshal(x)
	if err != nil {
		return err
	}
	return v.Write(path, b)
}
