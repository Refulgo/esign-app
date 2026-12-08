// Package pdfcrypt is PDF's standard security handler (ISO 32000-2, 7.6):
// the passwords and permissions of an encrypted document, the key its
// strings and streams are encrypted with, and new protection with AES-256
// (V 5, R 6). Reading a document's objects stays with digitorus/pdf, which
// decrypts strings and streams as it reads them; this package serves
// writing (pdfwrite: objects added to an encrypted document, or a new
// encrypted file) and the stream data copied as stored (internal/pages).
package pdfcrypt

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/md5"
	"crypto/rand"
	"crypto/rc4"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/binary"
	"errors"
	"fmt"
	"unicode/utf8"

	"github.com/digitorus/pdf"
)

var (
	// ErrPassword says the password opens neither as the document's open
	// password nor as its permissions password.
	ErrPassword = errors.New("the password is not correct")
	// ErrNotEncrypted says the document has no encryption.
	ErrNotEncrypted = errors.New("the document is not encrypted")
	// ErrUnsupported says the document is encrypted in a way this package
	// cannot reproduce (another security handler, mixed crypt filters).
	ErrUnsupported = errors.New("the document's encryption is not supported")
)

// Handler is the encryption of one document, unlocked with a password.
type Handler struct {
	V, R int
	// Owner is set when the document was unlocked with its permissions
	// password, or its permissions restrict nothing: what it allows does
	// not limit the user then.
	Owner bool
	// OpenPassword is set when the document cannot be opened without a
	// password (its open password is not empty).
	OpenPassword bool
	Perms        Perms
	P            int32

	key             []byte
	aes             bool
	encryptMetadata bool
	dict            string // the /Encrypt dictionary, as written
	id0             []byte // the first /ID, which R 2–4 keys depend on
}

// Method names the cipher, for the user: "AES-256", "AES-128", "RC4".
func (h *Handler) Method() string {
	switch {
	case h.V == 5:
		return "AES-256"
	case h.aes:
		return "AES-128"
	case len(h.key) == 5:
		return "RC4 40-bit"
	}
	return "RC4 128-bit"
}

func statedP(enc pdf.Value) int32 { return int32(uint32(enc.Key("P").Int64())) }

// Stated is what an encrypted document's /Encrypt allows readers without
// its permissions password, read without unlocking it.
func Stated(rdr *pdf.Reader) Perms {
	enc := rdr.Trailer().Key("Encrypt")
	return PermsOf(statedP(enc), int(enc.Key("R").Int64()))
}

// Dict is the /Encrypt dictionary to write with the document.
func (h *Handler) Dict() string { return h.dict }

// ID0 is the first entry of the /ID the key depends on (R 2–4), which a
// file encrypted with this handler must keep; nil when any /ID does.
func (h *Handler) ID0() []byte {
	if h.V >= 5 {
		return nil
	}
	return h.id0
}

// EncryptsMetadata reports whether the catalog's XMP metadata stream is
// encrypted (/EncryptMetadata, true unless set false).
func (h *Handler) EncryptsMetadata() bool { return h.encryptMetadata }

// Open unlocks the encryption of the document rdr reads with password
// (the open password, the permissions password, or "" for a document
// without an open password). rdr must have been opened with a password
// that works (digitorus/pdf reads the /Encrypt dictionary as stored).
func Open(rdr *pdf.Reader, password string) (*Handler, error) {
	t := rdr.Trailer()
	enc := t.Key("Encrypt")
	if enc.Kind() != pdf.Dict {
		return nil, ErrNotEncrypted
	}
	if enc.Key("Filter").Name() != "Standard" {
		return nil, fmt.Errorf("%w: security handler %s", ErrUnsupported, enc.Key("Filter").Name())
	}
	h := &Handler{V: int(enc.Key("V").Int64()), R: int(enc.Key("R").Int64()), P: statedP(enc), encryptMetadata: true}
	if m := enc.Key("EncryptMetadata"); m.Kind() == pdf.Bool && !m.Bool() {
		h.encryptMetadata = false
	}
	switch h.V {
	case 1, 2: // RC4
	case 4, 5:
		stm, str := enc.Key("StmF").Name(), enc.Key("StrF").Name()
		if stm != str || stm == "" || stm == "Identity" || !enc.Key("EFF").IsNull() && enc.Key("EFF").Name() != stm {
			return nil, fmt.Errorf("%w: crypt filters %q, %q", ErrUnsupported, stm, str)
		}
		switch cfm := enc.Key("CF").Key(stm).Key("CFM").Name(); {
		case h.V == 4 && cfm == "V2":
		case h.V == 4 && cfm == "AESV2", h.V == 5 && cfm == "AESV3":
			h.aes = true
		default:
			return nil, fmt.Errorf("%w: crypt filter method %q", ErrUnsupported, cfm)
		}
	default:
		return nil, fmt.Errorf("%w: V %d", ErrUnsupported, h.V)
	}
	var err error
	if h.V == 5 {
		err = h.open5(enc, password)
	} else {
		if ids := t.Key("ID"); ids.Len() > 0 {
			h.id0 = []byte(ids.Index(0).RawString())
		}
		err = h.open4(enc, password)
	}
	if err != nil {
		return nil, err
	}
	h.Perms = PermsOf(h.P, h.R)
	h.Owner = h.Owner || h.Perms.All()
	h.dict = serialize(enc, 0)
	return h, nil
}

// open4 authenticates password for R 2–4 (Algorithms 2, 6 and 7).
func (h *Handler) open4(enc pdf.Value, password string) error {
	if h.R < 2 || h.R > 4 {
		return fmt.Errorf("%w: R %d", ErrUnsupported, h.R)
	}
	o, u := []byte(enc.Key("O").RawString()), []byte(enc.Key("U").RawString())
	if len(o) < 32 || len(u) < 32 {
		return errors.New("malformed encryption dictionary")
	}
	o, u = o[:32], u[:32]
	keyLen := 16
	switch {
	case h.V == 1 || h.R == 2:
		keyLen = 5
	case h.V == 2 || h.V == 3:
		n := enc.Key("Length").Int64()
		if n == 0 {
			n = 40
		}
		if n%8 != 0 || n < 40 || n > 128 {
			return errors.New("malformed encryption key length")
		}
		keyLen = int(n / 8)
	}
	user := func(pw []byte) ([]byte, bool) {
		key := userKey4(h.R, keyLen, pw, o, uint32(h.P), h.id0, h.encryptMetadata)
		return key, bytes.HasPrefix(u, uValue4(h.R, key, h.id0)[:16]) && (h.R != 2 || bytes.Equal(u, uValue4(h.R, key, h.id0)))
	}
	_, empty := user(nil)
	h.OpenPassword = !empty
	for _, pw := range legacyPasswords(password) {
		if len(pw) > 0 {
			if key, ok := user(ownerToUser(h.R, keyLen, pw, o)); ok {
				h.key, h.Owner = key, true
				return nil
			}
		}
		if key, ok := user(pw); ok {
			h.key = key
			return nil
		}
	}
	return ErrPassword
}

// open5 authenticates password for R 5–6 (Algorithm 2.A).
func (h *Handler) open5(enc pdf.Value, password string) error {
	if h.R != 5 && h.R != 6 {
		return fmt.Errorf("%w: R %d", ErrUnsupported, h.R)
	}
	o, u := []byte(enc.Key("O").RawString()), []byte(enc.Key("U").RawString())
	oe, ue := []byte(enc.Key("OE").RawString()), []byte(enc.Key("UE").RawString())
	if len(o) < 48 || len(u) < 48 || len(oe) < 32 || len(ue) < 32 {
		return errors.New("malformed encryption dictionary")
	}
	o, u, oe, ue = o[:48], u[:48], oe[:32], ue[:32]
	emptyOpens := bytes.Equal(hash5(h.R, nil, u[32:40], nil), u[:32])
	h.OpenPassword = !emptyOpens
	pw := password5(password)
	if len(pw) > 0 && bytes.Equal(hash5(h.R, pw, o[32:40], u), o[:32]) {
		h.key, h.Owner = aesNoPad(hash5(h.R, pw, o[40:48], u), oe, false), true
		return nil
	}
	if len(pw) == 0 && emptyOpens || len(pw) > 0 && bytes.Equal(hash5(h.R, pw, u[32:40], nil), u[:32]) {
		h.key = aesNoPad(hash5(h.R, pw, u[40:48], nil), ue, false)
		return nil
	}
	return ErrPassword
}

// New makes AES-256 protection (V 5, R 6) with the open password user
// ("" for none), the permissions password owner and what the document
// allows without it. owner must not be empty (a random one locks the
// permissions for good).
func New(user, owner string, p Perms) (*Handler, error) {
	if owner == "" {
		return nil, errors.New("a permissions password is required")
	}
	key := random(32)
	up, op := password5(user), password5(owner)
	// Algorithm 8: U and UE.
	uvs, uks := random(8), random(8)
	u := append(append(hash5(6, up, uvs, nil), uvs...), uks...)
	ue := aesNoPad(hash5(6, up, uks, nil), key, true)
	// Algorithm 9: O and OE.
	ovs, oks := random(8), random(8)
	o := append(append(hash5(6, op, ovs, u), ovs...), oks...)
	oe := aesNoPad(hash5(6, op, oks, u), key, true)
	// Algorithm 10: Perms.
	P := p.P()
	perms := make([]byte, 16)
	binary.LittleEndian.PutUint32(perms, uint32(P))
	copy(perms[4:], []byte{0xff, 0xff, 0xff, 0xff, 'T', 'a', 'd', 'b'})
	copy(perms[12:], random(4))
	blk, _ := aes.NewCipher(key)
	blk.Encrypt(perms, perms)
	h := &Handler{
		V: 5, R: 6, P: P, Perms: PermsOf(P, 6), Owner: true, OpenPassword: user != "",
		key: key, aes: true, encryptMetadata: true,
	}
	h.dict = fmt.Sprintf("<< /Filter /Standard /V 5 /R 6 /Length 256 /P %d /O %s /U %s /OE %s /UE %s /Perms %s"+
		" /StmF /StdCF /StrF /StdCF /CF << /StdCF << /CFM /AESV3 /AuthEvent /DocOpen /Length 32 >> >> /EncryptMetadata true >>",
		P, hexString(o), hexString(u), hexString(oe), hexString(ue), hexString(perms))
	return h, nil
}

// objectKey is the key for object n's strings and streams (Algorithm 1;
// R 5–6 use the file key itself).
func (h *Handler) objectKey(n, gen int) []byte {
	if h.V >= 5 {
		return h.key
	}
	m := md5.New()
	m.Write(h.key)
	m.Write([]byte{byte(n), byte(n >> 8), byte(n >> 16), byte(gen), byte(gen >> 8)})
	if h.aes {
		m.Write([]byte("sAlT"))
	}
	return m.Sum(nil)[:min(len(h.key)+5, 16)]
}

// Encrypt encrypts a string or a stream's data of object n (generation
// gen).
func (h *Handler) Encrypt(n, gen int, data []byte) []byte {
	key := h.objectKey(n, gen)
	if !h.aes {
		return rc4Copy(key, data)
	}
	blk, _ := aes.NewCipher(key)
	pad := aes.BlockSize - len(data)%aes.BlockSize
	out := make([]byte, aes.BlockSize+len(data)+pad)
	copy(out, random(aes.BlockSize))
	body := out[aes.BlockSize:]
	copy(body, data)
	for i := len(data); i < len(body); i++ {
		body[i] = byte(pad)
	}
	cipher.NewCBCEncrypter(blk, out[:aes.BlockSize]).CryptBlocks(body, body)
	return out
}

// Decrypt decrypts a string or a stream's data of object n (generation
// gen), as stored in the file.
func (h *Handler) Decrypt(n, gen int, data []byte) ([]byte, error) {
	key := h.objectKey(n, gen)
	if !h.aes {
		return rc4Copy(key, data), nil
	}
	// Leniently, as other readers do: data of just an IV (or less) is
	// empty, and a tail short of a whole block is dropped.
	data = data[:len(data)-len(data)%aes.BlockSize]
	if len(data) < 2*aes.BlockSize {
		return nil, nil
	}
	blk, _ := aes.NewCipher(key)
	out := make([]byte, len(data)-aes.BlockSize)
	cipher.NewCBCDecrypter(blk, data[:aes.BlockSize]).CryptBlocks(out, data[aes.BlockSize:])
	// Bad padding keeps everything.
	if p := int(out[len(out)-1]); p >= 1 && p <= aes.BlockSize && bytes.Equal(out[len(out)-p:], bytes.Repeat([]byte{byte(p)}, p)) {
		out = out[:len(out)-p]
	}
	return out, nil
}

// rc4Copy is data run through RC4 with key (which encrypts and decrypts).
func rc4Copy(key, data []byte) []byte {
	out := make([]byte, len(data))
	c, _ := rc4.NewCipher(key)
	c.XORKeyStream(out, data)
	return out
}

// legacyPasswords are the encodings to try for an R 2–4 password: its
// PDFDocEncoding (Latin-1 for the letters it shares), and UTF-8, which
// some writers use.
func legacyPasswords(s string) [][]byte {
	var latin []byte
	for _, r := range s {
		if r > 0xff {
			latin = nil
			break
		}
		latin = append(latin, byte(r))
	}
	if latin != nil && string(latin) != s {
		return [][]byte{latin, []byte(s)}
	}
	return [][]byte{[]byte(s)}
}

// password5 is an R 5–6 password: UTF-8, at most 127 bytes (a letter cut
// in two dropped).
func password5(s string) []byte {
	b := []byte(s)
	if len(b) <= 127 {
		return b
	}
	b = b[:127]
	for len(b) > 0 && !utf8.Valid(b) {
		b = b[:len(b)-1]
	}
	return b
}

var padding = []byte{
	0x28, 0xBF, 0x4E, 0x5E, 0x4E, 0x75, 0x8A, 0x41, 0x64, 0x00, 0x4E, 0x56, 0xFF, 0xFA, 0x01, 0x08,
	0x2E, 0x2E, 0x00, 0xB6, 0xD0, 0x68, 0x3E, 0x80, 0x2F, 0x0C, 0xA9, 0xFE, 0x64, 0x53, 0x69, 0x7A,
}

func pad32(pw []byte) []byte {
	out := make([]byte, 32)
	copy(out[copy(out, pw):], padding)
	return out
}

// userKey4 is the file key from a user password (Algorithm 2).
func userKey4(R, keyLen int, pw, o []byte, p uint32, id0 []byte, meta bool) []byte {
	m := md5.New()
	m.Write(pad32(pw))
	m.Write(o)
	m.Write([]byte{byte(p), byte(p >> 8), byte(p >> 16), byte(p >> 24)})
	m.Write(id0)
	if R >= 4 && !meta {
		m.Write([]byte{0xff, 0xff, 0xff, 0xff})
	}
	key := m.Sum(nil)
	if R >= 3 {
		for range 50 {
			s := md5.Sum(key[:keyLen])
			key = s[:]
		}
	}
	return key[:keyLen]
}

// uValue4 is the /U a key gives (Algorithms 4 and 5; for R 3–4 the first
// 16 bytes count).
func uValue4(R int, key, id0 []byte) []byte {
	if R == 2 {
		u := bytes.Clone(padding)
		rc4Rounds(key, u, 1, false)
		return u
	}
	s := md5.Sum(append(bytes.Clone(padding), id0...))
	u := s[:]
	rc4Rounds(key, u, 20, false)
	return append(u, make([]byte, 16)...)
}

// ownerToUser decrypts /O with an owner password, giving the padded user
// password when the owner password is right (Algorithm 7).
func ownerToUser(R, keyLen int, pw, o []byte) []byte {
	s := md5.Sum(pad32(pw))
	if R >= 3 {
		for range 50 {
			s = md5.Sum(s[:keyLen])
		}
	}
	u := bytes.Clone(o)
	if R == 2 {
		rc4Rounds(s[:keyLen], u, 1, false)
	} else {
		rc4Rounds(s[:keyLen], u, 20, true)
	}
	return u
}

// rc4Rounds runs RC4 over data rounds times, with the key XORed with the
// round number (counting down when down is set).
func rc4Rounds(key, data []byte, rounds int, down bool) {
	k := make([]byte, len(key))
	for i := range rounds {
		r := i
		if down {
			r = rounds - 1 - i
		}
		for j := range key {
			k[j] = key[j] ^ byte(r)
		}
		c, _ := rc4.NewCipher(k)
		c.XORKeyStream(data, data)
	}
}

// hash5 is the R 5 hash (SHA-256) or R 6 hash (Algorithm 2.B) of a
// password with a salt and, for owner values, /U.
func hash5(R int, pw, salt, u []byte) []byte {
	s := sha256.New()
	s.Write(pw)
	s.Write(salt)
	s.Write(u)
	k := s.Sum(nil)
	if R < 6 {
		return k
	}
	// Buffers for the longest round (k of 64 bytes), reused by each.
	seq := make([]byte, 0, len(pw)+64+len(u))
	k1buf := make([]byte, 64*cap(seq))
	ebuf := make([]byte, len(k1buf))
	for round := 0; ; round++ {
		seq = append(append(append(seq[:0], pw...), k...), u...)
		k1 := k1buf[:64*len(seq)]
		for i := range 64 {
			copy(k1[i*len(seq):], seq)
		}
		blk, _ := aes.NewCipher(k[:16])
		e := ebuf[:len(k1)]
		cipher.NewCBCEncrypter(blk, k[16:32]).CryptBlocks(e, k1)
		sum := 0
		for _, b := range e[:16] {
			sum += int(b)
		}
		switch sum % 3 {
		case 0:
			x := sha256.Sum256(e)
			k = x[:]
		case 1:
			x := sha512.Sum384(e)
			k = x[:]
		default:
			x := sha512.Sum512(e)
			k = x[:]
		}
		// At least 64 rounds, then until E's last byte is at most the
		// round's number (from 1) less 32.
		if round >= 63 && int(e[len(e)-1]) <= round-31 {
			break
		}
	}
	return k[:32]
}

// aesNoPad runs AES-256-CBC with a zero IV and no padding over data (32
// bytes): encrypting the file key into /UE and /OE, or decrypting it.
func aesNoPad(key, data []byte, encrypt bool) []byte {
	blk, _ := aes.NewCipher(key)
	out := make([]byte, len(data))
	iv := make([]byte, aes.BlockSize)
	if encrypt {
		cipher.NewCBCEncrypter(blk, iv).CryptBlocks(out, data)
	} else {
		cipher.NewCBCDecrypter(blk, iv).CryptBlocks(out, data)
	}
	return out
}

func random(n int) []byte {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		panic(err) // crypto/rand does not fail on supported systems
	}
	return b
}
