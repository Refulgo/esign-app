package pdfcrypt

import (
	"crypto/md5"
	"fmt"
)

// NewLegacy makes R 2–4 protection, for tests of documents older writers
// encrypt: RC4 with a key of keyLen bytes (R 2–3), or V 4 with RC4 or
// AES-128. id0 is the first /ID the key depends on.
func NewLegacy(user, owner string, p int32, R, keyLen int, useAES bool, id0 []byte) *Handler {
	// Algorithm 3: O.
	s := md5.Sum(pad32([]byte(owner)))
	if R >= 3 {
		for range 50 {
			s = md5.Sum(s[:keyLen])
		}
	}
	o := pad32([]byte(user))
	rc4Rounds(s[:keyLen], o, map[bool]int{true: 20, false: 1}[R >= 3], false)
	key := userKey4(R, keyLen, []byte(user), o, uint32(p), id0, true)
	u := uValue4(R, key, id0)
	h := &Handler{R: R, P: p, Perms: PermsOf(p, R), key: key, aes: useAES, encryptMetadata: true, id0: id0}
	switch {
	case R == 2:
		h.V = 1
		h.dict = fmt.Sprintf("<< /Filter /Standard /V 1 /R 2 /P %d /O %s /U %s >>", p, hexString(o), hexString(u))
	case R == 3:
		h.V = 2
		h.dict = fmt.Sprintf("<< /Filter /Standard /V 2 /R 3 /Length %d /P %d /O %s /U %s >>", keyLen*8, p, hexString(o), hexString(u))
	default:
		h.V = 4
		cfm := map[bool]string{true: "AESV2", false: "V2"}[useAES]
		h.dict = fmt.Sprintf("<< /Filter /Standard /V 4 /R 4 /Length 128 /P %d /O %s /U %s /StmF /StdCF /StrF /StdCF /CF << /StdCF << /CFM /%s /Length 16 >> >> >>", p, hexString(o), hexString(u), cfm)
	}
	return h
}
