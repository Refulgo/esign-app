//go:build darwin

// Package keychain signs with identities macOS manages: smart cards and USB
// tokens through CryptoTokenKit, and identities in the user's keychain. macOS
// asks for the token PIN (or keychain access) in its own dialog, so Refulgo eSign
// never sees it and loads no vendor library.
//
// Identities are only read and used to sign. The only items Refulgo eSign writes
// are its own timestamp-server password and the vault's data key (items.go).
package keychain

/*
#cgo LDFLAGS: -framework Security -framework CoreFoundation
#include <Security/Security.h>
#include <CoreFoundation/CoreFoundation.h>

// copyIdentities returns the identities on tokens (token != 0) or in the
// keychains, or NULL.
static CFArrayRef copyIdentities(int token, OSStatus *status) {
	CFMutableDictionaryRef q = CFDictionaryCreateMutable(NULL, 0, &kCFTypeDictionaryKeyCallBacks, &kCFTypeDictionaryValueCallBacks);
	CFDictionarySetValue(q, kSecClass, kSecClassIdentity);
	CFDictionarySetValue(q, kSecReturnRef, kCFBooleanTrue);
	CFDictionarySetValue(q, kSecMatchLimit, kSecMatchLimitAll);
	if (token) CFDictionarySetValue(q, kSecAttrAccessGroup, kSecAttrAccessGroupToken);
	CFTypeRef out = NULL;
	*status = SecItemCopyMatching(q, &out);
	CFRelease(q);
	return (CFArrayRef)out;
}

static CFDataRef copyCertData(SecIdentityRef id) {
	SecCertificateRef c = NULL;
	if (SecIdentityCopyCertificate(id, &c) != errSecSuccess) return NULL;
	CFDataRef d = SecCertificateCopyData(c);
	CFRelease(c);
	return d;
}

static SecKeyRef copyKey(SecIdentityRef id) {
	SecKeyRef key = NULL;
	if (SecIdentityCopyPrivateKey(id, &key) != errSecSuccess) return NULL;
	return key;
}

// copyChain returns the certificate chain macOS builds for the identity
// (leaf first), or NULL.
static CFArrayRef copyChain(SecIdentityRef id) {
	SecCertificateRef c = NULL;
	if (SecIdentityCopyCertificate(id, &c) != errSecSuccess) return NULL;
	SecPolicyRef policy = SecPolicyCreateBasicX509();
	SecTrustRef trust = NULL;
	CFArrayRef chain = NULL;
	if (SecTrustCreateWithCertificates(c, policy, &trust) == errSecSuccess) {
		(void)SecTrustEvaluateWithError(trust, NULL); // builds the chain; trust is judged by Refulgo eSign
		if (__builtin_available(macOS 12.0, *)) {
			chain = SecTrustCopyCertificateChain(trust);
		}
		CFRelease(trust);
	}
	CFRelease(policy);
	CFRelease(c);
	return chain;
}

static CFDataRef certAt(CFArrayRef chain, CFIndex i) {
	return SecCertificateCopyData((SecCertificateRef)CFArrayGetValueAtIndex(chain, i));
}

// Algorithms by selector: RSA PKCS#1 v1.5 or ECDSA (X9.62 DER) over a
// SHA-256/384/512 digest.
static CFStringRef algorithm(int rsa, int bits) {
	if (rsa) {
		if (bits == 384) return kSecKeyAlgorithmRSASignatureDigestPKCS1v15SHA384;
		if (bits == 512) return kSecKeyAlgorithmRSASignatureDigestPKCS1v15SHA512;
		return kSecKeyAlgorithmRSASignatureDigestPKCS1v15SHA256;
	}
	if (bits == 384) return kSecKeyAlgorithmECDSASignatureDigestX962SHA384;
	if (bits == 512) return kSecKeyAlgorithmECDSASignatureDigestX962SHA512;
	return kSecKeyAlgorithmECDSASignatureDigestX962SHA256;
}

// signDigest signs; macOS shows its PIN or access dialog here when needed.
static CFDataRef signDigest(SecKeyRef key, int rsa, int bits, const UInt8 *digest, CFIndex len, CFErrorRef *err) {
	CFDataRef data = CFDataCreate(NULL, digest, len);
	CFDataRef sig = SecKeyCreateSignature(key, algorithm(rsa, bits), data, err);
	CFRelease(data);
	return sig;
}
*/
import "C"

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/rsa"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"sync"
	"unsafe"

	"github.com/Refulgo/esign-app/internal/eutl"
	"github.com/Refulgo/esign-app/internal/sign"
)

// Security framework status codes the UI explains.
const (
	errSecUserCanceled = -128
	errSecAuthFailed   = -25293
	errSecItemNotFound = -25300
	// errSecDuplicateItem: an item with these attributes exists already.
	errSecDuplicateItem = -25299
)

// identity is one SecIdentityRef with its certificate.
type identity struct {
	ref   C.SecIdentityRef
	cert  *x509.Certificate
	id    string // ID(cert)
	token bool
}

// each calls fn for every identity (token identities first) until it
// returns false; the references are valid only during the call.
func each(fn func(identity) bool) error {
	seen := map[string]bool{}
	for _, token := range []C.int{1, 0} {
		var status C.OSStatus
		arr := C.copyIdentities(token, &status)
		if status == errSecItemNotFound || arr == 0 {
			continue
		}
		if status != C.errSecSuccess {
			return fmt.Errorf("the keychain could not be read (OSStatus %d)", int(status))
		}
		stop := false
		n := int(C.CFArrayGetCount(arr))
		for i := 0; i < n && !stop; i++ {
			ref := C.SecIdentityRef(C.CFArrayGetValueAtIndex(arr, C.CFIndex(i)))
			c := certOf(C.copyCertData(ref))
			if c == nil {
				continue
			}
			id := ID(c)
			if seen[id] {
				continue
			}
			seen[id] = true
			stop = !fn(identity{ref: ref, cert: c, id: id, token: token == 1})
		}
		C.CFRelease(C.CFTypeRef(arr))
		if stop {
			break
		}
	}
	return nil
}

func certOf(d C.CFDataRef) *x509.Certificate {
	if d == 0 {
		return nil
	}
	defer C.CFRelease(C.CFTypeRef(d))
	b := C.GoBytes(unsafe.Pointer(C.CFDataGetBytePtr(d)), C.int(C.CFDataGetLength(d)))
	c, err := x509.ParseCertificate(b)
	if err != nil {
		return nil
	}
	return c
}

// ID identifies a keychain identity by its certificate.
func ID(c *x509.Certificate) string { return "keychain:" + eutl.Fingerprint(c) }

// List returns the identities on tokens and in the keychains, without
// asking for a PIN. CA certificates are left out.
func List() ([]sign.Candidate, error) {
	var out []sign.Candidate
	err := each(func(id identity) bool {
		if id.cert.IsCA {
			return true
		}
		src, label := sign.SourceKeychain, "Keychain"
		if id.token {
			src, label = sign.SourceToken, "Token"
		}
		// The chain is built when the identity is opened: macOS may fetch
		// issuers over the network.
		out = append(out, sign.Candidate{ID: id.id, Source: src, Label: label, Cert: id.cert})
		return true
	})
	return out, err
}

// chainOf returns the issuers macOS finds for the identity (leaf left out).
func chainOf(ref C.SecIdentityRef) []*x509.Certificate {
	arr := C.copyChain(ref)
	if arr == 0 {
		return nil
	}
	defer C.CFRelease(C.CFTypeRef(arr))
	var out []*x509.Certificate
	for i := 1; i < int(C.CFArrayGetCount(arr)); i++ {
		if c := certOf(C.certAt(arr, C.CFIndex(i))); c != nil {
			out = append(out, c)
		}
	}
	return out
}

// Open returns the identity with id; its key signs through macOS, which
// asks for the PIN when the signature is made. Close the signer when done.
func Open(idStr string) (sign.Identity, error) {
	var out sign.Identity
	var key C.SecKeyRef
	err := each(func(id identity) bool {
		if id.id != idStr {
			return true
		}
		key = C.copyKey(id.ref)
		out = sign.Identity{Cert: id.cert, Chain: chainOf(id.ref)}
		return false
	})
	if err != nil {
		return sign.Identity{}, err
	}
	if out.Cert == nil {
		return sign.Identity{}, sign.ErrTokenMissing
	}
	if key == 0 {
		return sign.Identity{}, errors.New("the identity's private key is not available")
	}
	out.Signer = &Signer{key: key, cert: out.Cert}
	return out, nil
}

// Signer signs with a keychain or token key.
type Signer struct {
	mu   sync.Mutex
	key  C.SecKeyRef
	cert *x509.Certificate
}

func (s *Signer) Public() crypto.PublicKey { return s.cert.PublicKey }

// Close releases the key.
func (s *Signer) Close() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.key != 0 {
		C.CFRelease(C.CFTypeRef(s.key))
		s.key = 0
	}
	return nil
}

// Sign signs digest (PKCS#1 v1.5 for RSA, DER for ECDSA).
func (s *Signer) Sign(_ io.Reader, digest []byte, opts crypto.SignerOpts) ([]byte, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.key == 0 {
		return nil, errors.New("the signer is closed")
	}
	var rsaKey C.int
	switch s.cert.PublicKey.(type) {
	case *rsa.PublicKey:
		if _, pss := opts.(*rsa.PSSOptions); pss {
			return nil, errors.New("RSA-PSS is not supported for keychain signing")
		}
		rsaKey = 1
	case *ecdsa.PublicKey:
	default:
		return nil, errors.New("unsupported key type")
	}
	var bits C.int
	switch opts.HashFunc() {
	case crypto.SHA256:
		bits = 256
	case crypto.SHA384:
		bits = 384
	case crypto.SHA512:
		bits = 512
	default:
		return nil, fmt.Errorf("unsupported digest %v", opts.HashFunc())
	}
	if len(digest) != opts.HashFunc().Size() {
		return nil, errors.New("digest length does not match its algorithm")
	}
	var cerr C.CFErrorRef
	sig := C.signDigest(s.key, rsaKey, bits, (*C.UInt8)(unsafe.Pointer(&digest[0])), C.CFIndex(len(digest)), &cerr)
	if sig == 0 {
		code := 0
		if cerr != 0 {
			code = int(C.CFErrorGetCode(cerr))
			C.CFRelease(C.CFTypeRef(cerr))
		}
		switch code {
		case errSecUserCanceled:
			return nil, sign.ErrCancelled
		case errSecAuthFailed:
			return nil, &sign.PINError{Wrong: true}
		case errSecItemNotFound:
			return nil, sign.ErrTokenMissing
		}
		return nil, fmt.Errorf("macOS could not sign (code %d)", code)
	}
	defer C.CFRelease(C.CFTypeRef(sig))
	return C.GoBytes(unsafe.Pointer(C.CFDataGetBytePtr(sig)), C.int(C.CFDataGetLength(sig))), nil
}
