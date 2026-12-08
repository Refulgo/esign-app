//go:build darwin

package keychain

/*
#include <Security/Security.h>
#include <CoreFoundation/CoreFoundation.h>

static CFMutableDictionaryRef passwordQuery(CFStringRef service, CFStringRef account) {
	CFMutableDictionaryRef q = CFDictionaryCreateMutable(NULL, 0, &kCFTypeDictionaryKeyCallBacks, &kCFTypeDictionaryValueCallBacks);
	CFDictionarySetValue(q, kSecClass, kSecClassGenericPassword);
	CFDictionarySetValue(q, kSecAttrService, service);
	if (account != NULL) CFDictionarySetValue(q, kSecAttrAccount, account);
	return q;
}

static CFDataRef copyPassword(CFStringRef service, CFStringRef account, OSStatus *status) {
	CFMutableDictionaryRef q = passwordQuery(service, account);
	CFDictionarySetValue(q, kSecReturnData, kCFBooleanTrue);
	CFDictionarySetValue(q, kSecMatchLimit, kSecMatchLimitOne);
	CFTypeRef out = NULL;
	*status = SecItemCopyMatching(q, &out);
	CFRelease(q);
	return (CFDataRef)out;
}

static OSStatus deletePassword(CFStringRef service, CFStringRef account) {
	CFMutableDictionaryRef q = passwordQuery(service, account);
	OSStatus st = SecItemDelete(q);
	CFRelease(q);
	return st;
}

static OSStatus addPassword(CFStringRef service, CFStringRef account, CFDataRef data) {
	CFMutableDictionaryRef q = passwordQuery(service, account);
	CFDictionarySetValue(q, kSecValueData, data);
	OSStatus st = SecItemAdd(q, NULL);
	CFRelease(q);
	return st;
}
*/
import "C"

// The app's own generic password items: the timestamp server password
// and the vault's data key.

import (
	"crypto/rand"
	"errors"
	"fmt"
	"unsafe"

	"github.com/Refulgo/esign-app/internal/product"
)

// tsaService names the app's own keychain item for the timestamp server.
const tsaService = product.Name + " TSA"

// dataKeyService names the keychain item holding the key that seals the
// app's private files (internal/vault).
const (
	dataKeyService = product.Name + " Data Key"
	dataKeyAccount = "data"
)

func cfString(s string) C.CFStringRef {
	b := []byte(s)
	var p *C.UInt8
	if len(b) > 0 {
		p = (*C.UInt8)(unsafe.Pointer(&b[0]))
	}
	return C.CFStringCreateWithBytes(0, p, C.CFIndex(len(b)), C.kCFStringEncodingUTF8, 0)
}

// readItem returns the data of the generic password service/account, or
// nil when there is none.
func readItem(service, account string) ([]byte, error) {
	svc, acc := cfString(service), cfString(account)
	defer C.CFRelease(C.CFTypeRef(svc))
	defer C.CFRelease(C.CFTypeRef(acc))
	var status C.OSStatus
	d := C.copyPassword(svc, acc, &status)
	if status == errSecItemNotFound {
		return nil, nil
	}
	if status != C.errSecSuccess || d == 0 {
		return nil, fmt.Errorf("the keychain could not be read (OSStatus %d)", int(status))
	}
	defer C.CFRelease(C.CFTypeRef(d))
	return C.GoBytes(unsafe.Pointer(C.CFDataGetBytePtr(d)), C.int(C.CFDataGetLength(d))), nil
}

// addItem stores data (not empty) as the generic password service/account.
func addItem(service, account string, data []byte) C.OSStatus {
	svc, acc := cfString(service), cfString(account)
	defer C.CFRelease(C.CFTypeRef(svc))
	defer C.CFRelease(C.CFTypeRef(acc))
	d := C.CFDataCreate(0, (*C.UInt8)(unsafe.Pointer(&data[0])), C.CFIndex(len(data)))
	defer C.CFRelease(C.CFTypeRef(d))
	return C.addPassword(svc, acc, d)
}

// deleteItems removes the generic passwords of service: account's, or
// every account's when account is "".
func deleteItems(service, account string) error {
	svc := cfString(service)
	defer C.CFRelease(C.CFTypeRef(svc))
	var acc C.CFStringRef
	if account != "" {
		acc = cfString(account)
		defer C.CFRelease(C.CFTypeRef(acc))
	}
	for range 64 { // macOS may delete one match per call
		st := C.deletePassword(svc, acc)
		if st == errSecItemNotFound {
			return nil
		}
		if st != C.errSecSuccess {
			return fmt.Errorf("the keychain could not be updated (OSStatus %d)", int(st))
		}
	}
	return errors.New("the keychain still holds the app's items")
}

// TSAPassword returns the timestamp server password stored for account
// ("" when there is none).
func TSAPassword(account string) (string, error) {
	b, err := readItem(tsaService, account)
	return string(b), err
}

// SetTSAPassword stores the timestamp server password for account in the
// user's keychain; "" removes it.
func SetTSAPassword(account, password string) error {
	if err := deleteItems(tsaService, account); err != nil {
		return err
	}
	if password == "" {
		return nil
	}
	if st := addItem(tsaService, account, []byte(password)); st != C.errSecSuccess {
		return fmt.Errorf("the keychain could not be updated (OSStatus %d)", int(st))
	}
	return nil
}

// DeleteTSAPasswords removes the timestamp server password items for every
// account (the user may have changed the user name since storing one).
func DeleteTSAPasswords() error { return deleteItems(tsaService, "") }

// DataKey returns the 32-byte key that seals the app's private files,
// creating it in the user's keychain the first time. The item is this
// app's: macOS asks before another app (or a rebuilt one) reads it.
func DataKey() ([]byte, error) {
	for range 2 {
		key, err := readItem(dataKeyService, dataKeyAccount)
		if err != nil || key != nil {
			return key, err
		}
		key = make([]byte, 32)
		if _, err := rand.Read(key); err != nil {
			return nil, err
		}
		st := addItem(dataKeyService, dataKeyAccount, key)
		if st == C.errSecSuccess {
			return key, nil
		}
		if st != errSecDuplicateItem { // else another call stored one first
			return nil, fmt.Errorf("the keychain could not be updated (OSStatus %d)", int(st))
		}
	}
	return nil, errors.New("the keychain did not keep the data key")
}

// DeleteDataKey removes the data key (Erase all data): files sealed with
// it can no longer be opened.
func DeleteDataKey() error { return deleteItems(dataKeyService, "") }
