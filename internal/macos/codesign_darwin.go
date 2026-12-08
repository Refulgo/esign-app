package macos

/*
#cgo LDFLAGS: -framework Security -framework CoreFoundation
#include <stdlib.h>
#include <Security/Security.h>

// rds_team_id is the running app's team identifier, NULL when it has none
// (ad-hoc signed, or not signed). The caller frees it.
static char *rds_team_id(void) {
	SecCodeRef self = NULL;
	if (SecCodeCopySelf(kSecCSDefaultFlags, &self) != errSecSuccess) return NULL;
	SecStaticCodeRef st = NULL;
	OSStatus err = SecCodeCopyStaticCode(self, kSecCSDefaultFlags, &st);
	CFRelease(self);
	if (err != errSecSuccess) return NULL;
	CFDictionaryRef info = NULL;
	err = SecCodeCopySigningInformation(st, kSecCSSigningInformation, &info);
	CFRelease(st);
	if (err != errSecSuccess || info == NULL) return NULL;
	char *out = NULL;
	CFStringRef team = CFDictionaryGetValue(info, kSecCodeInfoTeamIdentifier);
	if (team != NULL && CFGetTypeID(team) == CFStringGetTypeID()) {
		char buf[64];
		if (CFStringGetCString(team, buf, sizeof buf, kCFStringEncodingUTF8)) out = strdup(buf);
	}
	CFRelease(info);
	return out;
}

// rds_check_signed checks the code signature of the file at path (an app
// or a disk image) against the requirement req: 0 when it holds.
static int rds_check_signed(const char *path, const char *req) {
	CFURLRef url = CFURLCreateFromFileSystemRepresentation(NULL, (const UInt8 *)path, strlen(path), false);
	if (url == NULL) return -1;
	SecStaticCodeRef code = NULL;
	OSStatus err = SecStaticCodeCreateWithPath(url, kSecCSDefaultFlags, &code);
	CFRelease(url);
	if (err != errSecSuccess) return (int)err;
	CFStringRef reqs = CFStringCreateWithCString(NULL, req, kCFStringEncodingUTF8);
	SecRequirementRef r = NULL;
	err = SecRequirementCreateWithString(reqs, kSecCSDefaultFlags, &r);
	CFRelease(reqs);
	if (err == errSecSuccess) {
		err = SecStaticCodeCheckValidity(code, kSecCSCheckAllArchitectures | kSecCSStrictValidate, r);
		CFRelease(r);
	}
	CFRelease(code);
	return (int)err;
}
*/
import "C"

import (
	"fmt"
	"strings"
	"unsafe"
)

// TeamID is the Developer ID team the running app is signed by, "" when
// it is ad-hoc signed or not signed (a development build).
func TeamID() string {
	c := C.rds_team_id()
	if c == nil {
		return ""
	}
	defer C.free(unsafe.Pointer(c))
	return C.GoString(c)
}

// VerifySigned checks that the file at path (an app or a disk image) is
// validly signed with a Developer ID certificate of team.
func VerifySigned(path, team string) error {
	if team == "" || strings.ContainsAny(team, `"\`) {
		return fmt.Errorf("no team to check the signature against")
	}
	cpath, creq := C.CString(path), C.CString(developerID(team))
	defer C.free(unsafe.Pointer(cpath))
	defer C.free(unsafe.Pointer(creq))
	if st := C.rds_check_signed(cpath, creq); st != 0 {
		return fmt.Errorf("the file is not signed by this app's developer (%d)", int(st))
	}
	return nil
}

// developerID is the requirement of a Developer ID signature by team:
// Apple's anchor, the Developer ID intermediate (1.2.840.113635.100.6.2.6)
// and a Developer ID Application leaf (1.2.840.113635.100.6.1.13), which
// leaves out the team's development and App Store certificates.
func developerID(team string) string {
	return `anchor apple generic and certificate 1[field.1.2.840.113635.100.6.2.6] exists and ` +
		`certificate leaf[field.1.2.840.113635.100.6.1.13] exists and certificate leaf[subject.OU] = "` + team + `"`
}
