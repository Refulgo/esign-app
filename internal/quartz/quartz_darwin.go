// Package quartz applies a macOS Quartz filter (Reduce File Size, Gray
// Tone…) to a document through PDFKit, which draws the pages anew: the
// copy has no encryption, and form fields and some document data may not
// survive.
package quartz

/*
#cgo CFLAGS: -x objective-c -fobjc-arc
#cgo LDFLAGS: -framework Foundation -framework Quartz
#import <Foundation/Foundation.h>
#import <Quartz/Quartz.h>
#include <stdlib.h>

// applyFilter writes the document filtered into *out (malloc'd, *outLen
// bytes): 0 on success, 1 unreadable, 2 locked, 3 no such filter, 4 failed.
static int applyFilter(const void *data, long length, const char *filterPath, const char *password, void **out, long *outLen) {
	@autoreleasepool {
		NSData *d = [NSData dataWithBytesNoCopy:(void *)data length:length freeWhenDone:NO];
		PDFDocument *doc = [[PDFDocument alloc] initWithData:d];
		if (doc == nil) return 1;
		if (doc.isLocked && (password[0] == 0 || ![doc unlockWithPassword:[NSString stringWithUTF8String:password]])) return 2;
		NSURL *url = [NSURL fileURLWithPath:[NSString stringWithUTF8String:filterPath]];
		QuartzFilter *filter = [QuartzFilter quartzFilterWithURL:url];
		if (filter == nil) return 3;
		NSData *res = [doc dataRepresentationWithOptions:@{@"QuartzFilter": filter}];
		if (res == nil || res.length == 0) return 4;
		*out = malloc(res.length);
		if (*out == NULL) return 4;
		memcpy(*out, res.bytes, res.length);
		*outLen = (long)res.length;
		return 0;
	}
}
*/
import "C"

import (
	"errors"
	"unsafe"
)

// Available reports whether Quartz filters can be applied here.
const Available = true

// Apply returns data with the Quartz filter at filterPath applied, the
// document opened with the first of passwords that does.
func Apply(data []byte, filterPath string, passwords ...string) ([]byte, error) {
	if len(data) == 0 {
		return nil, ErrUnreadable
	}
	cdata := C.CBytes(data)
	defer C.free(cdata)
	cpath := C.CString(filterPath)
	defer C.free(unsafe.Pointer(cpath))
	for _, pw := range append([]string{""}, passwords...) {
		cpw := C.CString(pw)
		var out unsafe.Pointer
		var n C.long
		rc := C.applyFilter(cdata, C.long(len(data)), cpath, cpw, &out, &n)
		clear(unsafe.Slice((*byte)(unsafe.Pointer(cpw)), len(pw)))
		C.free(unsafe.Pointer(cpw))
		switch rc {
		case 0:
			res := C.GoBytes(out, C.int(n))
			C.free(out)
			return res, nil
		case 2:
			continue
		case 1:
			return nil, ErrUnreadable
		case 3:
			return nil, ErrNoFilter
		default:
			return nil, errors.New("the Quartz filter could not be applied")
		}
	}
	return nil, ErrLocked
}
