// Package printing prints PDF files with macOS PDFKit, so the native print
// dialog shows the document's pages (Wails' Window.Print would print the app UI).
package printing

/*
#cgo CFLAGS: -x objective-c
#cgo LDFLAGS: -framework Cocoa -framework PDFKit
#import <Cocoa/Cocoa.h>
#import <PDFKit/PDFKit.h>
#include <stdlib.h>

// printDoc shows the print panel for doc, titled title, as a sheet on the
// key window when there is one. Must run on the main thread. Returns 0 on
// success.
static int printDoc(PDFDocument *doc, NSString *title) {
	@autoreleasepool {
		if (doc == nil) return 1;
		NSPrintInfo *info = [[NSPrintInfo sharedPrintInfo] copy];
		[info setJobDisposition:NSPrintSpoolJob];
		NSPrintOperation *op = [doc printOperationForPrintInfo:info scalingMode:kPDFPrintPageScaleToFit autoRotate:YES];
		if (op == nil) return 2;
		[op setShowsPrintPanel:YES];
		[op setShowsProgressPanel:YES];
		[op setJobTitle:title];
		NSWindow *w = [NSApp keyWindow];
		if (w == nil) w = [NSApp mainWindow];
		if (w != nil) {
			[op runOperationModalForWindow:w delegate:nil didRunSelector:nil contextInfo:NULL];
		} else {
			[op runOperation];
		}
		return 0;
	}
}

// printPDFData prints a PDF held in memory, titled title; the data (from
// malloc) becomes the document's, freed with it. passwords (one per line)
// unlock an encrypted document, and its printing when it is restricted.
static int printPDFData(void *data, long length, const char *title, const char *passwords) {
	NSData *bytes = [NSData dataWithBytesNoCopy:data length:length freeWhenDone:YES];
	// Not released: the print sheet runs asynchronously and keeps using it.
	PDFDocument *doc = [[PDFDocument alloc] initWithData:bytes];
	// A document that forbids printing has no print operation until its
	// permissions password unlocks it, even when it opens without one.
	if (doc != nil && (doc.isLocked || !doc.allowsPrinting)) {
		for (NSString *pw in [[NSString stringWithUTF8String:passwords] componentsSeparatedByString:@"\n"]) {
			if (pw.length > 0 && [doc unlockWithPassword:pw] && doc.allowsPrinting) break;
		}
		if (doc.isLocked) return 3;
	}
	return printDoc(doc, [NSString stringWithUTF8String:title]);
}
*/
import "C"

import (
	"fmt"
	"strings"
	"unsafe"

	"github.com/wailsapp/wails/v3/pkg/application"
)

// PrintPDFData opens the native print dialog for a PDF held in memory,
// titled title (a document's name without its extension); passwords
// unlock it when it has an open password.
func PrintPDFData(data []byte, title string, passwords ...string) error {
	if len(data) == 0 {
		return fmt.Errorf("nothing to print")
	}
	ctitle := C.CString(title)
	defer C.free(unsafe.Pointer(ctitle))
	pws := strings.Join(passwords, "\n")
	cpws := C.CString(pws)
	defer func() {
		clear(unsafe.Slice((*byte)(unsafe.Pointer(cpws)), len(pws)))
		C.free(unsafe.Pointer(cpws))
	}()
	cdata := C.CBytes(data) // freed by printPDFData's NSData
	var rc C.int
	application.InvokeSync(func() { rc = C.printPDFData(cdata, C.long(len(data)), ctitle, cpws) })
	return result(rc, title)
}

func result(rc C.int, name string) error {
	switch rc {
	case 0:
		return nil
	case 1:
		return fmt.Errorf("could not open %s for printing", name)
	case 3:
		return fmt.Errorf("%s is protected with a password", name)
	default:
		return fmt.Errorf("could not prepare printing (code %d)", int(rc))
	}
}
