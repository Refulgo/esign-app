// Package macos is Refulgo eSign's place in macOS: the default app for PDF
// documents, the share menu and Mail, the Services menu items Finder
// shows for PDF files ("Sign with Refulgo eSign", "Verify Signatures with RDS
// eSign"), and Continuity Camera's sketches from an iPhone or iPad. The AppKit code is in macos_darwin.m; other systems get the
// stubs in macos_other.go.
package macos

/*
#cgo CFLAGS: -x objective-c -fobjc-arc
#cgo LDFLAGS: -framework Cocoa -framework UniformTypeIdentifiers -framework ImageIO
#include <stdlib.h>
#include "macos_darwin.h"
*/
import "C"

import (
	"errors"
	"path/filepath"
	"strings"
	"sync"
	"unsafe"

	"github.com/wailsapp/wails/v3/pkg/application"
)

// DefaultPDFApp is the app that opens PDF documents: its bundle id and
// name ("" when none is set).
func DefaultPDFApp() (bundleID, name string) {
	c := C.rds_default_pdf_app()
	if c == nil {
		return "", ""
	}
	defer C.free(unsafe.Pointer(c))
	id, path, _ := strings.Cut(C.GoString(c), "\n")
	return id, strings.TrimSuffix(filepath.Base(path), ".app")
}

// SetDefaultPDFApp makes the app with bundleID open PDF documents (this
// app's own bundle when bundleID is its own and it runs from one). macOS
// asks the user to confirm; ErrKept when they keep the current app. It
// blocks until they answer, so it must not run on the main thread.
func SetDefaultPDFApp(bundleID string) error {
	c := C.CString(bundleID)
	defer C.free(unsafe.Pointer(c))
	switch C.rds_set_default_pdf_app(c) {
	case 0:
		return nil
	case 1:
		return ErrAppNotFound
	case 3:
		return ErrKept
	}
	return errors.New("macOS could not change the default app for PDF documents")
}

// Share shows the share menu for the file at path, below the rectangle
// r (x, y, w, h from the window content's top-left corner, as the page
// measures it).
func Share(path string, r Rect) error {
	c := C.CString(path)
	defer C.free(unsafe.Pointer(c))
	var rc C.int
	application.InvokeSync(func() { rc = C.rds_share(c, C.double(r.X), C.double(r.Y), C.double(r.W), C.double(r.H)) })
	if rc != 0 {
		return errors.New("there is no window to show the share menu in")
	}
	return nil
}

// Email starts a Mail message with the file at path attached.
func Email(path string) error {
	c := C.CString(path)
	defer C.free(unsafe.Pointer(c))
	var rc C.int
	application.InvokeSync(func() { rc = C.rds_email(c) })
	if rc != 0 {
		return ErrNoMail
	}
	return nil
}

var services struct {
	sync.Mutex
	handle func(intent string, paths []string)
}

// RegisterServices answers the Services menu items with handle (intent
// "sign" or "verify", the files chosen), called on a goroutine of its own;
// the app is brought forward first. Call it before the application runs,
// so a request that launches it is answered too.
func RegisterServices(handle func(intent string, paths []string)) {
	services.Lock()
	services.handle = handle
	services.Unlock()
	C.rds_register_services()
}

//export goServiceRequest
func goServiceRequest(intent *C.char, paths **C.char, n C.int) {
	list := make([]string, 0, int(n))
	for _, p := range unsafe.Slice(paths, int(n)) {
		list = append(list, C.GoString(p))
	}
	in := C.GoString(intent)
	services.Lock()
	h := services.handle
	services.Unlock()
	if h != nil {
		go h(in, list)
	}
}

var sketch struct {
	sync.Mutex
	done func(Sketch, error)
}

// SketchMenu shows the Continuity Camera menu (the iPhones and iPads near
// by, each with "Add Sketch") below the rectangle r of the window's
// content. done is called on a goroutine of its own: with the picture
// the device sends, or ErrSketchCancelled when the menu closes with nothing
// seen chosen (and again with the picture, should a device answer later).
// A device's sheet can be cancelled on the Mac without telling the app:
// done is then never called (a later SketchMenu replaces it).
func SketchMenu(r Rect, done func(Sketch, error)) error {
	sketch.Lock()
	sketch.done = done
	sketch.Unlock()
	var rc C.int
	application.InvokeSync(func() { rc = C.rds_sketch_menu(C.double(r.X), C.double(r.Y), C.double(r.W), C.double(r.H)) })
	if rc != 0 {
		sketch.Lock()
		sketch.done = nil
		sketch.Unlock()
		if rc == 2 {
			return errors.New("the window could not take the device's drawing")
		}
		return errors.New("there is no window to show the menu in")
	}
	return nil
}

//export goSketchResult
func goSketchResult(data *C.uchar, w, h, code C.int) {
	var s Sketch
	var err error
	switch code {
	case 0:
		s = Sketch{Gray: C.GoBytes(unsafe.Pointer(data), w*h), Width: int(w), Height: int(h)}
	case 1:
		err = ErrSketchCancelled
	default:
		err = errSketchUnreadable
	}
	sketch.Lock()
	done := sketch.done
	if code != 1 {
		// After "cancelled" a device may still answer (a locked phone, once
		// unlocked): done is kept for it.
		sketch.done = nil
	}
	sketch.Unlock()
	if done != nil {
		go done(s, err)
	}
}

// ExcludeFromBackup keeps the file or folder at path out of backups (Time
// Machine). It marks the item itself: a file replaced by a rename must be
// marked again.
func ExcludeFromBackup(path string) error {
	c := C.CString(path)
	defer C.free(unsafe.Pointer(c))
	if C.rds_exclude_from_backup(c) != 0 {
		return errors.New("the file could not be excluded from backups")
	}
	return nil
}
