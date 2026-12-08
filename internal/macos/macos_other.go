//go:build !darwin

package macos

import "errors"

// The macOS integration is macOS-only. This file lets the module build on
// other systems (the Linux runner GitHub's code scanning uses); keep it in
// step with macos_darwin.go.

var errUnsupported = errors.New("only supported on macOS")

func DefaultPDFApp() (bundleID, name string)                      { return "", "" }
func SetDefaultPDFApp(bundleID string) error                      { return errUnsupported }
func Share(path string, r Rect) error                             { return errUnsupported }
func Email(path string) error                                     { return errUnsupported }
func RegisterServices(handle func(intent string, paths []string)) {}
func SketchMenu(r Rect, done func(Sketch, error)) error           { return errUnsupported }
func TeamID() string                                              { return "" }
func VerifySigned(path, team string) error                        { return errUnsupported }
func ExcludeFromBackup(path string) error                         { return errUnsupported }
