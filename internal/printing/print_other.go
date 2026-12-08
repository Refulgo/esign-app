//go:build !darwin

package printing

import "errors"

// PrintPDFData is macOS-only (PDFKit). This file lets the module build on
// other systems, such as the Linux runner that GitHub's code scanning uses.
func PrintPDFData([]byte, string, ...string) error {
	return errors.New("printing is only supported on macOS")
}
