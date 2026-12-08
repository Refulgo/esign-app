//go:build !darwin

package ocr

// Available reports whether text recognition works on this system.
const Available = false

// Vision recognizes text with Apple's Vision, on macOS only.
type Vision struct{}

// NewVision is NewVision on macOS; here every page fails.
func NewVision(data []byte, passwords ...string) *Vision { return &Vision{} }

// Close does nothing.
func (v *Vision) Close() {}

// Page fails: text recognition needs macOS.
func (v *Vision) Page(page int, dpi float64, langs []string) (Page, error) {
	return Page{}, ErrUnsupported
}

// Languages is empty.
func Languages() []string { return nil }
