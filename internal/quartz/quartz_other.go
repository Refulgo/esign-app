//go:build !darwin

package quartz

// Available reports whether Quartz filters can be applied here.
const Available = false

// Apply is not available outside macOS.
func Apply(data []byte, filterPath string, passwords ...string) ([]byte, error) {
	return nil, ErrUnsupported
}
