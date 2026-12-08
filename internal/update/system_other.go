//go:build !darwin

package update

// SystemVersion is the running macOS version: unknown elsewhere.
func SystemVersion() string { return "" }
