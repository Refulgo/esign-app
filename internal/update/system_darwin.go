package update

import "syscall"

// SystemVersion is the running macOS version ("14.5"), "" when unknown.
func SystemVersion() string {
	v, err := syscall.Sysctl("kern.osproductversion")
	if err != nil {
		return ""
	}
	return v
}
