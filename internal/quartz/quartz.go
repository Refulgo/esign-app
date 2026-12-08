package quartz

import (
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
)

var (
	// ErrUnreadable says PDFKit cannot read the document.
	ErrUnreadable = errors.New("the document cannot be read")
	// ErrLocked says none of the passwords opens the document.
	ErrLocked = errors.New("the document is locked")
	// ErrNoFilter says the filter file cannot be read.
	ErrNoFilter = errors.New("the Quartz filter cannot be read")
	// ErrUnsupported says Quartz filters are not available (not macOS).
	ErrUnsupported = errors.New("Quartz filters are only available on macOS")
)

// Filter is a Quartz filter file.
type Filter struct {
	Name string `json:"name"` // as Preview names it: the file's name
	Path string `json:"path"`
}

// skipped are filters that do not make a smaller or plainer copy.
var skipped = []string{"Create Generic PDFX-3 Document"}

// Filters lists the Quartz filters of the system and of the user
// (~/Library/Filters), by name.
func Filters() []Filter {
	dirs := []string{"/System/Library/Filters", "/Library/Filters"}
	if home, err := os.UserHomeDir(); err == nil {
		dirs = append(dirs, filepath.Join(home, "Library", "Filters"))
	}
	out := []Filter{}
	seen := map[string]bool{}
	for _, dir := range dirs {
		entries, _ := os.ReadDir(dir)
		for _, e := range entries {
			name, ok := strings.CutSuffix(e.Name(), ".qfilter")
			if !ok || seen[name] || slices.Contains(skipped, name) {
				continue
			}
			seen[name] = true
			out = append(out, Filter{Name: name, Path: filepath.Join(dir, e.Name())})
		}
	}
	slices.SortFunc(out, func(a, b Filter) int { return strings.Compare(a.Name, b.Name) })
	return out
}

// Allowed reports whether path is one of the filters Filters lists: the
// only ones applied.
func Allowed(path string) bool {
	return slices.ContainsFunc(Filters(), func(f Filter) bool { return f.Path == path })
}
