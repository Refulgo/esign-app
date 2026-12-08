// Package erase removes everything the app keeps on disk, so it can be
// uninstalled cleanly. The app's own folders are in use while it runs (the
// log is open, the webview holds its storage), so the removal is done by a
// detached shell that waits for the app's process to exit.
package erase

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
)

// Plan is what to remove once the app has exited.
type Plan struct {
	Domains []string // preference domains, for `defaults delete`
	Paths   []string // files and folders
}

// For lists the data of the app: its state and log folders, and what macOS
// and the webview keep under each name the app runs as. names are the
// bundle identifier and, for a binary run outside its .app bundle, the
// executable's name (WebKit then uses that instead).
func For(home, stateDir, logDir string, names ...string) (Plan, error) {
	lib := filepath.Join(home, "Library")
	p := Plan{Paths: []string{stateDir, logDir}}
	for _, n := range names {
		if n == "" || strings.ContainsRune(n, '/') || n == "." || n == ".." {
			continue
		}
		p.Domains = append(p.Domains, n)
		p.Paths = append(p.Paths,
			filepath.Join(lib, "WebKit", n),
			filepath.Join(lib, "Caches", n),
			filepath.Join(lib, "HTTPStorages", n),
			filepath.Join(lib, "HTTPStorages", n+".binarycookies"),
			filepath.Join(lib, "Saved Application State", n+".savedState"),
			filepath.Join(lib, "Preferences", n+".plist"),
		)
	}
	// Only the app's own entries inside ~/Library, never Library or one of
	// its top folders themselves.
	for _, path := range p.Paths {
		rel, err := filepath.Rel(lib, filepath.Clean(path))
		if err != nil || !filepath.IsAbs(path) || strings.HasPrefix(rel, "..") || !strings.Contains(rel, string(filepath.Separator)) {
			return Plan{}, fmt.Errorf("refusing to erase %q", path)
		}
	}
	return p, nil
}

// Names are the names the running app's data is kept under: bundleID, plus
// the executable's name when it does not run from a .app bundle.
func Names(bundleID string) []string {
	names := []string{bundleID}
	if exe, err := os.Executable(); err == nil && !strings.Contains(exe, ".app/Contents/MacOS/") {
		names = append(names, filepath.Base(exe))
	}
	return names
}

// script waits for the process $1 to exit, deletes the preference domains
// up to "--", then removes the paths after it.
const script = `pid=$1; shift
while kill -0 "$pid" 2>/dev/null; do sleep 0.2; done
sleep 1
while [ $# -gt 0 ] && [ "$1" != "--" ]; do defaults delete "$1" >/dev/null 2>&1; shift; done
shift
rm -rf -- "$@"`

// After starts the removal of p, to run once process pid has exited. The
// shell is detached, so it outlives the app.
func After(pid int, p Plan) error {
	if len(p.Paths) == 0 {
		return errors.New("nothing to erase")
	}
	args := append([]string{"-c", script, "erase", strconv.Itoa(pid)}, p.Domains...)
	args = append(append(args, "--"), p.Paths...)
	cmd := exec.Command("/bin/sh", args...)
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	if err := cmd.Start(); err != nil {
		return err
	}
	return cmd.Process.Release()
}
