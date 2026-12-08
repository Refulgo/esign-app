// Package notices collects the licenses of the third-party software
// Refulgo eSign includes: the Go modules compiled into the release binary
// (and Go's own runtime and standard library), the npm packages bundled into
// the frontend, and the font it ships. MIT, BSD and Apache licenses require
// their notices to travel with binaries: the result is shown in Settings ›
// About and copied into the app bundle (task notices, docs/RELEASE.md).
package notices

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
)

// File is the notices file, at the root of the repository; Frontend is the
// copy the frontend bundles.
const (
	File     = "THIRD_PARTY_NOTICES.txt"
	Frontend = "frontend/src/legal/THIRD_PARTY_NOTICES.txt"
)

// BuildTags are the tags of the release build: its package set is the one
// that ships.
const BuildTags = "production"

// Entry is one piece of software and its license files' text.
type Entry struct {
	Name, Version string
	Texts         []string
}

// licenseFile matches the files holding a license or notice.
var licenseFile = regexp.MustCompile(`(?i)^(licen[cs]e|copying|notice|patents)([-._].*)?$`)

// npmBuild are packages listed as development dependencies whose own code
// still ends up in the bundle (not their dependencies'): Tailwind's base
// styles and Vite's preload helper.
var npmBuild = []string{"tailwindcss", "vite"}

// bundledSection starts the part of a build tool's license file that lists
// the licenses of what the tool bundles into itself (Vite), not into the
// app: left out.
const bundledSection = "\n# Licenses of bundled dependencies"

// npmSameAs are packages published without a license file, licensed as the
// Go module named (the same project).
var npmSameAs = map[string]string{"@wailsio/runtime": "github.com/wailsapp/wails/v3"}

// GoModules lists the modules (path and version) compiled into the release
// binary of the main package in root, without root's own module, and their
// directories.
func GoModules(root string) (mods []Entry, dirs []string, err error) {
	// -e: the main package embeds frontend/dist, which a checkout without
	// a frontend build (CI) lacks; its imports, and so the modules, are
	// listed all the same.
	cmd := exec.Command("go", "list", "-e", "-deps", "-tags", BuildTags,
		"-f", "{{if not .Standard}}{{with .Module}}{{if not .Main}}{{.Path}}\t{{.Version}}\t{{if .Replace}}{{.Replace.Dir}}{{else}}{{.Dir}}{{end}}{{end}}{{end}}{{end}}", ".")
	cmd.Dir = root
	cmd.Stderr = os.Stderr
	out, err := cmd.Output()
	if err != nil {
		return nil, nil, fmt.Errorf("go list: %w", err)
	}
	seen := map[string]bool{}
	for _, line := range strings.Split(string(out), "\n") {
		f := strings.Split(line, "\t")
		if len(f) != 3 || seen[f[0]] {
			continue
		}
		seen[f[0]] = true
		mods = append(mods, Entry{Name: f[0], Version: f[1]})
		dirs = append(dirs, f[2])
	}
	return mods, dirs, nil
}

// Collect reads every entry's license files.
func Collect(root string) (golang, js, assets []Entry, err error) {
	mods, dirs, err := GoModules(root)
	if err != nil {
		return nil, nil, nil, err
	}
	texts := map[string][]string{}
	for i := range mods {
		if mods[i].Texts, err = licenses(dirs[i]); err != nil {
			return nil, nil, nil, fmt.Errorf("%s: %w", mods[i].Name, err)
		}
		texts[mods[i].Name] = mods[i].Texts
	}
	goroot, err := exec.Command("go", "env", "GOROOT", "GOVERSION").Output()
	if err != nil {
		return nil, nil, nil, fmt.Errorf("go env: %w", err)
	}
	env := strings.Fields(string(goroot))
	if len(env) != 2 {
		return nil, nil, nil, errors.New("go env: unexpected output")
	}
	// Some installs (Homebrew) keep Go's LICENSE beside GOROOT, which still
	// has its PATENTS.
	std := Entry{Name: "Go (runtime and standard library)", Version: env[1]}
	for _, dir := range []string{env[0], filepath.Dir(env[0])} {
		if hasLicense(dir) {
			if std.Texts, err = licenses(dir); err != nil {
				return nil, nil, nil, err
			}
			break
		}
	}
	if std.Texts == nil {
		return nil, nil, nil, errors.New("Go's LICENSE was not found in or next to GOROOT")
	}
	golang = append([]Entry{std}, mods...)

	if js, err = npm(filepath.Join(root, "frontend"), texts); err != nil {
		return nil, nil, nil, err
	}
	font, err := os.ReadFile(filepath.Join(root, "frontend", "Inter Font License.txt"))
	if err != nil {
		return nil, nil, nil, err
	}
	assets = []Entry{{Name: "Inter (font)", Texts: []string{string(font)}}}
	return golang, js, assets, nil
}

// npm lists the packages the frontend bundles: the production dependencies
// of package.json and theirs, plus npmBuild.
func npm(dir string, goTexts map[string][]string) ([]Entry, error) {
	type pkg struct {
		Version      string            `json:"version"`
		Dependencies map[string]string `json:"dependencies"`
	}
	read := func(path string) (pkg, error) {
		var p pkg
		b, err := os.ReadFile(path)
		if err == nil {
			err = json.Unmarshal(b, &p)
		}
		return p, err
	}
	top, err := read(filepath.Join(dir, "package.json"))
	if err != nil {
		return nil, err
	}
	queue := slices.Sorted(func(yield func(string) bool) {
		for name := range top.Dependencies {
			if !yield(name) {
				return
			}
		}
	})
	seen := map[string]bool{}
	var out []Entry
	for len(queue) > 0 {
		name := queue[0]
		queue = queue[1:]
		if seen[name] {
			continue
		}
		seen[name] = true
		pdir := filepath.Join(dir, "node_modules", filepath.FromSlash(name))
		p, err := read(filepath.Join(pdir, "package.json"))
		if err != nil {
			return nil, fmt.Errorf("%s (run npm install in frontend/): %w", name, err)
		}
		e := Entry{Name: name, Version: p.Version}
		if mod, ok := npmSameAs[name]; ok {
			e.Texts = goTexts[mod]
		} else if e.Texts, err = licenses(pdir); err != nil {
			return nil, fmt.Errorf("%s: %w", name, err)
		}
		out = append(out, e)
		for dep := range p.Dependencies {
			queue = append(queue, dep)
		}
	}
	for _, name := range npmBuild {
		pdir := filepath.Join(dir, "node_modules", name)
		p, err := read(filepath.Join(pdir, "package.json"))
		if err != nil {
			return nil, fmt.Errorf("%s (run npm install in frontend/): %w", name, err)
		}
		texts, err := licenses(pdir)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", name, err)
		}
		for i, t := range texts {
			texts[i], _, _ = strings.Cut(t, bundledSection)
		}
		out = append(out, Entry{Name: name, Version: p.Version, Texts: texts})
	}
	return out, nil
}

// licenses reads the license and notice files at the top of dir.
func licenses(dir string) ([]string, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	var out []string
	for _, e := range entries {
		if e.IsDir() || !licenseFile.MatchString(e.Name()) {
			continue
		}
		b, err := os.ReadFile(filepath.Join(dir, e.Name()))
		if err != nil {
			return nil, err
		}
		out = append(out, string(b))
	}
	if len(out) == 0 {
		return nil, errors.New("no license file")
	}
	return out, nil
}

func hasLicense(dir string) bool {
	entries, _ := os.ReadDir(dir)
	return slices.ContainsFunc(entries, func(e os.DirEntry) bool {
		return strings.HasPrefix(strings.ToUpper(e.Name()), "LICENSE")
	})
}

// Write formats the notices file.
func Write(golang, js, assets []Entry) []byte {
	var b bytes.Buffer
	b.WriteString("THIRD-PARTY SOFTWARE NOTICES\n\n")
	b.WriteString("Refulgo eSign includes the following software, under the licenses that\nfollow. Refulgo eSign itself is licensed under the Apache License 2.0.\n")
	section := func(title string, entries []Entry) {
		entries = slices.Clone(entries)
		slices.SortFunc(entries, func(a, b Entry) int { return strings.Compare(a.Name, b.Name) })
		fmt.Fprintf(&b, "\n\n%s\n%s\n", title, strings.Repeat("#", len(title)))
		for _, e := range entries {
			b.WriteString("\n" + strings.Repeat("=", 80) + "\n")
			b.WriteString(Header(e) + "\n")
			b.WriteString(strings.Repeat("-", 80) + "\n")
			for i, t := range e.Texts {
				if i > 0 {
					b.WriteString("\n")
				}
				b.WriteString(strings.TrimRight(strings.ReplaceAll(t, "\r\n", "\n"), "\n") + "\n")
			}
		}
	}
	section("Go modules", golang)
	section("JavaScript packages", js)
	section("Fonts", assets)
	return b.Bytes()
}

// Header is an entry's title line in the file.
func Header(e Entry) string {
	if e.Version == "" {
		return e.Name
	}
	return e.Name + " " + e.Version
}
