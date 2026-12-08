package fonts

import (
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
)

// The fonts installed on the system, found by family name: the font
// folders are read once (each file's table directory and names only), and
// a face's file is read when it is first used.

// fontRef is where a face is: its file and its index in a collection.
type fontRef struct {
	path  string
	index int
}

// Family is an installed family's styles: regular, bold, italic and bold
// italic (any may be missing).
type Family struct {
	Name   string
	styles [4]*fontRef

	once  [4]sync.Once
	faces [4]*Face
}

// style indexes a family's styles.
func style(bold, italic bool) int {
	s := 0
	if bold {
		s |= 1
	}
	if italic {
		s |= 2
	}
	return s
}

// Face is the family's face in a style: the closest one it has (bold
// italic → bold → italic → regular), nil when none can be read or
// embedded.
func (fm *Family) Face(bold, italic bool) *Face {
	want := style(bold, italic)
	for _, s := range []int{want, want &^ 2, want &^ 1, 0} {
		if f := fm.load(s); f != nil {
			return f
		}
	}
	return nil
}

func (fm *Family) load(s int) *Face {
	ref := fm.styles[s]
	if ref == nil {
		return nil
	}
	fm.once[s].Do(func() {
		data, err := os.ReadFile(ref.path)
		if err != nil {
			return
		}
		if f, err := Parse(data, ref.index); err == nil && f.Embeddable {
			fm.faces[s] = f
		}
	})
	return fm.faces[s]
}

var system struct {
	once     sync.Once
	families map[string]*Family // by lower-case name
}

// Lookup finds an installed family by name (case ignored), nil when none
// is installed or none of its faces is TrueType.
func Lookup(name string) *Family {
	system.once.Do(func() { system.families = scan(Dirs()) })
	fm := system.families[strings.ToLower(strings.TrimSpace(name))]
	if fm == nil || fm.Face(false, false) == nil {
		return nil
	}
	return fm
}

// Dirs are the folders fonts are installed in, the user's first.
func Dirs() []string {
	home, _ := os.UserHomeDir()
	switch runtime.GOOS {
	case "darwin":
		return []string{filepath.Join(home, "Library/Fonts"), "/Library/Fonts", "/System/Library/Fonts", "/System/Library/Fonts/Supplemental"}
	case "windows":
		return []string{filepath.Join(os.Getenv("LOCALAPPDATA"), `Microsoft\Windows\Fonts`), filepath.Join(os.Getenv("WINDIR"), "Fonts")}
	}
	return []string{filepath.Join(home, ".local/share/fonts"), filepath.Join(home, ".fonts"), "/usr/local/share/fonts", "/usr/share/fonts"}
}

// maxScan bounds the font files read from the folders.
const maxScan = 5000

// scan reads the families of the TrueType fonts in dirs (and their
// subfolders); the first face found for a family's style is kept.
func scan(dirs []string) map[string]*Family {
	out := map[string]*Family{}
	files := 0
	for _, dir := range dirs {
		filepath.WalkDir(dir, func(path string, d fs.DirEntry, err error) error {
			if err != nil || d.IsDir() || files >= maxScan {
				return nil
			}
			switch strings.ToLower(filepath.Ext(path)) {
			case ".ttf", ".ttc", ".otf":
			default:
				return nil
			}
			files++
			for i, h := range headers(path) {
				key := strings.ToLower(h.family)
				fm := out[key]
				if fm == nil {
					fm = &Family{Name: h.family}
					out[key] = fm
				}
				if s := style(h.bold, h.italic); fm.styles[s] == nil {
					fm.styles[s] = &fontRef{path, i}
				}
			}
			return nil
		})
	}
	return out
}

// header is what scan reads of a face: its family and style.
type header struct {
	family       string
	bold, italic bool
}

// headers reads the faces of a font file (several in a collection);
// faces that are not TrueType have no family.
func headers(path string) map[int]header {
	f, err := os.Open(path)
	if err != nil {
		return nil
	}
	defer f.Close()
	read := func(off int64, n int) []byte {
		if n <= 0 || n > 4<<20 {
			return nil
		}
		b := make([]byte, n)
		if _, err := f.ReadAt(b, off); err != nil && err != io.EOF {
			return nil
		}
		return b
	}
	top := read(0, 12)
	if top == nil {
		return nil
	}
	offsets := []int64{0}
	if string(top[:4]) == "ttcf" {
		n := int(be.Uint32(top[8:]))
		if n > 256 {
			return nil
		}
		dir := read(12, 4*n)
		if dir == nil {
			return nil
		}
		offsets = offsets[:0]
		for i := range n {
			offsets = append(offsets, int64(be.Uint32(dir[4*i:])))
		}
	}
	out := map[int]header{}
	for i, off := range offsets {
		h := read(off, 12)
		if h == nil || (be.Uint32(h) != 0x00010000 && be.Uint32(h) != 0x74727565) {
			continue
		}
		n := int(be.Uint16(h[4:]))
		dir := read(off+12, 16*n)
		if dir == nil {
			continue
		}
		tables := map[string][2]int64{}
		for k := range n {
			rec := dir[16*k:]
			tables[string(rec[:4])] = [2]int64{int64(be.Uint32(rec[8:])), int64(be.Uint32(rec[12:]))}
		}
		if _, ok := tables["glyf"]; !ok {
			continue
		}
		nt, ok := tables["name"]
		head, ok2 := tables["head"]
		if !ok || !ok2 {
			continue
		}
		family, _, _ := names(read(nt[0], int(nt[1])))
		hb := read(head[0], 54)
		if family == "" || hb == nil {
			continue
		}
		mac := be.Uint16(hb[44:])
		out[i] = header{family, mac&1 != 0, mac&2 != 0}
	}
	return out
}
