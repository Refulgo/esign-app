package notices

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// The committed notices list every Go module of the release build, at its
// version, and the frontend bundles the same file. When this fails, run
// go run ./internal/notices/cmd/notices (task notices) and commit the result.
func TestNoticesCurrent(t *testing.T) {
	root := filepath.Join("..", "..")
	file, err := os.ReadFile(filepath.Join(root, File))
	if err != nil {
		t.Fatal(err)
	}
	front, err := os.ReadFile(filepath.Join(root, filepath.FromSlash(Frontend)))
	if err != nil || !bytes.Equal(file, front) {
		t.Fatalf("%s differs from %s (%v)", Frontend, File, err)
	}
	mods, _, err := GoModules(root)
	if err != nil {
		t.Fatal(err)
	}
	if len(mods) == 0 {
		t.Fatal("no modules listed")
	}
	for _, m := range mods {
		if !strings.Contains(string(file), "\n"+Header(m)+"\n") {
			t.Errorf("%s is not in %s", Header(m), File)
		}
	}
}
