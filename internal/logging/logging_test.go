package logging

import (
	"bytes"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestRotation(t *testing.T) {
	dir := t.TempDir()
	w, err := openRotating(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer w.Close()
	line := bytes.Repeat([]byte("x"), 1000)
	line[len(line)-1] = '\n'
	for i := 0; i < 7*1100; i++ { // about 7.5 MB: more than the five files hold
		if _, err := w.Write(line); err != nil {
			t.Fatal(err)
		}
	}
	files, _ := filepath.Glob(filepath.Join(dir, "refulgo-esign.log*"))
	if len(files) != keep {
		t.Fatalf("%d files: %v", len(files), files)
	}
	for _, f := range files {
		st, _ := os.Stat(f)
		if st.Size() > maxSize || st.Mode().Perm() != 0o600 {
			t.Errorf("%s: %d bytes, mode %v", f, st.Size(), st.Mode().Perm())
		}
	}
	if _, err := os.Stat(fmt.Sprintf("%s.%d", filepath.Join(dir, "refulgo-esign.log"), keep)); !os.IsNotExist(err) {
		t.Error("kept more than", keep, "files")
	}
}

func TestLoggedErrorsHaveNoFullPaths(t *testing.T) {
	_, err := os.Open("/Users/someone/Documents/contract.pdf")
	wrapped := fmt.Errorf("signing: %w", errors.Join(errors.New("other"), err))
	var buf bytes.Buffer
	(&Log{out: &buf}).Logger(slog.LevelInfo).Error("sign", "err", wrapped)
	got := buf.String()
	if strings.Contains(got, "someone") || !strings.Contains(got, "contract.pdf") {
		t.Fatalf("Err = %q", got)
	}
	if errText(nil) != "" {
		t.Fatal("nil error")
	}
}
