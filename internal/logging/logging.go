// Package logging writes Refulgo eSign's log: errors, recovered panics, trusted
// list refreshes and signing outcomes, as JSON lines in
// ~/Library/Logs/Refulgo eSign/refulgo-esign.log (rotated: five files of 1 MB).
//
// What is logged is codes, steps and file names. Never PINs, passwords,
// certificate holders' personal data or document content: callers pass
// only those fields, and log the base name of files.
package logging

import (
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"sync"

	"github.com/Refulgo/esign-app/internal/product"
)

const (
	fileName = "refulgo-esign.log"
	maxSize  = 1 << 20 // bytes per file
	keep     = 5       // files, the current one included
)

// Dir is where the log lives: ~/Library/Logs/Refulgo eSign.
func Dir() (string, error) {
	home, err := os.UserHomeDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(home, "Library", "Logs", product.Name), nil
}

// Path is the current log file in Dir.
func Path() (string, error) {
	dir, err := Dir()
	return filepath.Join(dir, fileName), err
}

// Log is the open log: Close it when the app quits.
type Log struct {
	io.Closer
	out io.Writer
}

// Logger is a logger writing to the log from level up (Wails' own logger
// takes warnings only: it reports every asset request as information).
func (l *Log) Logger(level slog.Level) *slog.Logger {
	return slog.New(slog.NewJSONHandler(l.out, &slog.HandlerOptions{Level: level, ReplaceAttr: scrubErrors}))
}

// Setup makes slog's default logger (and the standard log package) write to
// the log file in dir, echoed to stderr.
func Setup(dir string) (*Log, error) {
	w, err := openRotating(dir)
	if err != nil {
		return nil, err
	}
	l := &Log{Closer: w, out: io.MultiWriter(w, os.Stderr)}
	logger := l.Logger(slog.LevelInfo)
	slog.SetDefault(logger)
	log.SetFlags(0)
	log.SetOutput(&lineWriter{logger})
	return l, nil
}

// lineWriter turns standard log lines into slog warnings.
type lineWriter struct{ l *slog.Logger }

func (w *lineWriter) Write(p []byte) (int, error) {
	msg := string(p)
	if n := len(msg); n > 0 && msg[n-1] == '\n' {
		msg = msg[:n-1]
	}
	w.l.Warn(msg)
	return len(p), nil
}

// rotating is a log file that starts afresh past maxSize, keeping the older
// files as refulgo-esign.log.1 (newest) to refulgo-esign.log.4.
type rotating struct {
	mu   sync.Mutex
	path string
	f    *os.File
	size int64
}

// openRotating opens (appending to) the log file in dir, creating the folder.
func openRotating(dir string) (*rotating, error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	w := &rotating{path: filepath.Join(dir, fileName)}
	if err := w.open(); err != nil {
		return nil, err
	}
	return w, nil
}

func (w *rotating) open() error {
	f, err := os.OpenFile(w.path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return err
	}
	st, err := f.Stat()
	if err != nil {
		return errors.Join(err, f.Close())
	}
	w.f, w.size = f, st.Size()
	return nil
}

func (w *rotating) Write(p []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.f == nil {
		return 0, os.ErrClosed
	}
	if w.size > 0 && w.size+int64(len(p)) > maxSize {
		if err := w.rotate(); err != nil {
			return 0, err
		}
	}
	n, err := w.f.Write(p)
	w.size += int64(n)
	return n, err
}

func (w *rotating) rotate() error {
	w.f.Close()
	os.Remove(fmt.Sprintf("%s.%d", w.path, keep-1))
	for i := keep - 2; i >= 1; i-- {
		os.Rename(fmt.Sprintf("%s.%d", w.path, i), fmt.Sprintf("%s.%d", w.path, i+1))
	}
	os.Rename(w.path, w.path+".1")
	return w.open()
}

func (w *rotating) Close() error {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.f == nil {
		return nil
	}
	err := w.f.Close()
	w.f = nil
	return err
}

// scrubErrors logs errors by errText.
func scrubErrors(_ []string, a slog.Attr) slog.Attr {
	if err, ok := a.Value.Any().(error); ok && a.Value.Kind() == slog.KindAny {
		return slog.String(a.Key, errText(err))
	}
	return a
}

// errText is err's message for the log, with the paths of file errors cut
// to their base name: a full path holds the user's name and folders.
func errText(err error) string {
	if err == nil {
		return ""
	}
	msg := err.Error()
	var walk func(error)
	walk = func(e error) {
		var paths []string
		switch e := e.(type) {
		case *fs.PathError:
			paths = []string{e.Path}
		case *os.LinkError:
			paths = []string{e.Old, e.New}
		}
		for _, p := range paths {
			if p != "" && strings.ContainsRune(p, filepath.Separator) {
				msg = strings.ReplaceAll(msg, p, filepath.Base(p))
			}
		}
		switch u := e.(type) {
		case interface{ Unwrap() error }:
			if next := u.Unwrap(); next != nil {
				walk(next)
			}
		case interface{ Unwrap() []error }:
			for _, next := range u.Unwrap() {
				walk(next)
			}
		}
	}
	walk(err)
	return msg
}
