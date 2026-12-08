package vault

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func key() ([]byte, error) { return bytes.Repeat([]byte{7}, 32), nil }

func TestRoundTrip(t *testing.T) {
	dir := t.TempDir()
	v := New(key)
	p := filepath.Join(dir, "history.json")
	if err := v.WriteJSON(p, []string{"Contract – Popescu.pdf"}); err != nil {
		t.Fatal(err)
	}
	raw, _ := os.ReadFile(p)
	if !sealed(raw) || bytes.Contains(raw, []byte("Popescu")) {
		t.Fatalf("not sealed: %q", raw)
	}
	if fi, _ := os.Stat(p); fi.Mode().Perm() != 0o600 {
		t.Errorf("mode %v", fi.Mode())
	}
	var got []string
	v.ReadJSON(p, &got)
	if len(got) != 1 || got[0] != "Contract – Popescu.pdf" {
		t.Fatalf("read %v", got)
	}
	// Under another name (swapped files), or with another key: refused.
	other := filepath.Join(dir, "recent.json")
	os.WriteFile(other, raw, 0o600)
	if _, err := v.Read(other); !errors.Is(err, ErrDamaged) {
		t.Errorf("swapped file: %v", err)
	}
	w := New(func() ([]byte, error) { return bytes.Repeat([]byte{8}, 32), nil })
	if _, err := w.Read(p); !errors.Is(err, ErrDamaged) {
		t.Errorf("other key: %v", err)
	}
}

func TestPlainFileRead(t *testing.T) {
	p := filepath.Join(t.TempDir(), "recent.json")
	os.WriteFile(p, []byte(`["a.pdf"]`), 0o600)
	if b, err := New(key).Read(p); err != nil || string(b) != `["a.pdf"]` {
		t.Fatalf("plain file read as %q, %v", b, err)
	}
}

func TestLocked(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "history.json")
	if err := New(key).Write(p, []byte("[]")); err != nil {
		t.Fatal(err)
	}
	calls := 0
	v := New(func() ([]byte, error) { calls++; return nil, errors.New("denied") })
	if _, err := v.Read(p); !errors.Is(err, ErrLocked) {
		t.Errorf("read: %v", err)
	}
	if err := v.Write(p, []byte("plain")); !errors.Is(err, ErrLocked) {
		t.Errorf("write: %v", err)
	}
	if raw, _ := os.ReadFile(p); !sealed(raw) {
		t.Error("the sealed file was replaced")
	}
	if calls != 1 {
		t.Errorf("key asked %d times", calls)
	}
}

func TestNilVaultIsPlain(t *testing.T) {
	var v *Vault
	p := filepath.Join(t.TempDir(), "a.json")
	if err := v.WriteJSON(p, 1); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(p); string(b) != "1" {
		t.Fatalf("%q", b)
	}
}

// A sealed file that does not open with the key is reported, and set
// aside so the next write cannot replace it.
func TestDamagedIsSetAside(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "history.json")
	if err := New(key).WriteJSON(p, []int{1}); err != nil {
		t.Fatal(err)
	}
	other := New(func() ([]byte, error) { return bytes.Repeat([]byte{9}, 32), nil })
	var got []int
	if err := other.ReadJSON(p, &got); !errors.Is(err, ErrDamaged) || got != nil {
		t.Fatalf("ReadJSON = %v, %v", got, err)
	}
	if err := SetAside(p); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(p); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("the damaged file is still in place")
	}
	aside, _ := filepath.Glob(p + ".unreadable-*")
	if len(aside) != 1 {
		t.Fatalf("set aside: %v", aside)
	}
	if err := other.ReadJSON(filepath.Join(dir, "missing.json"), &got); err != nil {
		t.Errorf("missing file: %v", err)
	}
}
