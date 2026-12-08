package history

import (
	"bytes"
	"encoding/csv"
	"os"
	"path/filepath"
	"strconv"
	"testing"
	"time"

	"github.com/Refulgo/esign-app/internal/vault"
)

func TestAddListRemoveClear(t *testing.T) {
	s := Open(t.TempDir(), nil)
	if got := s.List(); len(got) != 0 {
		t.Fatalf("new history has %d entries", len(got))
	}
	ts := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	if err := s.Add(Entry{Action: ActionSign, Document: "a.pdf", Output: "/x/a.signed.pdf", Signer: "Jane", Timestamp: &ts, LTV: true}); err != nil {
		t.Fatal(err)
	}
	if err := s.Add(Entry{Action: ActionValidationData, Document: "b.pdf"}); err != nil {
		t.Fatal(err)
	}
	list := s.List()
	if len(list) != 2 || list[0].Document != "b.pdf" || list[1].Document != "a.pdf" {
		t.Fatalf("not newest first: %+v", list)
	}
	if list[1].ID == "" || list[1].At.IsZero() || list[1].Timestamp == nil || !list[1].Timestamp.Equal(ts) {
		t.Fatalf("entry not kept: %+v", list[1])
	}
	if e, ok := s.Get(list[1].ID); !ok || e.Signer != "Jane" {
		t.Fatalf("Get = %+v, %v", e, ok)
	}
	if err := s.Remove(list[0].ID); err != nil {
		t.Fatal(err)
	}
	if err := s.Remove("unknown"); err != nil {
		t.Fatal(err)
	}
	if list = s.List(); len(list) != 1 || list[0].Document != "a.pdf" {
		t.Fatalf("after remove: %+v", list)
	}
	if err := s.Clear(); err != nil {
		t.Fatal(err)
	}
	if err := s.Clear(); err != nil {
		t.Fatal(err)
	}
	if len(s.List()) != 0 {
		t.Fatal("not cleared")
	}
}

func TestCap(t *testing.T) {
	s := Open(t.TempDir(), nil)
	for i := range keep + 5 {
		s.Add(Entry{Action: ActionSign, Document: string(rune('a' + i%26))})
	}
	if n := len(s.List()); n != keep {
		t.Fatalf("kept %d entries, want %d", n, keep)
	}
}

func TestCorruptFile(t *testing.T) {
	dir := t.TempDir()
	os.WriteFile(filepath.Join(dir, "history.json"), []byte("{not json"), 0o600)
	s := Open(dir, nil)
	if len(s.List()) != 0 {
		t.Fatal("corrupt file read as entries")
	}
	if err := s.Add(Entry{Action: ActionSign}); err != nil {
		t.Fatal(err)
	}
	if len(s.List()) != 1 {
		t.Fatal("corrupt file not replaced")
	}
	st, err := os.Stat(filepath.Join(dir, "history.json"))
	if err != nil || st.Mode().Perm() != 0o600 {
		t.Fatalf("history file mode %v, %v", st.Mode(), err)
	}
}

func TestCSV(t *testing.T) {
	s := Open(t.TempDir(), nil)
	s.Add(Entry{Action: ActionSign, Document: "=cmd.pdf", Signer: `Doe, "J"`, Certify: 2, Locked: true})
	var buf bytes.Buffer
	if err := s.CSV(&buf); err != nil {
		t.Fatal(err)
	}
	rows, err := csv.NewReader(&buf).ReadAll()
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 2 {
		t.Fatalf("%d rows", len(rows))
	}
	r := rows[1]
	if r[2] != "'=cmd.pdf" || r[4] != `Doe, "J"` || r[11] != "P2" || r[12] != "yes" || r[14] != "no" {
		t.Fatalf("row = %q", r)
	}
}

func TestPage(t *testing.T) {
	s := Open(t.TempDir(), nil)
	for i := range 5 {
		if err := s.Add(Entry{Document: strconv.Itoa(i)}); err != nil {
			t.Fatal(err)
		}
	}
	got, total, _ := s.Page(1, 2)
	if total != 5 || len(got) != 2 || got[0].Document != "3" || got[1].Document != "2" {
		t.Fatalf("Page(1, 2) = %+v, %d", got, total)
	}
	if got, total, _ := s.Page(4, 10); total != 5 || len(got) != 1 {
		t.Fatalf("last page = %+v, %d", got, total)
	}
	if got, _, _ := s.Page(9, 10); len(got) != 0 {
		t.Fatalf("past the end = %+v", got)
	}
}

func TestSealed(t *testing.T) {
	dir := t.TempDir()
	key := func() ([]byte, error) { return bytes.Repeat([]byte{1}, 32), nil }
	s := Open(dir, vault.New(key))
	if err := s.Add(Entry{Document: "Popescu contract.pdf", Signer: "Ion Popescu"}); err != nil {
		t.Fatal(err)
	}
	raw, _ := os.ReadFile(filepath.Join(dir, "history.json"))
	if bytes.Contains(raw, []byte("Popescu")) {
		t.Fatal("history.json is readable")
	}
	if got := Open(dir, vault.New(key)).List(); len(got) != 1 || got[0].Signer != "Ion Popescu" {
		t.Fatalf("read back %+v", got)
	}
}
