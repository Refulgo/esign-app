package pdfwrite

import (
	"strings"
	"testing"
)

func TestEncoder(t *testing.T) {
	e := NewEncoder()
	got := e.Encode("Bălțătești, Iași é ✓")
	// ă, ț, ș take codes 1, 2, 3 (each once); é stays WinAnsi; ✓ has no glyph.
	want := []byte{'B', 1, 'l', 2, 1, 't', 'e', 3, 't', 'i', ',', ' ', 'I', 'a', 3, 'i', ' ', 0xE9, ' ', '?'}
	if string(got) != string(want) {
		t.Fatalf("encoded %q, want %q", got, want)
	}
	if r := e.Resources(); !strings.Contains(r, "/Differences [1 /abreve /tcommaaccent /scommaaccent]") || !strings.Contains(r, "/BaseEncoding /WinAnsiEncoding") {
		t.Fatalf("resources: %s", r)
	}
	// Widths come from the table for the extra letters: ă 556, ș 500.
	if w := e.Width([]byte{1, 3}); w != 1.056 {
		t.Fatalf("width %v", w)
	}
	if l := Literal([]byte{'(', 1, ')'}); l != `(\(\001\))` {
		t.Fatalf("literal %s", l)
	}
	// Plain text keeps the plain WinAnsi font.
	if r := NewEncoder(); !strings.Contains(r.Resources(), "/Encoding /WinAnsiEncoding >>") {
		t.Fatalf("plain resources: %s", r.Resources())
	}
}

// Letters past the 31 extra codes fall back to their base letter.
func TestEncoderFull(t *testing.T) {
	e := NewEncoder()
	var all []rune
	for r := range latinExtended {
		all = append(all, r)
	}
	out := e.Encode(string(all))
	if len(e.names) != lastCode-firstCode+1 {
		t.Fatalf("%d codes used", len(e.names))
	}
	for _, c := range out {
		if c == '?' {
			t.Fatalf("a letter became ? in %q", out)
		}
	}
}
