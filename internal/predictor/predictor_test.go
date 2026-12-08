package predictor

import (
	"bytes"
	"testing"
)

func TestUndo(t *testing.T) {
	// Two rows of two RGB pixels: Sub, then Up.
	raw := []byte{1, 10, 20, 30, 1, 1, 1, 2, 5, 5, 5, 0, 0, 0}
	got, err := Undo(raw, 6, 2, 3)
	want := []byte{10, 20, 30, 11, 21, 31, 15, 25, 35, 11, 21, 31}
	if err != nil || !bytes.Equal(got, want) {
		t.Fatalf("%v %v", got, err)
	}
}
