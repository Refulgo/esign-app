package xfa

import (
	"testing"

	"github.com/Refulgo/esign-app/internal/fonts"
)

// Myriad Pro is never used, installed or not, and Helvetica is the
// viewer's own: both are drawn in Helvetica.
func TestFamilyOf(t *testing.T) {
	for _, tf := range []string{"Myriad Pro", "myriad pro cond", "Helvetica", "Helvetica Neue", ""} {
		if familyOf(tf) != nil {
			t.Errorf("%q is drawn in an installed font", tf)
		}
	}
	if fonts.Lookup("Times New Roman") == nil {
		t.Skip("Times New Roman is not installed")
	}
	if fm := familyOf("Times New Roman"); fm == nil || fm.Face(true, false) == nil {
		t.Error("Times New Roman is not drawn in its font")
	}
}
