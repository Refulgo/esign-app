//go:build darwin && keychain

// Run with: go test -tags keychain ./internal/sign/keychain
// It only lists identities (no PIN, nothing written) and prints counts.
package keychain

import (
	"testing"

	"github.com/Refulgo/esign-app/internal/sign"
)

func TestList(t *testing.T) {
	ids, err := List()
	if err != nil {
		t.Fatal(err)
	}
	counts := map[string]int{}
	for _, id := range ids {
		counts[id.Source]++
		if id.Cert == nil || id.ID != ID(id.Cert) {
			t.Errorf("bad candidate %q", id.ID)
		}
	}
	t.Logf("token identities: %d, keychain identities: %d", counts[sign.SourceToken], counts[sign.SourceKeychain])
}
