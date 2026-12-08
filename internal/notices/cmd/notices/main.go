// Command notices writes THIRD_PARTY_NOTICES.txt (and the frontend's copy)
// from the Go modules of the release build and the npm packages the
// frontend bundles. Run it from the repository root, after npm install in
// frontend/ (task notices; task ship runs it):
//
//	go run ./internal/notices/cmd/notices
package main

import (
	"fmt"
	"os"
	"path/filepath"

	"github.com/Refulgo/esign-app/internal/notices"
)

func main() {
	golang, js, assets, err := notices.Collect(".")
	check(err)
	out := notices.Write(golang, js, assets)
	for _, path := range []string{notices.File, filepath.FromSlash(notices.Frontend)} {
		check(os.MkdirAll(filepath.Dir(path), 0o755))
		check(os.WriteFile(path, out, 0o644))
	}
	fmt.Printf("%d Go modules, %d JavaScript packages, %d fonts\n", len(golang), len(js), len(assets))
}

func check(err error) {
	if err != nil {
		fmt.Fprintln(os.Stderr, "notices:", err)
		os.Exit(1)
	}
}
