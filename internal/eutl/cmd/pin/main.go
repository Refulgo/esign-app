// Command pin refreshes the LOTL signing certificates embedded in Refulgo eSign
// (internal/eutl/pins). Run it before a release and review what it prints
// against the certificates the European Commission publishes in the Official
// Journal of the EU (the "LOTL signing certificates" notice):
//
//	go run ./internal/eutl/cmd/pin
//
// It downloads the current LOTL, verifies it against the currently pinned
// certificates when there are any, and writes the EU pointer certificates
// that the LOTL announces as pins/*.pem.
package main

import (
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"time"

	"github.com/Refulgo/esign-app/internal/eutl"
)

func main() {
	dir := filepath.Join("internal", "eutl", "pins")
	resp, err := (&http.Client{Timeout: time.Minute}).Get(eutl.LOTLURL)
	check(err)
	defer resp.Body.Close()
	b, err := io.ReadAll(resp.Body)
	check(err)
	doc, err := eutl.ParseXML(b)
	check(err)

	certs := eutl.LOTLSigners(doc)
	if len(certs) == 0 {
		fail("the LOTL lists no EU signing certificates")
	}

	if pinned, _ := filepath.Glob(filepath.Join(dir, "*.pem")); len(pinned) > 0 {
		if err := eutl.VerifyXML(doc, eutl.Pins()); err != nil {
			fmt.Println("WARNING: the current LOTL does not verify against the pinned certificates:", err)
		} else {
			fmt.Println("The current LOTL verifies against the pinned certificates.")
		}
		for _, f := range pinned {
			check(os.Remove(f))
		}
	}
	check(eutl.VerifyXML(doc, certs))

	fmt.Printf("Writing %d LOTL signing certificates to %s. Compare the SHA-256 fingerprints with the Official Journal notice:\n\n", len(certs), dir)
	for _, c := range certs {
		fp := eutl.Fingerprint(c)
		fmt.Printf("  %s\n    valid %s → %s\n    SHA-256 %s\n", c.Subject, c.NotBefore.Format("2006-01-02"), c.NotAfter.Format("2006-01-02"), fp)
		check(os.WriteFile(filepath.Join(dir, fp[:16]+".pem"), eutl.EncodePEM(c), 0o644))
	}
}

func check(err error) {
	if err != nil {
		fail(err.Error())
	}
}

func fail(msg string) {
	fmt.Fprintln(os.Stderr, "error:", msg)
	os.Exit(1)
}
