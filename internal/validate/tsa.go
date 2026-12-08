package validate

import (
	"context"
	"crypto/x509"
	"encoding/asn1"
	"fmt"
	"strings"
	"sync"
	"time"

	"github.com/Refulgo/esign-app/internal/eutl"
	"github.com/Refulgo/esign-app/internal/revocation"
)

var oidExtKeyUsage = asn1.ObjectIdentifier{2, 5, 29, 37}

// TimestampUsageProblem says why c is not a timestamp authority certificate
// as RFC 3161 §2.3 requires (an extended key usage extension, marked
// critical, with timestamping as its only purpose), or "" when it is.
func TimestampUsageProblem(c *x509.Certificate) string {
	critical, found := false, false
	for _, e := range c.Extensions {
		if e.Id.Equal(oidExtKeyUsage) {
			critical, found = e.Critical, true
		}
	}
	switch {
	case !found:
		return "it has no extended key usage for timestamping"
	case len(c.ExtKeyUsage) != 1 || c.ExtKeyUsage[0] != x509.ExtKeyUsageTimeStamping || len(c.UnknownExtKeyUsage) > 0:
		return "its extended key usage is not for timestamping alone"
	case !critical:
		return "its extended key usage is not marked critical"
	}
	return ""
}

// checkChain finds the revocation status at time at of every certificate
// of chain (leaf first) below the anchor, in parallel.
func checkChain(ctx context.Context, chain []*x509.Certificate, anchor int, at time.Time, pool revocation.Pool, fetch *revocation.Fetcher) []revocation.Result {
	if anchor <= 0 {
		return nil
	}
	revs := make([]revocation.Result, anchor)
	var wg sync.WaitGroup
	for i := 0; i < anchor; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			revs[i] = revocation.Check(ctx, chain[i], chain[i+1], at, pool, fetch)
		}()
	}
	wg.Wait()
	return revs
}

// embeddedGood reports whether every result is good from evidence the
// document carries (not fetched online).
func embeddedGood(revs []revocation.Result) bool {
	for _, r := range revs {
		if r.Status != revocation.Good || r.Evidence.Source == revocation.SourceOnline {
			return false
		}
	}
	return true
}

// tsaFacts is what validation found about a signature's timestamp
// authority, for the timestamp check.
type tsaFacts struct {
	// usage says why the authority's certificate is not for timestamps.
	usage string
	// revs are its chain's (leaf first) revocation results at the
	// timestamp's time.
	chain []*x509.Certificate
	revs  []revocation.Result
	// revoked explains a certificate of the chain revoked by the
	// timestamp's time: the timestamp is then not trusted.
	revoked string
	// notLTV: the signer's chain is covered for LTV, the authority's not.
	notLTV bool
}

// revocationProblem says what is missing from the timestamp authority's
// revocation results ("" when every certificate is good or revoked only
// after the timestamp). online tells whether online checks were made.
func (t tsaFacts) revocationProblem(online bool) string {
	switch g := gapsOf(t.revs, t.chain, online); {
	case len(g.unknown) > 0:
		return fmt.Sprintf("The certificate authority does not know the timestamp authority's certificate %s (OCSP status unknown).", strings.Join(g.unknown, ", "))
	case len(g.unavailable) > 0:
		return fmt.Sprintf("Revocation could not be checked for the timestamp authority's certificate %s: %s.", strings.Join(g.unavailable, ", "), g.why)
	}
	return ""
}

// gaps are the certificates of a chain without a revocation answer: those
// the responder does not know, those none was found for, and why not (the
// first reason).
type gaps struct {
	unknown, unavailable []string
	why                  string
}

// gapsOf finds the gaps in revs, the results for chain (leaf first).
// online tells whether online checks were made.
func gapsOf(revs []revocation.Result, chain []*x509.Certificate, online bool) (g gaps) {
	for i, r := range revs {
		switch r.Status {
		case revocation.Unknown:
			g.unknown = append(g.unknown, eutl.DisplayName(chain[i]))
		case revocation.Unavailable:
			g.unavailable = append(g.unavailable, eutl.DisplayName(chain[i]))
			if g.why == "" {
				g.why = r.Detail
			}
		}
	}
	if !online && strings.Contains(g.why, "no revocation data") {
		g.why = "no revocation data is embedded and online checks are off"
	}
	return g
}
