package revocation

import (
	"bytes"
	"context"
	"crypto"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"fmt"
	"io"
	"net/http"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/ocsp"
)

// Fetcher asks certificate authorities for revocation status: OCSP (POST to
// the certificate's responder) and CRLs (GET from its distribution points).
// Answers are cached in memory until they expire (nextUpdate, else an
// hour); failures for a short while. One request per answer is in flight.
type Fetcher struct {
	Client  *http.Client  // nil: http.DefaultClient's transport with Timeout
	Timeout time.Duration // per request; 0: 10 s

	mu    sync.Mutex
	cache map[string]*entry
}

type entry struct {
	done  chan struct{}
	raw   []byte
	err   error
	until time.Time
}

const (
	failureTTL = 2 * time.Minute
	maxOCSP    = 1 << 20  // response size limits
	maxCRL     = 20 << 20 // bytes
)

// ClearFailures forgets cached failures, so a recheck tries again.
func (f *Fetcher) ClearFailures() {
	f.mu.Lock()
	defer f.mu.Unlock()
	for k, e := range f.cache {
		select {
		case <-e.done:
			if e.err != nil {
				delete(f.cache, k)
			}
		default:
		}
	}
}

// OCSP fetches a response for cert from the responder at url.
func (f *Fetcher) OCSP(ctx context.Context, url string, cert, issuer *x509.Certificate) ([]byte, error) {
	sum := sha256.Sum256(issuer.RawSubjectPublicKeyInfo)
	key := "ocsp|" + hex.EncodeToString(sum[:]) + "|" + cert.SerialNumber.String()
	return f.cached(ctx, key, func(ctx context.Context) ([]byte, time.Time, error) {
		req, err := ocsp.CreateRequest(cert, issuer, &ocsp.RequestOptions{Hash: crypto.SHA1})
		if err != nil {
			return nil, time.Time{}, err
		}
		raw, err := f.do(ctx, http.MethodPost, url, req, "application/ocsp-request", maxOCSP)
		if err != nil {
			return nil, time.Time{}, err
		}
		until := time.Now().Add(time.Hour)
		if resp, err := ocsp.ParseResponse(raw, nil); err == nil && resp.NextUpdate.After(time.Now()) {
			until = resp.NextUpdate
		}
		return raw, until, nil
	})
}

// CRL fetches the CRL at url.
func (f *Fetcher) CRL(ctx context.Context, url string) ([]byte, error) {
	return f.cached(ctx, "crl|"+url, func(ctx context.Context) ([]byte, time.Time, error) {
		raw, err := f.do(ctx, http.MethodGet, url, nil, "", maxCRL)
		if err != nil {
			return nil, time.Time{}, err
		}
		if bytes.HasPrefix(bytes.TrimSpace(raw), []byte("-----BEGIN")) {
			return nil, time.Time{}, fmt.Errorf("PEM CRLs are not supported")
		}
		until := time.Now().Add(time.Hour)
		if crl, err := x509.ParseRevocationList(raw); err == nil && crl.NextUpdate.After(time.Now()) {
			until = crl.NextUpdate
		}
		return raw, until, nil
	})
}

func (f *Fetcher) cached(ctx context.Context, key string, fetch func(context.Context) ([]byte, time.Time, error)) ([]byte, error) {
	f.mu.Lock()
	if f.cache == nil {
		f.cache = map[string]*entry{}
	}
	e := f.cache[key]
	if e != nil {
		select {
		case <-e.done:
			if time.Now().After(e.until) {
				e = nil
			}
		default:
		}
	}
	owner := e == nil
	if owner {
		e = &entry{done: make(chan struct{})}
		f.cache[key] = e
	}
	f.mu.Unlock()

	if owner {
		// Detached from the caller's cancellation, so a waiting caller is not
		// failed by another's cancel; still bounded by the timeout.
		raw, until, err := fetch(context.WithoutCancel(ctx))
		e.raw, e.err, e.until = raw, err, until
		if err != nil {
			e.until = time.Now().Add(failureTTL)
		}
		close(e.done)
	}
	select {
	case <-e.done:
		return e.raw, e.err
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

func (f *Fetcher) do(ctx context.Context, method, url string, body []byte, contentType string, max int64) ([]byte, error) {
	if !strings.HasPrefix(url, "http://") && !strings.HasPrefix(url, "https://") {
		return nil, fmt.Errorf("unsupported location")
	}
	timeout := f.Timeout
	if timeout <= 0 {
		timeout = 10 * time.Second
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, method, url, bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	if contentType != "" {
		req.Header.Set("Content-Type", contentType)
	}
	req.Header.Set("User-Agent", "Refulgo-eSign")
	client := f.Client
	if client == nil {
		client = http.DefaultClient
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, max+1))
	if err != nil {
		return nil, err
	}
	if int64(len(raw)) > max {
		return nil, fmt.Errorf("response larger than %d bytes", max)
	}
	return raw, nil
}
