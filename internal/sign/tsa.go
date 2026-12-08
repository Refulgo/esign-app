package sign

import (
	"bytes"
	"context"
	"crypto"
	"crypto/rand"
	"crypto/sha256"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"time"

	"github.com/digitorus/timestamp"
)

// TSA is an RFC 3161 timestamp authority.
type TSA struct {
	URL                string
	Username, Password string // HTTP basic authentication, when set
	Timeout            time.Duration
}

// TSAError reports a timestamp that could not be obtained; the caller may
// offer to sign without one.
type TSAError struct{ Err error }

func (e *TSAError) Error() string { return "timestamp server: " + e.Err.Error() }
func (e *TSAError) Unwrap() error { return e.Err }

// maxTSAResponse bounds a timestamp response.
const maxTSAResponse = 1 << 20

// token asks the authority to timestamp the signature value and returns the
// token (a CMS SignedData) and its time, after checking it covers sig.
func (t *TSA) token(ctx context.Context, sig []byte) ([]byte, time.Time, error) {
	fail := func(err error) ([]byte, time.Time, error) { return nil, time.Time{}, &TSAError{err} }
	nonce, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 64))
	if err != nil {
		return fail(err)
	}
	reqBody, err := timestamp.CreateRequest(bytes.NewReader(sig), &timestamp.RequestOptions{Hash: crypto.SHA256, Certificates: true, Nonce: nonce})
	if err != nil {
		return fail(err)
	}
	timeout := t.Timeout
	if timeout <= 0 {
		timeout = 20 * time.Second
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, t.URL, bytes.NewReader(reqBody))
	if err != nil {
		return fail(err)
	}
	req.Header.Set("Content-Type", "application/timestamp-query")
	req.Header.Set("User-Agent", "Refulgo-eSign")
	if t.Username != "" {
		req.SetBasicAuth(t.Username, t.Password)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return fail(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fail(fmt.Errorf("HTTP %d", resp.StatusCode))
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxTSAResponse+1))
	if err != nil {
		return fail(err)
	}
	if len(body) > maxTSAResponse {
		return fail(fmt.Errorf("response larger than %d bytes", maxTSAResponse))
	}
	// ParseResponse checks the status and the token's own signature.
	ts, err := timestamp.ParseResponse(body)
	if err != nil {
		return fail(err)
	}
	sum := sha256.Sum256(sig)
	switch {
	case ts.HashAlgorithm != crypto.SHA256 || !bytes.Equal(ts.HashedMessage, sum[:]):
		return fail(fmt.Errorf("the timestamp is for other data"))
	case ts.Nonce == nil || ts.Nonce.Cmp(nonce) != 0:
		return fail(fmt.Errorf("the timestamp answers another request"))
	}
	return ts.RawToken, ts.Time, nil
}
