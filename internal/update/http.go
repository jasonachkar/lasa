package update

import (
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"net"
	"net/http"
	"time"
)

// Fetcher retrieves bounded HTTPS resources for update checks and downloads.
type Fetcher interface {
	Fetch(ctx context.Context, rawURL string, maxBytes int64) ([]byte, error)
}

// HTTPFetcher enforces TLS 1.2+, bounded timeouts, redirect origin validation,
// no HTTP downgrade redirects, and strict response size limits.
type HTTPFetcher struct {
	Client       *http.Client
	AllowedHosts []string
	UserAgent    string
}

// NewHTTPFetcher constructs a hardened HTTPS client for release metadata and
// immutable release asset downloads.
func NewHTTPFetcher(version string, allowedHosts []string) *HTTPFetcher {
	if len(allowedHosts) == 0 {
		allowedHosts = DefaultAllowedHosts
	}
	hosts := append([]string(nil), allowedHosts...)
	transport := &http.Transport{
		Proxy: http.ProxyFromEnvironment,
		DialContext: (&net.Dialer{
			Timeout:   15 * time.Second,
			KeepAlive: 30 * time.Second,
		}).DialContext,
		TLSHandshakeTimeout:   15 * time.Second,
		ResponseHeaderTimeout: 30 * time.Second,
		ExpectContinueTimeout: 5 * time.Second,
		MaxIdleConns:          4,
		IdleConnTimeout:       30 * time.Second,
		TLSClientConfig: &tls.Config{
			MinVersion: tls.VersionTLS12,
		},
	}
	client := &http.Client{
		Transport: transport,
		Timeout:   2 * time.Minute,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= 5 {
				return fmt.Errorf("too many HTTP redirects (limit 5)")
			}
			if err := validateTrustedURL(req.URL.String(), hosts); err != nil {
				return fmt.Errorf("rejected redirect to %s: %w", req.URL.Redacted(), err)
			}
			return nil
		},
	}
	ua := "lasa-updater"
	if version != "" {
		ua = "lasa/" + version
	}
	return &HTTPFetcher{
		Client:       client,
		AllowedHosts: hosts,
		UserAgent:    ua,
	}
}

// Fetch downloads a single HTTPS resource up to maxBytes.
func (f *HTTPFetcher) Fetch(ctx context.Context, rawURL string, maxBytes int64) ([]byte, error) {
	if err := validateTrustedURL(rawURL, f.AllowedHosts); err != nil {
		return nil, fmt.Errorf("refused download URL: %w", err)
	}
	if maxBytes <= 0 {
		return nil, fmt.Errorf("invalid download size limit %d", maxBytes)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return nil, err
	}
	if f.UserAgent != "" {
		req.Header.Set("User-Agent", f.UserAgent)
	}
	req.Header.Set("Cache-Control", "no-cache")

	resp, err := f.Client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("network request failed: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("server returned HTTP %d for %s", resp.StatusCode, req.URL.Host+req.URL.Path)
	}
	if resp.ContentLength > maxBytes {
		return nil, fmt.Errorf("response size %d exceeds limit %d bytes", resp.ContentLength, maxBytes)
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, maxBytes+1))
	if err != nil {
		return nil, fmt.Errorf("read response: %w", err)
	}
	if int64(len(data)) > maxBytes {
		return nil, fmt.Errorf("response exceeded limit %d bytes", maxBytes)
	}
	return data, nil
}
