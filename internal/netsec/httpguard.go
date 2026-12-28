package netsec

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"slices"

	"strings"
	"sync"
	"sync/atomic"
	"time"
)

const (
	defaultAPITimeout     = 10 * time.Second
	maxAPIResponseLen     = 4 << 20 // 4 MiB hard cap
	maxAPIRequestLen      = 64 << 10
	defaultAPIConcurrency = 4
	defaultAPIMinInterval = 100 * time.Millisecond
)

// Resolver looks up destination addresses. Tests inject a controlled resolver
// to prove DNS rebinding cannot bypass connection-time validation.
type Resolver interface {
	LookupIPAddr(ctx context.Context, host string) ([]net.IPAddr, error)
}

// SafeAPIClient enforces explicit origin allowlisting, HTTPS-only transport,
// connection-time destination validation, SSRF protection, cross-origin
// redirect rejection, strict timeouts, rate limits and response caps for
// explicitly authorized read-only device-management API queries.
type SafeAPIClient struct {
	AllowedHosts   map[string]bool
	AllowedOrigins map[string]bool
	AllowedCIDRs   []string
	AllowPrivate   bool // retained for compatibility; private destinations always require an explicit authorized CIDR
	AllowLoopback  bool
	Timeout        time.Duration
	MinInterval    time.Duration
	MaxConcurrent  int
	MaxResponse    int64
	Resolver       Resolver
	TLSRootCAs     *x509.CertPool
	Client         *http.Client // ignored for destination binding; retained so callers cannot inject an unbound transport

	authenticated atomic.Uint32
	once          sync.Once
	sem           chan struct{}
	limiter       sync.Mutex
	last          time.Time
}

// FetchReadOnly issues a bounded HTTP GET strictly to an explicitly allowlisted
// HTTPS endpoint. Destination addresses are validated again at connect time.
func (c *SafeAPIClient) FetchReadOnly(ctx context.Context, rawURL string) ([]byte, error) {
	return c.doReadOnly(ctx, http.MethodGet, rawURL, nil, nil)
}

// FetchAuthorized issues a bounded read-only request for an approved method.
func (c *SafeAPIClient) FetchAuthorized(ctx context.Context, method, rawURL string, header http.Header, body []byte) ([]byte, error) {
	return c.doReadOnly(ctx, method, rawURL, header, body)
}

func (c *SafeAPIClient) timeout() time.Duration {
	if c.Timeout <= 0 {
		return defaultAPITimeout
	}
	return min(c.Timeout, 30*time.Second)
}

func (c *SafeAPIClient) doReadOnly(ctx context.Context, method, rawURL string, header http.Header, body []byte) ([]byte, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if method != http.MethodGet && method != http.MethodHead || len(body) != 0 {
		return nil, errors.New("only bodyless management GET and HEAD requests are permitted")
	}
	u, origin, host, port, err := parseAuthorizedURL(rawURL)
	if err != nil {
		return nil, err
	}
	if !c.originAllowed(origin, host, port) {
		return nil, errors.New("management origin or port is outside the authorization")
	}
	timeout := c.timeout()
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, method, u.String(), nil)
	if err != nil {
		return nil, errors.New("invalid management request")
	}
	if err = addManagementHeaders(req, header); err != nil {
		return nil, err
	}
	if err = c.acquire(ctx); err != nil {
		return nil, err
	}
	defer c.release()
	pins, err := c.resolve(ctx, host)
	if err != nil {
		return nil, err
	}
	client := c.httpClient(timeout, host)
	transport := client.Transport.(*http.Transport)
	transport.DialContext = c.pinnedDial(ctx, host, port, pins)
	resp, err := client.Do(req)
	if err != nil {
		return nil, managementError(ctx, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK || resp.Header.Get("Content-Range") != "" || resp.Header.Get("Content-Encoding") != "" {
		return nil, fmt.Errorf("expected a complete management response (HTTP %d)", resp.StatusCode)
	}
	limit := c.MaxResponse
	if limit <= 0 || limit > maxAPIResponseLen {
		limit = maxAPIResponseLen
	}
	if resp.ContentLength > limit {
		return nil, errors.New("management response exceeds size limit")
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, limit+1))
	if err != nil {
		return nil, managementError(ctx, err)
	}
	if int64(len(raw)) > limit {
		return nil, errors.New("management response exceeds size limit")
	}
	if len(header) > 0 && len(raw) > 0 {
		c.authenticated.Add(1)
	}
	return raw, nil
}

func addManagementHeaders(req *http.Request, h http.Header) error {
	// An approved read operation cannot carry an override, a second credential
	// or a forwarded host. Bound the entire request, including header values.
	if len(h) > 1 {
		return errors.New("multiple authentication headers")
	}
	for k, v := range h {
		switch http.CanonicalHeaderKey(k) {
		case "Authorization", "X-Api-Key", "Vmware-Api-Session-Id":
		default:
			return errors.New("unapproved management header")
		}
		if len(v) != 1 || v[0] == "" || len(v[0]) > maxAPIRequestLen-8192 {
			return errors.New("invalid credential header length")
		}
		for _, ch := range v[0] {
			if ch < 0x20 || ch > 0x7e {
				return errors.New("invalid credential header encoding")
			}
		}
		req.Header.Set(k, v[0])
	}
	req.Header.Set("Accept", "application/json, application/xml;q=0.9, text/plain;q=0.8")
	return nil
}

func managementError(ctx context.Context, err error) error {
	if ctx.Err() != nil {
		return ctx.Err()
	}
	if errors.Is(err, errDestination) {
		return errDestination
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return context.DeadlineExceeded
	}
	if errors.Is(err, context.Canceled) {
		return context.Canceled
	}
	var certErr *tls.CertificateVerificationError
	if errors.As(err, &certErr) {
		return errors.New("management TLS certificate verification failed")
	}
	return errors.New("management request failed")
}

func (c *SafeAPIClient) httpClient(timeout time.Duration, serverName string) *http.Client {
	transport := &http.Transport{Proxy: nil, DisableKeepAlives: true, DisableCompression: true,
		TLSHandshakeTimeout: timeout, ResponseHeaderTimeout: timeout, MaxResponseHeaderBytes: 64 << 10,
		TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12, ServerName: serverName, RootCAs: c.TLSRootCAs},
		// A transport without the request-specific pins must never dial.
		DialContext: func(context.Context, string, string) (net.Conn, error) { return nil, errDestination },
	}
	return &http.Client{Timeout: timeout, Transport: transport,
		// Even a redirect to the same origin could select an unauthorized API operation.
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
}

func (c *SafeAPIClient) pinnedDial(parent context.Context, host, port string, pins []netip.Addr) func(context.Context, string, string) (net.Conn, error) {
	return func(ctx context.Context, network, address string) (net.Conn, error) {
		actual, p, err := net.SplitHostPort(address)
		if err != nil || !strings.EqualFold(actual, host) || p != port {
			return nil, errDestination
		}
		// net/http can detach dialing from a canceled request. Tie work to both.
		ctx, cancel := context.WithCancel(ctx)
		stop := context.AfterFunc(parent, cancel)
		defer stop()
		defer cancel()
		ips, err := c.resolve(ctx, host)
		if err != nil {
			return nil, err
		}
		for _, ip := range ips {
			if !slices.Contains(pins, ip) {
				return nil, errDestination
			}
		}
		for _, ip := range ips {
			if parent.Err() != nil {
				return nil, parent.Err()
			}
			d := net.Dialer{Timeout: c.timeout()}
			conn, err := d.DialContext(ctx, network, net.JoinHostPort(ip.String(), port))
			if err == nil {
				return conn, nil
			}
		}
		return nil, errors.New("connection to authorized management endpoint failed")
	}
}

func (c *SafeAPIClient) acquire(ctx context.Context) error {
	c.once.Do(func() {
		n := c.MaxConcurrent
		if n <= 0 || n > defaultAPIConcurrency {
			n = defaultAPIConcurrency
		}
		c.sem = make(chan struct{}, n)
	})
	select {
	case c.sem <- struct{}{}:
	case <-ctx.Done():
		return ctx.Err()
	}
	interval := c.MinInterval
	if interval <= 0 {
		interval = defaultAPIMinInterval
	}
	for {
		if err := ctx.Err(); err != nil {
			c.release()
			return err
		}
		c.limiter.Lock()
		wait := interval - time.Since(c.last)
		if wait <= 0 {
			c.last = time.Now()
			c.limiter.Unlock()
			return nil
		}
		c.limiter.Unlock()
		timer := time.NewTimer(wait)
		select {
		case <-timer.C:
			// All waiters may wake together. Only one may claim the next slot.
		case <-ctx.Done():
			timer.Stop()
			c.release()
			return ctx.Err()
		}
	}
}

func (c *SafeAPIClient) release() { <-c.sem }
