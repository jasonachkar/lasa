package netsec

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"sync"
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
	AllowPrivate   bool // retained for compatibility; private destinations still require an explicit CIDR or this flag
	AllowLoopback  bool
	Timeout        time.Duration
	MinInterval    time.Duration
	MaxConcurrent  int
	MaxResponse    int64
	Resolver       Resolver
	TLSRootCAs     *x509.CertPool
	Client         *http.Client // ignored for destination binding; retained so callers cannot inject an unbound transport

	once    sync.Once
	sem     chan struct{}
	limiter sync.Mutex
	last    time.Time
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

func (c *SafeAPIClient) doReadOnly(ctx context.Context, method, rawURL string, header http.Header, body []byte) ([]byte, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	method = strings.ToUpper(strings.TrimSpace(method))
	if method != http.MethodGet && method != http.MethodHead {
		return nil, fmt.Errorf("refusing non-read-only HTTP method %q", method)
	}
	if len(body) > maxAPIRequestLen {
		return nil, fmt.Errorf("API request exceeded %d-byte limit", maxAPIRequestLen)
	}
	u, origin, host, port, err := parseAuthorizedURL(rawURL)
	if err != nil {
		return nil, err
	}
	if !c.originAllowed(origin, host, port) {
		return nil, fmt.Errorf("origin %q is not in the explicitly authorized scope allowlist", origin)
	}
	if err := c.validateResolved(ctx, host); err != nil {
		return nil, err
	}
	if err := c.acquire(ctx); err != nil {
		return nil, err
	}
	defer c.release()

	timeout := c.Timeout
	if timeout <= 0 {
		timeout = defaultAPITimeout
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	req, err := http.NewRequestWithContext(ctx, method, u.String(), nil)
	if err != nil {
		return nil, err
	}
	for k, values := range header {
		if strings.EqualFold(k, "Authorization") || strings.EqualFold(k, "Cookie") || strings.EqualFold(k, "X-API-Key") {
			for _, v := range values {
				req.Header.Add(k, v)
			}
			continue
		}
		if strings.Contains(strings.ToLower(k), "auth") || strings.Contains(strings.ToLower(k), "token") || strings.Contains(strings.ToLower(k), "secret") {
			continue
		}
		for _, v := range values {
			req.Header.Add(k, v)
		}
	}
	req.Header.Set("Accept", "application/json, text/plain;q=0.8")

	resp, err := c.httpClient(timeout, host).Do(req)
	if err != nil {
		return nil, sanitizeHTTPError(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, fmt.Errorf("read-only API returned HTTP %d", resp.StatusCode)
	}
	limit := c.MaxResponse
	if limit <= 0 {
		limit = maxAPIResponseLen
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(raw)) > limit {
		return nil, fmt.Errorf("API response exceeded %d-byte limit", limit)
	}
	return raw, nil
}

func (c *SafeAPIClient) httpClient(timeout time.Duration, serverName string) *http.Client {
	transport := &http.Transport{
		Proxy:                 nil,
		DisableKeepAlives:     true,
		ForceAttemptHTTP2:     false,
		TLSHandshakeTimeout:   timeout,
		ResponseHeaderTimeout: timeout,
		IdleConnTimeout:       timeout,
		DialContext:           c.dialContext,
		TLSClientConfig: &tls.Config{
			MinVersion: tls.VersionTLS12,
			ServerName: serverName,
			RootCAs:    c.TLSRootCAs,
		},
	}
	return &http.Client{
		Timeout:   timeout,
		Transport: transport,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= 3 {
				return fmt.Errorf("too many redirects")
			}
			if req.URL.User != nil {
				return fmt.Errorf("refusing redirect containing credentials")
			}
			if req.URL.Scheme != "https" {
				return fmt.Errorf("refusing cross-origin or downgrade redirect to %s", req.URL.Host)
			}
			origin := authorizedOrigin(req.URL)
			host := strings.ToLower(req.URL.Hostname())
			port := req.URL.Port()
			if port == "" {
				port = "443"
			}
			if !c.originAllowed(origin, host, port) {
				return fmt.Errorf("refusing cross-origin or downgrade redirect to %s", req.URL.Host)
			}
			prev := via[0].URL
			if !strings.EqualFold(prev.Hostname(), req.URL.Hostname()) || originPort(prev) != originPort(req.URL) {
				return fmt.Errorf("refusing cross-origin or downgrade redirect to %s", req.URL.Host)
			}
			return c.validateResolved(req.Context(), host)
		},
	}
}

func (c *SafeAPIClient) dialContext(ctx context.Context, network, address string) (net.Conn, error) {
	host, port, err := net.SplitHostPort(address)
	if err != nil {
		return nil, err
	}
	ips, err := c.lookup(ctx, host)
	if err != nil {
		return nil, fmt.Errorf("DNS resolution failed for %q: %w", host, err)
	}
	var last error
	for _, ip := range ips {
		if err := c.validateIP(ip.IP); err != nil {
			last = err
			continue
		}
		d := net.Dialer{Timeout: defaultAPITimeout}
		conn, derr := d.DialContext(ctx, network, net.JoinHostPort(ip.IP.String(), port))
		if derr == nil {
			return conn, nil
		}
		last = derr
	}
	if last == nil {
		last = fmt.Errorf("no authorized destination address for %q", host)
	}
	return nil, last
}

func (c *SafeAPIClient) validateResolved(ctx context.Context, host string) error {
	ips, err := c.lookup(ctx, host)
	if err != nil {
		return fmt.Errorf("DNS resolution failed for %q: %w", host, err)
	}
	if len(ips) == 0 {
		return fmt.Errorf("DNS resolution returned no addresses for %q", host)
	}
	for _, ip := range ips {
		if err := c.validateIP(ip.IP); err != nil {
			return err
		}
	}
	return nil
}

func (c *SafeAPIClient) lookup(ctx context.Context, host string) ([]net.IPAddr, error) {
	if ip := net.ParseIP(host); ip != nil {
		return []net.IPAddr{{IP: ip}}, nil
	}
	resolver := c.Resolver
	if resolver == nil {
		resolver = net.DefaultResolver
	}
	return resolver.LookupIPAddr(ctx, host)
}

func (c *SafeAPIClient) validateIP(ip net.IP) error {
	if isBlockedIP(ip, c.privateAllowed(ip)) {
		return fmt.Errorf("SSRF protection blocked target IP %s", ip.String())
	}
	if ip.IsLoopback() && !c.AllowLoopback {
		return fmt.Errorf("SSRF protection blocked loopback IP %s", ip.String())
	}
	return nil
}

func (c *SafeAPIClient) privateAllowed(ip net.IP) bool {
	if !ip.IsPrivate() {
		return true
	}
	if c.AllowPrivate && len(c.AllowedCIDRs) == 0 {
		return true
	}
	addr, ok := netip.AddrFromSlice(ip)
	if !ok {
		return false
	}
	addr = addr.Unmap()
	for _, cidr := range c.AllowedCIDRs {
		prefix, err := netip.ParsePrefix(cidr)
		if err != nil {
			continue
		}
		if prefix.Contains(addr) {
			return true
		}
	}
	return false
}

func (c *SafeAPIClient) originAllowed(origin, host, port string) bool {
	if c.AllowedOrigins[origin] || c.AllowedOrigins[strings.ToLower(origin)] {
		return true
	}
	if c.AllowedHosts[host] && (port == "443" || port == "") {
		return true
	}
	return false
}

func (c *SafeAPIClient) acquire(ctx context.Context) error {
	c.once.Do(func() {
		n := c.MaxConcurrent
		if n <= 0 {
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
	c.limiter.Lock()
	wait := interval - time.Since(c.last)
	if wait > 0 {
		c.limiter.Unlock()
		timer := time.NewTimer(wait)
		defer timer.Stop()
		select {
		case <-timer.C:
		case <-ctx.Done():
			<-c.sem
			return ctx.Err()
		}
		c.limiter.Lock()
	}
	c.last = time.Now()
	c.limiter.Unlock()
	return nil
}

func (c *SafeAPIClient) release() {
	if c.sem != nil {
		<-c.sem
	}
}

func parseAuthorizedURL(rawURL string) (*url.URL, string, string, string, error) {
	u, err := url.Parse(strings.TrimSpace(rawURL))
	if err != nil {
		return nil, "", "", "", fmt.Errorf("invalid API URL: %w", err)
	}
	if u.Scheme != "https" {
		return nil, "", "", "", fmt.Errorf("refusing non-HTTPS management API scheme %q", u.Scheme)
	}
	if u.User != nil {
		return nil, "", "", "", fmt.Errorf("refusing management API URL containing credentials")
	}
	host := strings.ToLower(u.Hostname())
	if host == "" {
		return nil, "", "", "", fmt.Errorf("management API URL is missing a host")
	}
	port := u.Port()
	if port == "" {
		port = "443"
	}
	return u, authorizedOrigin(u), host, port, nil
}

func authorizedOrigin(u *url.URL) string {
	host := strings.ToLower(u.Hostname())
	port := u.Port()
	if port == "" {
		port = "443"
	}
	return "https://" + net.JoinHostPort(host, port)
}

func originPort(u *url.URL) string {
	if p := u.Port(); p != "" {
		return p
	}
	return "443"
}

// ValidateManagementDestination resolves a management host and rejects
// destinations outside the authorized network scope. SNMP and HTTPS collectors
// share this check so a later connection cannot bypass earlier allowlisting.
func ValidateManagementDestination(ctx context.Context, host string, allowedCIDRs []string, allowLoopback bool) error {
	if ctx == nil {
		ctx = context.Background()
	}
	host = strings.TrimSpace(host)
	if host == "" {
		return fmt.Errorf("management destination is required")
	}
	client := &SafeAPIClient{AllowedCIDRs: allowedCIDRs, AllowLoopback: allowLoopback, AllowPrivate: len(allowedCIDRs) > 0}
	return client.validateResolved(ctx, host)
}

func isBlockedIP(ip net.IP, allowPrivate bool) bool {
	if ip == nil || ip.IsUnspecified() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || ip.IsMulticast() {
		return true
	}
	if ip.Equal(net.ParseIP("169.254.169.254")) || ip.Equal(net.ParseIP("fd00:ec2::254")) {
		return true
	}
	if ip.IsLoopback() {
		return false
	}
	if !allowPrivate && ip.IsPrivate() {
		return true
	}
	return false
}

func sanitizeHTTPError(err error) error {
	if err == nil {
		return nil
	}
	msg := err.Error()
	lower := strings.ToLower(msg)
	if strings.Contains(lower, "authorization") || strings.Contains(lower, "bearer ") || strings.Contains(lower, "password") {
		return fmt.Errorf("management API request failed")
	}
	return err
}
