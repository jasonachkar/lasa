package netsec

import (
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"
)

const (
	defaultAPITimeout = 10 * time.Second
	maxAPIResponseLen = 4 << 20 // 4 MiB hard cap
)

// SafeAPIClient enforces explicit host allowlisting, HTTPS-only transport,
// SSRF protection (blocking loopback, link-local, metadata, and unapproved RFC1918
// targets), cross-origin redirect rejection, strict timeouts, and response caps
// for explicitly authorized Mode C read-only device-management API queries.
type SafeAPIClient struct {
	AllowedHosts map[string]bool
	AllowPrivate bool // Must be explicitly opted in by administrator for on-prem controllers
	Timeout      time.Duration
	Client       *http.Client
}

// FetchReadOnly issues a bounded HTTP GET strictly to an explicitly allowlisted
// HTTPS endpoint, validating resolved IPs and refusing redirects to other origins.
func (c SafeAPIClient) FetchReadOnly(ctx context.Context, rawURL string) ([]byte, error) {
	u, err := url.Parse(strings.TrimSpace(rawURL))
	if err != nil {
		return nil, fmt.Errorf("invalid API URL: %w", err)
	}
	if u.Scheme != "https" {
		return nil, fmt.Errorf("refusing non-HTTPS management API scheme %q", u.Scheme)
	}
	host := strings.ToLower(u.Hostname())
	if host == "" || !c.AllowedHosts[host] {
		return nil, fmt.Errorf("host %q is not in the explicitly authorized scope allowlist", host)
	}
	// Resolve and validate IP before connecting to defend against SSRF / cloud metadata access.
	ips, err := net.DefaultResolver.LookupIPAddr(ctx, host)
	if err != nil {
		return nil, fmt.Errorf("DNS resolution failed for %q: %w", host, err)
	}
	for _, ip := range ips {
		if isBlockedIP(ip.IP, c.AllowPrivate) {
			return nil, fmt.Errorf("SSRF protection blocked target IP %s for %q", ip.IP.String(), host)
		}
	}

	timeout := c.Timeout
	if timeout <= 0 {
		timeout = defaultAPITimeout
	}
	hc := c.Client
	if hc == nil {
		hc = &http.Client{Timeout: timeout}
	}
	// Reject all cross-origin redirects and scheme downgrades.
	cp := *hc
	cp.Timeout = timeout
	cp.CheckRedirect = func(req *http.Request, via []*http.Request) error {
		if len(via) >= 3 {
			return fmt.Errorf("too many redirects")
		}
		if req.URL.Scheme != "https" || !strings.EqualFold(req.URL.Hostname(), host) {
			return fmt.Errorf("refusing cross-origin or downgrade redirect to %s", req.URL.Host)
		}
		return nil
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	if err != nil {
		return nil, err
	}
	resp, err := cp.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, fmt.Errorf("read-only API returned HTTP %d", resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxAPIResponseLen+1))
	if err != nil {
		return nil, err
	}
	if len(body) > maxAPIResponseLen {
		return nil, fmt.Errorf("API response exceeded %d-byte limit", maxAPIResponseLen)
	}
	return body, nil
}

func isBlockedIP(ip net.IP, allowPrivate bool) bool {
	if ip == nil || ip.IsLoopback() || ip.IsUnspecified() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || ip.IsMulticast() {
		return true
	}
	// Always block cloud metadata IP 169.254.169.254 and AWS IPv6 metadata fd00:ec2::254.
	if ip.Equal(net.ParseIP("169.254.169.254")) || ip.Equal(net.ParseIP("fd00:ec2::254")) {
		return true
	}
	if !allowPrivate && ip.IsPrivate() {
		return true
	}
	return false
}
