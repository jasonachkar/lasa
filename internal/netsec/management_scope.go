package netsec

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"net/url"
	"path"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

const maxResolvedAddresses = 32

var (
	errDestination     = errors.New("SSRF protection blocked a destination outside the management scope")
	deniedDestinations = []netip.Prefix{
		netip.MustParsePrefix("0.0.0.0/8"),
		netip.MustParsePrefix("240.0.0.0/4"),
		netip.MustParsePrefix("100.100.100.200/32"),
		netip.MustParsePrefix("168.63.129.16/32"),
		netip.MustParsePrefix("fd00:ec2::254/128"),
		// Do not let transition addresses disguise an IPv4 destination.
		netip.MustParsePrefix("64:ff9b::/96"),
		netip.MustParsePrefix("64:ff9b:1::/48"),
		netip.MustParsePrefix("2002::/16"),
		netip.MustParsePrefix("2001::/32"),
	}
	privateNetworks = []netip.Prefix{
		netip.MustParsePrefix("10.0.0.0/8"), netip.MustParsePrefix("172.16.0.0/12"),
		netip.MustParsePrefix("192.168.0.0/16"), netip.MustParsePrefix("fc00::/7"),
	}
	hostLabel = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)
	apiPath   = regexp.MustCompile(`^(/[a-zA-Z0-9._-]+)*/?$`)
)

// ValidateManagementScope rejects malformed, ambiguous and unrestricted CIDR
// grants. A broad public network can never grant access to private addresses.
func ValidateManagementScope(cidrs []string) error {
	if len(cidrs) > 16 {
		return errDestination
	}
	for _, s := range cidrs {
		p, err := netip.ParsePrefix(s)
		if err != nil || p.Bits() == 0 || p.Addr().Is4In6() || p != p.Masked() {
			return errDestination
		}
	}
	return nil
}

func (c *SafeAPIClient) validateIP(ip net.IP) error {
	addr, ok := netip.AddrFromSlice(ip)
	if !ok {
		return errDestination
	}
	addr = addr.Unmap()
	if addr.IsLoopback() {
		if !c.AllowLoopback {
			return errDestination
		}
	} else if !addr.IsGlobalUnicast() {
		return errDestination
	}
	for _, denied := range deniedDestinations {
		if denied.Contains(addr) {
			return errDestination
		}
	}
	if err := ValidateManagementScope(c.AllowedCIDRs); err != nil {
		return err
	}
	if len(c.AllowedCIDRs) == 0 && !addr.IsPrivate() {
		return nil
	}
	for _, s := range c.AllowedCIDRs {
		p, _ := netip.ParsePrefix(s)
		if !p.Contains(addr) {
			continue
		}
		if !addr.IsPrivate() {
			return nil
		}
		for _, network := range privateNetworks {
			if network.Contains(addr) && p.Bits() >= network.Bits() {
				return nil
			}
		}
	}
	return errDestination
}

func validHost(host string) bool {
	if ip, err := netip.ParseAddr(host); err == nil {
		return ip.Zone() == ""
	}
	if len(host) == 0 || len(host) > 253 || strings.Trim(host, "0123456789.") == "" {
		return false
	}
	for label := range strings.SplitSeq(host, ".") {
		if !hostLabel.MatchString(label) {
			return false
		}
	}
	return true
}

func (c *SafeAPIClient) resolve(ctx context.Context, host string) ([]netip.Addr, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if !validHost(host) {
		return nil, errDestination
	}
	var ips []net.IPAddr
	if ip := net.ParseIP(host); ip != nil {
		ips = []net.IPAddr{{IP: ip}}
	} else {
		resolver := c.Resolver
		if resolver == nil {
			resolver = net.DefaultResolver
		}
		var err error
		ips, err = resolver.LookupIPAddr(ctx, host)
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		if err != nil {
			return nil, errors.New("management name resolution failed")
		}
	}
	if len(ips) == 0 || len(ips) > maxResolvedAddresses {
		return nil, errDestination
	}
	pins := make([]netip.Addr, 0, len(ips))
	for _, answer := range ips {
		if answer.Zone != "" || c.validateIP(answer.IP) != nil {
			return nil, errDestination
		}
		a, _ := netip.AddrFromSlice(answer.IP)
		if !slices.Contains(pins, a.Unmap()) {
			pins = append(pins, a.Unmap())
		}
	}
	return pins, nil
}

// PinManagementAddress returns a validated literal for transports that perform
// their own dial. The caller must never give the original DNS name to a second
// resolver. An ambiguous answer set cannot identify a single SNMP agent.
func (c *SafeAPIClient) PinManagementAddress(ctx context.Context, host string) (netip.Addr, error) {
	ctx, cancel := context.WithTimeout(ctx, c.timeout())
	defer cancel()
	ips, err := c.resolve(ctx, strings.ToLower(host))
	if err != nil {
		return netip.Addr{}, err
	}
	if len(ips) != 1 {
		return netip.Addr{}, errors.New("use a single approved management address")
	}
	return ips[0], nil
}

func (c *SafeAPIClient) originAllowed(origin, host, port string) bool {
	if len(c.AllowedOrigins) > 0 {
		return c.AllowedOrigins[origin]
	}
	return c.AllowedHosts[host] && port == "443"
}

func parseAuthorizedURL(raw string) (*url.URL, string, string, string, error) {
	invalid := errors.New("invalid HTTPS management URL or operation")
	if len(raw) == 0 || len(raw) > 4096 || strings.ContainsAny(raw, "#%\\") {
		return nil, "", "", "", invalid
	}
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "https" || u.User != nil || u.Opaque != "" || u.ForceQuery || u.RawPath != "" || strings.HasSuffix(u.Host, ":") {
		return nil, "", "", "", invalid
	}
	host := strings.ToLower(u.Hostname())
	if !validHost(host) || !apiPath.MatchString(u.Path) || u.Path != "" && u.Path != "/" && path.Clean(u.Path) != strings.TrimSuffix(u.Path, "/") || !approvedQuery(u.RawQuery) {
		return nil, "", "", "", invalid
	}
	port := u.Port()
	if port == "" {
		port = "443"
	}
	n, err := strconv.ParseUint(port, 10, 16)
	if err != nil || n == 0 || strconv.FormatUint(n, 10) != port {
		return nil, "", "", "", invalid
	}
	return u, "https://" + net.JoinHostPort(host, port), host, port, nil
}

func approvedQuery(s string) bool {
	if s == "" {
		return true
	}
	if len(s) > 256 {
		return false
	}
	q, err := url.ParseQuery(s)
	if err != nil || len(q) == 0 {
		return false
	}
	for k, values := range q {
		if len(values) != 1 {
			return false
		}
		v := values[0]
		switch k {
		case ".proplist":
			if len(q) != 1 {
				return false
			}
			switch v {
			case "version", "name,disabled", "allow-remote-requests", "name,target,remote", "action,topics,disabled", "enabled", "security,read-access,write-access":
			default:
				return false
			}
		case "limit", "offset":
			n, err := strconv.ParseUint(v, 10, 16)
			if err != nil || n > 1000 || k == "limit" && n == 0 {
				return false
			}
		default:
			return false
		}
	}
	return true
}

// CheckManagementOrigin validates an enrollment without resolving or contacting
// the destination. Only the provider may select request paths and queries.
func (c *SafeAPIClient) CheckManagementOrigin(raw string) error {
	cidrs := c.AllowedCIDRs
	u, _, host, _, err := parseAuthorizedURL(raw)
	if err != nil || u.RawQuery != "" || u.Path != "" && u.Path != "/" {
		return errors.New("supply an HTTPS origin without credentials, paths, query or fragment")
	}
	if err := ValidateManagementScope(cidrs); err != nil {
		return err
	}
	if ip := net.ParseIP(host); ip != nil {
		return c.validateIP(ip)
	}
	return nil
}

// CheckManagementHost validates syntax only. Resolution still needs an approved scope.
func CheckManagementHost(host string) error {
	if !validHost(host) {
		return errDestination
	}
	return nil
}
