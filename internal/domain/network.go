package domain

import (
	"net/netip"
	"strings"
)

// IsLoopbackAddr reports whether addr is a valid IPv4/IPv6 loopback address
// (including bracketed IPv6 and IPv4-mapped IPv6 forms), rejecting non-IP
// lookalikes such as "127.evil.example.com".
func IsLoopbackAddr(addr string) bool {
	a := strings.Trim(strings.TrimSpace(addr), "[]")
	ip, err := netip.ParseAddr(a)
	return err == nil && ip.Unmap().IsLoopback()
}
