package netsec

import (
	"net"
	"net/netip"
	"strings"
)

func sensitiveAddress(s string) bool {
	host := addressHost(s)
	ip := net.ParseIP(host)
	if ip == nil {
		addr, err := netip.ParseAddr(host)
		if err != nil {
			return false
		}
		return sensitiveIP(addr)
	}
	addr, ok := netip.AddrFromSlice(ip)
	if !ok {
		return false
	}
	return sensitiveIP(addr.Unmap())
}

func sensitiveIP(addr netip.Addr) bool {
	if !addr.IsValid() {
		return false
	}
	if addr.IsPrivate() || addr.IsLoopback() || addr.IsLinkLocalUnicast() || addr.IsLinkLocalMulticast() || addr.IsMulticast() || addr.IsUnspecified() {
		return true
	}
	if addr.Is4() {
		a := addr.As4()
		// Carrier-grade NAT 100.64.0.0/10 is an internal range, not a public identity.
		if a[0] == 100 && a[1] >= 64 && a[1] <= 127 {
			return true
		}
		if a == [4]byte{255, 255, 255, 255} {
			return true
		}
	}
	return false
}

func looksLikeMAC(s string) bool {
	hw, err := net.ParseMAC(s)
	return err == nil && len(hw) >= 6
}

func addressHost(s string) string {
	s = strings.TrimSpace(s)
	if s == "" {
		return s
	}
	if host, _, err := net.SplitHostPort(s); err == nil {
		s = host
	} else if len(s) >= 2 && s[0] == '[' && s[len(s)-1] == ']' {
		s = s[1 : len(s)-1]
	}
	if i := strings.IndexByte(s, '%'); i >= 0 {
		s = s[:i]
	}
	if host, _, ok := strings.Cut(s, "/"); ok && net.ParseIP(host) != nil {
		return host
	}
	return s
}

func identifierSensitive(id string) bool {
	id = strings.TrimSpace(id)
	if id == "" {
		return false
	}
	if strings.HasPrefix(strings.ToLower(id), "neigh:") {
		return true
	}
	if sensitiveAddress(id) || looksLikeMAC(id) || colonlessMAC(id) || containsIPv4(id) {
		return true
	}
	restored := strings.ReplaceAll(id, "-", ":")
	host, _, _ := strings.Cut(restored, "%")
	return sensitiveAddress(host) || sensitiveAddress(restored)
}

func colonlessMAC(s string) bool {
	return colonlessMACValue(s) != ""
}

func colonlessMACValue(s string) string {
	s = strings.TrimSpace(s)
	if strings.HasPrefix(strings.ToLower(s), "neigh:") {
		s = s[len("neigh:"):]
	}
	if len(s) != 12 {
		return ""
	}
	for _, c := range s {
		if !strings.ContainsRune("0123456789abcdefABCDEF", c) {
			return ""
		}
	}
	return strings.ToLower(s)
}

func containsIPv4(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			continue
		}
		j := i
		for j < len(s) && ((s[j] >= '0' && s[j] <= '9') || s[j] == '.') {
			j++
		}
		parts := strings.Split(strings.Trim(s[i:j], "."), ".")
		for k := 0; k+3 < len(parts); k++ {
			cand := parts[k] + "." + parts[k+1] + "." + parts[k+2] + "." + parts[k+3]
			if sensitiveAddress(cand) {
				return true
			}
		}
		i = j
	}
	return false
}

// SensitiveShareableToken reports whether a token is redacted from default exports.
func SensitiveShareableToken(s string) bool {
	return sensitiveAddress(s) || looksLikeMAC(s) || identifierSensitive(s)
}
