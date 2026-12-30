//go:build linux

package workloads

import (
	"crypto/rsa"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"net"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/jasonachkar/lasa/internal/domain"
)

const (
	maxCertsScanned = 64
	expiringWindow  = 30 * 24 * time.Hour
)

// auditTLSPosture parses public X.509 certificate files in standard service
// directories (NEVER reading private keys!) and checks listening sockets for
// non-loopback plaintext sensitive protocols.
func (c Collector) auditTLSPosture(b *domain.Batch, now time.Time) {
	fact := func(key, val, src string, st domain.State) {
		b.Observations = append(b.Observations, domain.Fact(c.HostID, key, val, src, "workloads", st, now))
	}

	certDirs := []string{
		"etc/letsencrypt/live",
		"etc/nginx/ssl",
		"etc/apache2/ssl",
		"etc/haproxy/certs",
		"etc/pki/tls/certs",
	}

	scanned := 0
	expired := []string{}
	expiringSoon := []string{}
	weakSig := []string{}
	weakKey := []string{}

	inspectPEM := func(rel string, raw []byte) {
		// Never inspect files whose name suggests private key material
		low := strings.ToLower(rel)
		if strings.Contains(low, "privkey") || strings.HasSuffix(low, ".key") || strings.Contains(low, "private") {
			return
		}
		rest := raw
		for len(rest) > 0 {
			var block *pem.Block
			block, rest = pem.Decode(rest)
			if block == nil {
				break
			}
			if block.Type != "CERTIFICATE" {
				continue
			}
			cert, err := x509.ParseCertificate(block.Bytes)
			if err != nil {
				continue
			}
			scanned++
			label := fmt.Sprintf("/%s(%s)", rel, cert.Subject.CommonName)
			if now.After(cert.NotAfter) {
				expired = append(expired, label)
			} else if cert.NotAfter.Sub(now) <= expiringWindow {
				expiringSoon = append(expiringSoon, label)
			}
			switch cert.SignatureAlgorithm {
			case x509.MD2WithRSA, x509.MD5WithRSA, x509.SHA1WithRSA, x509.DSAWithSHA1, x509.ECDSAWithSHA1:
				weakSig = append(weakSig, label)
			}
			if pub, ok := cert.PublicKey.(*rsa.PublicKey); ok && pub.N.BitLen() < 2048 {
				weakKey = append(weakKey, label)
			}
			break // leaf cert only
		}
	}

	for _, dir := range certDirs {
		if scanned >= maxCertsScanned {
			break
		}
		names, _, err := c.Root.Names(dir, 64)
		if err != nil {
			continue
		}
		sort.Strings(names)
		for _, n := range names {
			if scanned >= maxCertsScanned {
				break
			}
			if dir == "etc/letsencrypt/live" {
				rel := dir + "/" + n + "/cert.pem"
				if raw, rerr := c.Root.Read(rel); rerr == nil {
					inspectPEM(rel, raw)
				}
				continue
			}
			low := strings.ToLower(n)
			if !strings.HasSuffix(low, ".crt") && !strings.HasSuffix(low, ".pem") {
				continue
			}
			rel := dir + "/" + n
			if raw, rerr := c.Root.Read(rel); rerr == nil {
				inspectPEM(rel, raw)
			}
		}
	}

	if scanned > 0 {
		fact("tls.certs_scanned", strconv.Itoa(scanned), "/etc/pki", domain.Observed)
		fact("tls.expired_certs_count", strconv.Itoa(len(expired)), "/etc/pki", domain.Observed)
		fact("tls.expiring_soon_certs_count", strconv.Itoa(len(expiringSoon)), "/etc/pki", domain.Observed)
		fact("tls.weak_sig_certs_count", strconv.Itoa(len(weakSig)), "/etc/pki", domain.Observed)
		fact("tls.weak_key_certs_count", strconv.Itoa(len(weakKey)), "/etc/pki", domain.Observed)
		if len(expired) > 0 {
			fact("tls.expired_certs_detail", strings.Join(capList(expired, 8), "; "), "/etc/pki", domain.Observed)
		}
	}

	// Plaintext sensitive service listeners bound beyond loopback
	sensitivePlaintextPorts := map[uint16]string{
		21:    "ftp",
		23:    "telnet",
		6379:  "redis",
		9200:  "elasticsearch",
		11211: "memcached",
		27017: "mongodb",
	}
	plaintextExposed := []string{}
	for _, s := range c.Sockets {
		if !strings.EqualFold(s.State, "LISTEN") && s.State != "0A" {
			continue
		}
		if isLoopbackAddr(s.Address) {
			continue
		}
		if svc, ok := sensitivePlaintextPorts[s.Port]; ok {
			plaintextExposed = append(plaintextExposed, fmt.Sprintf("%s(%s:%d)", svc, s.Address, s.Port))
		}
	}
	sort.Strings(plaintextExposed)
	fact("tls.plaintext_sensitive_listeners", strconv.Itoa(len(plaintextExposed)), "sockets", domain.Observed)
	if len(plaintextExposed) > 0 {
		fact("tls.plaintext_sensitive_listeners_detail", strings.Join(capList(plaintextExposed, 10), ","), "sockets", domain.Observed)
	}
}

func isLoopbackAddr(addr string) bool {
	a := strings.Trim(strings.TrimSpace(addr), "[]")
	ip := net.ParseIP(a)
	return ip != nil && ip.IsLoopback()
}
