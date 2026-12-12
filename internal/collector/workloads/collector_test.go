package workloads

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/jasonachkar/lasa/internal/domain"
)

type fakeFS map[string][]byte

func (f fakeFS) Read(p string) ([]byte, error) {
	if b, ok := f[p]; ok {
		return b, nil
	}
	return nil, os.ErrNotExist
}
func (f fakeFS) Readlink(string) (string, error) { return "", os.ErrNotExist }
func (f fakeFS) Names(dir string, _ int) ([]string, bool, error) {
	seen := map[string]bool{}
	var out []string
	prefix := dir + "/"
	for k := range f {
		if strings.HasPrefix(k, prefix) {
			rest := k[len(prefix):]
			if idx := strings.Index(rest, "/"); idx >= 0 {
				rest = rest[:idx]
			}
			if !seen[rest] {
				seen[rest] = true
				out = append(out, rest)
			}
		}
	}
	if len(out) == 0 {
		return nil, false, os.ErrNotExist
	}
	return out, false, nil
}

func makeSelfSignedCertPEM(t *testing.T, notAfter time.Time) []byte {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "test.local"},
		NotBefore:    notAfter.Add(-48 * time.Hour),
		NotAfter:     notAfter,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
}

func TestWorkloadsAndTLSPostureCollection(t *testing.T) {
	now := time.Date(2026, 6, 1, 0, 0, 0, 0, time.UTC)
	expiredCert := makeSelfSignedCertPEM(t, now.Add(-24*time.Hour))

	fs := fakeFS{
		"etc/nginx/ssl/site.crt":                      expiredCert,
		"etc/nginx/nginx.conf":                        []byte("ssl_protocols TLSv1.1 TLSv1.2;\nautoindex on;\n"),
		"etc/postgresql/16/main/pg_hba.conf":          []byte("host all all 0.0.0.0/0 trust\n"),
		"etc/postgresql/16/main/postgresql.conf":      []byte("ssl = off\n"),
		"etc/redis/redis.conf":                        []byte("protected-mode no\nbind 0.0.0.0\n"),
		"etc/elasticsearch/elasticsearch.yml":         []byte("xpack.security.enabled: false\n"),
		"etc/exports":                                 []byte("/srv/data *(rw,no_root_squash)\n"),
		"etc/postfix/main.cf":                         []byte("smtpd_tls_security_level = none\n"),
		"etc/gitlab-runner/config.toml":               []byte("privileged = true\n"),
		"etc/libvirt/libvirtd.conf":                   []byte("listen_tcp = 1\n"),
	}

	c := Collector{
		Root:   fs,
		HostID: "h-wkl",
		Now:    func() time.Time { return now },
		Sockets: []domain.Socket{
			{Protocol: "tcp", Address: "0.0.0.0", Port: 6379, State: "LISTEN"},
		},
	}
	batch := c.Collect(context.Background())

	got := map[string]string{}
	for _, o := range batch.Observations {
		got[o.Key] = o.Value
	}
	wantNonZero := []string{
		"tls.expired_certs_count",
		"tls.plaintext_sensitive_listeners",
		"workload.web_proxy_issues_count",
		"workload.database_issues_count",
		"workload.cache_issues_count",
		"workload.search_broker_issues_count",
		"workload.fileshare_issues_count",
		"workload.dns_mail_issues_count",
		"workload.obs_cicd_issues_count",
		"workload.virtualization_issues_count",
	}
	for _, k := range wantNonZero {
		if got[k] == "" || got[k] == "0" {
			t.Errorf("expected non-zero %s, got %q", k, got[k])
		}
	}
}
