package netsec

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

type staticResolver struct {
	answers map[string][]net.IP
	calls   atomic.Int32
	flip    []net.IP
}

func (s *staticResolver) LookupIPAddr(_ context.Context, host string) ([]net.IPAddr, error) {
	n := s.calls.Add(1)
	ips := s.answers[host]
	if len(s.flip) > 0 && n > 1 {
		ips = s.flip
	}
	var out []net.IPAddr
	for _, ip := range ips {
		out = append(out, net.IPAddr{IP: ip})
	}
	return out, nil
}

func tlsFixture(t *testing.T, handler http.Handler) (*httptest.Server, *x509.CertPool, string) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "device.test"},
		DNSNames:     []string{"device.test"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
	tlsCert, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewUnstartedServer(handler)
	srv.TLS = &tls.Config{Certificates: []tls.Certificate{tlsCert}, MinVersion: tls.VersionTLS12}
	srv.StartTLS()
	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM(certPEM)
	_, port, err := net.SplitHostPort(strings.TrimPrefix(srv.URL, "https://"))
	if err != nil {
		t.Fatal(err)
	}
	return srv, pool, port
}

func TestSafeAPIClientBindsConnectionToValidatedAddress(t *testing.T) {
	srv, pool, port := tlsFixture(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.Contains(r.URL.RawQuery, "token") {
			t.Error("credential reached query string")
		}
		_, _ = io.WriteString(w, `{"ok":true}`)
	}))
	defer srv.Close()
	client := &SafeAPIClient{
		AllowedOrigins: map[string]bool{"https://" + net.JoinHostPort("device.test", port): true},
		AllowLoopback:  true,
		TLSRootCAs:     pool,
		MinInterval:    time.Millisecond,
		Resolver: &staticResolver{answers: map[string][]net.IP{
			"device.test": {net.ParseIP("127.0.0.1")},
		}},
	}
	body, err := client.FetchReadOnly(context.Background(), "https://device.test:"+port+"/api")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(body), `"ok":true`) {
		t.Fatalf("unexpected body %s", body)
	}
}

func TestSafeAPIClientRejectsDNSRebindingAtConnectTime(t *testing.T) {
	resolver := &staticResolver{
		answers: map[string][]net.IP{"device.test": {net.ParseIP("203.0.113.10")}},
		flip:    []net.IP{net.ParseIP("169.254.169.254")},
	}
	client := &SafeAPIClient{
		AllowedHosts: map[string]bool{"device.test": true},
		MinInterval:  time.Millisecond,
		Resolver:     resolver,
		Timeout:      2 * time.Second,
	}
	_, err := client.FetchReadOnly(context.Background(), "https://device.test/api")
	if err == nil || !strings.Contains(err.Error(), "SSRF") {
		t.Fatalf("expected connect-time SSRF rejection, got %v", err)
	}
}

func TestSafeAPIClientRejectsRedirectCertificateAndOversizedBodies(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/redirect", func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "https://other.test/secret", http.StatusFound)
	})
	mux.HandleFunc("/big", func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write(make([]byte, 128))
	})
	srv, pool, port := tlsFixture(t, mux)
	defer srv.Close()
	client := &SafeAPIClient{
		AllowedOrigins: map[string]bool{"https://" + net.JoinHostPort("device.test", port): true},
		AllowLoopback:  true,
		TLSRootCAs:     pool,
		MaxResponse:    64,
		MinInterval:    time.Millisecond,
		Resolver: &staticResolver{answers: map[string][]net.IP{
			"device.test": {net.ParseIP("127.0.0.1")},
			"other.test":  {net.ParseIP("127.0.0.1")},
		}},
	}
	if _, err := client.FetchReadOnly(context.Background(), "https://device.test:"+port+"/redirect"); err == nil {
		t.Fatal("cross-origin redirect was accepted")
	}
	if _, err := client.FetchReadOnly(context.Background(), "https://device.test:"+port+"/big"); err == nil {
		t.Fatal("oversized response was accepted")
	}
	untrusted := &SafeAPIClient{
		AllowedOrigins: map[string]bool{"https://" + net.JoinHostPort("device.test", port): true},
		AllowLoopback:  true,
		MinInterval:    time.Millisecond,
		Resolver: &staticResolver{answers: map[string][]net.IP{
			"device.test": {net.ParseIP("127.0.0.1")},
		}},
	}
	if _, err := untrusted.FetchReadOnly(context.Background(), "https://device.test:"+port+"/big"); err == nil {
		t.Fatal("untrusted certificate was accepted")
	}
}

func TestSafeAPIClientHonorsCancellationAndRejectsCredentialsInURL(t *testing.T) {
	started := make(chan struct{})
	srv, pool, port := tlsFixture(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		close(started)
		time.Sleep(2 * time.Second)
	}))
	defer srv.Close()
	client := &SafeAPIClient{
		AllowedOrigins: map[string]bool{"https://" + net.JoinHostPort("device.test", port): true},
		AllowLoopback:  true,
		TLSRootCAs:     pool,
		MinInterval:    time.Millisecond,
		Timeout:        3 * time.Second,
		Resolver: &staticResolver{answers: map[string][]net.IP{
			"device.test": {net.ParseIP("127.0.0.1")},
		}},
	}
	ctx, cancel := context.WithCancel(context.Background())
	go func() {
		<-started
		cancel()
	}()
	if _, err := client.FetchReadOnly(ctx, "https://device.test:"+port+"/slow"); err == nil {
		t.Fatal("canceled request succeeded")
	}
	if _, err := client.FetchReadOnly(context.Background(), "https://user:secret@device.test:"+port+"/api"); err == nil {
		t.Fatal("URL credentials were accepted")
	}
	if _, err := client.FetchAuthorized(context.Background(), http.MethodPost, "https://device.test:"+port+"/api", nil, nil); err == nil {
		t.Fatal("POST was accepted")
	}
}

func TestSafeAPIClientRequiresExplicitPrivateScope(t *testing.T) {
	client := &SafeAPIClient{
		AllowedHosts: map[string]bool{"fw.internal": true},
		MinInterval:  time.Millisecond,
		Timeout:      200 * time.Millisecond,
		Resolver: &staticResolver{answers: map[string][]net.IP{
			"fw.internal": {net.ParseIP("10.1.2.3")},
		}},
	}
	if _, err := client.FetchReadOnly(context.Background(), "https://fw.internal/api"); err == nil || !strings.Contains(err.Error(), "SSRF") {
		t.Fatalf("private destination without authorized CIDR was allowed: %v", err)
	}
	client.AllowPrivate = true
	if _, err := client.FetchReadOnly(context.Background(), "https://fw.internal/api"); err == nil || !strings.Contains(err.Error(), "SSRF") {
		t.Fatalf("AllowPrivate without an authorized CIDR opened unrestricted private access: %v", err)
	}
	client.AllowedCIDRs = []string{"192.168.0.0/16"}
	if _, err := client.FetchReadOnly(context.Background(), "https://fw.internal/api"); err == nil || !strings.Contains(err.Error(), "SSRF") {
		t.Fatalf("AllowPrivate with a non-matching CIDR opened private access: %v", err)
	}
	client.AllowedCIDRs = []string{"10.1.2.0/24"}
	// Verify the actual authorized literal without contacting a real private address.
	addr, err := client.PinManagementAddress(t.Context(), "fw.internal")
	if err != nil || addr.String() != "10.1.2.3" {
		t.Fatalf("incorrect private address pin %s (%v)", addr, err)
	}
}

func TestTLSConfigDoesNotSkipVerification(t *testing.T) {
	cfg := (&SafeAPIClient{}).httpClient(time.Second, "device.test").Transport.(*http.Transport).TLSClientConfig
	if cfg.InsecureSkipVerify {
		t.Fatal("TLS verification was disabled")
	}
	if cfg.MinVersion < tls.VersionTLS12 {
		t.Fatal("TLS minimum version is too low")
	}
}
