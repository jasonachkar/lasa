package deviceprovider

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/jasonachkar/lasa/internal/netsec"
)

func TestRegistryDeclaresRequiredProviders(t *testing.T) {
	got := map[string]bool{}
	for _, p := range Registry() {
		got[p.ID()] = true
		if !p.Capabilities().ReadOnly || !p.Capabilities().RequiresAuthz {
			t.Fatalf("%s must be read-only and authorization-gated", p.ID())
		}
		if err := p.Unsupported("packet-capture"); err == nil {
			t.Fatalf("%s must report unsupported operations", p.ID())
		}
	}
	for _, id := range []string{"lasa-agent", "snmpv3-readonly", "https-readonly", "opnsense-api", "mikrotik-rest", "unifi-api", "proxmox-api", "vsphere-api", "openwrt-offline", "structured-config-import", "printer-https"} {
		if !got[id] {
			t.Fatalf("missing provider %s", id)
		}
	}
}

func TestProvidersRefuseUnauthorizedTargets(t *testing.T) {
	target := Target{AssetID: "fw-1", Class: netsec.AssetFirewall, Scope: "lab", Origin: "https://device.test", Authorized: false}
	for _, p := range Registry() {
		if err := p.Authorize(target); err == nil {
			t.Fatalf("%s authorized a device without explicit grant", p.ID())
		}
		if _, err := p.Collect(context.Background(), target); err == nil {
			t.Fatalf("%s collected from an unauthorized device", p.ID())
		}
	}
}

func TestOpenWrtImportNeverRetainsWirelessKeys(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "wireless")
	content := "config wifi-iface\n\toption encryption 'sae'\n\toption key 'CANARY-WIFI-SECRET'\nconfig dropbear\n\toption enable '1'\n"
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	res, err := OpenWrtImport{}.Collect(context.Background(), Target{
		AssetID: "ap-1", Class: netsec.AssetWirelessAP, Scope: "lab", ImportPath: path, Authorized: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := os.ReadFile(path)
	if !strings.Contains(string(raw), "CANARY-WIFI-SECRET") {
		t.Fatal("fixture missing canary")
	}
	encoded := stringify(res)
	if strings.Contains(encoded, "CANARY-WIFI-SECRET") {
		t.Fatal("wireless key escaped into provider result")
	}
	if len(res.Evidence) == 0 {
		t.Fatal("expected wireless evidence")
	}
	for _, ev := range res.Evidence {
		if ev.Verification != "unverified" {
			t.Fatalf("offline import claimed verification: %+v", ev)
		}
	}
}

func TestStructuredImportRejectsCrossAssetEvidence(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "cfg.json")
	if err := os.WriteFile(path, []byte(`{"schema":"lasa.device.config/v1","asset_id":"other","settings":{"dev.guest.isolated":true}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	_, err := StructuredImport{}.Collect(context.Background(), Target{AssetID: "fw-1", Class: netsec.AssetFirewall, Scope: "lab", ImportPath: path, Authorized: true})
	if err == nil {
		t.Fatal("cross-asset import accepted")
	}
}

func TestOPNsenseCollectsAuthorizedFixture(t *testing.T) {
	srv, pool, origin := vendorServer(t, "/api/core/firmware/running", `{"status":"ok"}`)
	defer srv.Close()
	t.Setenv("OPN_USER", "ro")
	t.Setenv("OPN_KEY", "fixture-secret")
	res, err := OPNsense{}.Collect(context.Background(), Target{
		AssetID: "fw-1", Class: netsec.AssetFirewall, Scope: "lab", Origin: origin,
		UsernameEnv: "OPN_USER", CredentialEnv: "OPN_KEY", Authorized: true,
		AllowLoopback: true, TLSRootCAs: pool, AllowedCIDRs: []string{"127.0.0.1/32"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if stringify(res) == "" || strings.Contains(stringify(res), "fixture-secret") {
		t.Fatal("credential leaked or empty result")
	}
}

func TestProxmoxAndPrinterUseReadOnlyGET(t *testing.T) {
	var methods []string
	srv, pool, origin := vendorServerFunc(t, func(w http.ResponseWriter, r *http.Request) {
		methods = append(methods, r.Method)
		_, _ = w.Write([]byte(`{"data":{"version":"8.2"}}`))
	})
	defer srv.Close()
	t.Setenv("PVE_TOKEN", "user@pam!ro=uuid")
	if _, err := (Proxmox{}).Collect(context.Background(), Target{
		AssetID: "hv-1", Class: netsec.AssetHypervisor, Scope: "lab", Origin: origin,
		CredentialEnv: "PVE_TOKEN", Authorized: true, AllowLoopback: true, TLSRootCAs: pool, AllowedCIDRs: []string{"127.0.0.1/32"},
	}); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PRN_TOKEN", "printer-ro")
	if _, err := (PrinterHTTPS{}).Collect(context.Background(), Target{
		AssetID: "prn-1", Class: netsec.AssetPrinter, Scope: "lab", Origin: origin,
		CredentialEnv: "PRN_TOKEN", Authorized: true, AllowLoopback: true, TLSRootCAs: pool, AllowedCIDRs: []string{"127.0.0.1/32"},
	}); err != nil {
		t.Fatal(err)
	}
	for _, m := range methods {
		if m != http.MethodGet {
			t.Fatalf("non-GET method used: %s", m)
		}
	}
}

func TestSNMPTargetRejectsInvalidPorts(t *testing.T) {
	for _, origin := range []string{"127.0.0.1:0", "127.0.0.1:65536", "snmp://127.0.0.1:99999", "127.0.0.1:abc"} {
		if _, _, err := snmpTarget(origin); err == nil {
			t.Fatalf("accepted invalid SNMP origin %s", origin)
		}
	}
	host, port, err := snmpTarget("127.0.0.1:161")
	if err != nil || host != "127.0.0.1" || port != 161 {
		t.Fatalf("valid SNMP origin rejected: host=%s port=%d err=%v", host, port, err)
	}
}

func TestSNMPv3RejectsUnauthorizedDestinations(t *testing.T) {
	called := false
	snmpGet = func(context.Context, string, uint16, string, string) (string, error) {
		called = true
		return "should-not-run", nil
	}
	t.Cleanup(func() { snmpGet = liveSNMPGet })
	t.Setenv("SNMP_USER", "monitor")
	t.Setenv("SNMP_AUTH", "fixture-auth")
	base := Target{AssetID: "r1", Class: netsec.AssetRouter, Scope: "lab", UsernameEnv: "SNMP_USER", CredentialEnv: "SNMP_AUTH", Authorized: true}
	for _, origin := range []string{"127.0.0.1:161", "169.254.169.254:161", "10.0.0.8:161", "[::1]:161"} {
		called = false
		target := base
		target.Origin = origin
		if _, err := (SNMPv3{}).Collect(context.Background(), target); err == nil {
			t.Fatalf("SNMPv3 contacted unauthorized destination %s", origin)
		}
		if called {
			t.Fatalf("SNMPv3 GET ran before destination validation for %s", origin)
		}
	}
}

func TestSNMPv3RequiresAuthorizationAndRefusesWrites(t *testing.T) {
	snmpGet = func(context.Context, string, uint16, string, string) (string, error) {
		return "fixture-router", nil
	}
	t.Cleanup(func() { snmpGet = liveSNMPGet })
	t.Setenv("SNMP_USER", "monitor")
	t.Setenv("SNMP_AUTH", "fixture-auth")
	if _, err := (SNMPv3{}).Collect(context.Background(), Target{AssetID: "r1", Class: netsec.AssetRouter, Scope: "lab", Origin: "127.0.0.1:161", UsernameEnv: "SNMP_USER", CredentialEnv: "SNMP_AUTH"}); err == nil {
		t.Fatal("unauthorized SNMP collection succeeded")
	}
	res, err := SNMPv3{}.Collect(context.Background(), Target{AssetID: "r1", Class: netsec.AssetRouter, Scope: "lab", Origin: "127.0.0.1:161", UsernameEnv: "SNMP_USER", CredentialEnv: "SNMP_AUTH", Authorized: true, AllowLoopback: true, AllowedCIDRs: []string{"127.0.0.1/32"}})
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Evidence) == 0 {
		t.Fatal("expected SNMP inventory evidence")
	}
	if _, claimed := evidenceMap(res)["dev.snmp.legacy_disabled"]; claimed {
		t.Fatal("successful SNMPv3 inventory must not claim that SNMPv1/v2c is disabled")
	}
	if err := (SNMPv3{}).Unsupported("set"); err == nil {
		t.Fatal("SNMP SET was not refused")
	}
}

func vendorServer(t *testing.T, path, body string) (*httptest.Server, *x509.CertPool, string) {
	t.Helper()
	return vendorServerFunc(t, func(w http.ResponseWriter, r *http.Request) {
		if path != "" && r.URL.Path != path {
			http.NotFound(w, r)
			return
		}
		_, _ = w.Write([]byte(body))
	})
}

func vendorServerFunc(t *testing.T, h http.HandlerFunc) (*httptest.Server, *x509.CertPool, string) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(2),
		Subject:      pkix.Name{CommonName: "127.0.0.1"},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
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
	srv := httptest.NewUnstartedServer(h)
	srv.TLS = &tls.Config{Certificates: []tls.Certificate{tlsCert}, MinVersion: tls.VersionTLS12}
	srv.StartTLS()
	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM(certPEM)
	return srv, pool, srv.URL
}

func stringify(res Result) string {
	var b strings.Builder
	for _, ev := range res.Evidence {
		b.WriteString(ev.Key)
	}
	for k, v := range res.Observations {
		b.WriteString(k + v)
	}
	for _, l := range res.Limitations {
		b.WriteString(l)
	}
	return b.String()
}
