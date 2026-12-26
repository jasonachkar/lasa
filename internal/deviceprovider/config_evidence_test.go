package deviceprovider

import (
	"context"
	"net/http"
	"strings"
	"testing"

	"github.com/jasonachkar/lasa/internal/netsec"
)

func TestMikroTikCollectsServiceEvidenceWithoutRetainingSecrets(t *testing.T) {
	srv, pool, origin := vendorServerFunc(t, func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			t.Errorf("MikroTik used %s", r.Method)
		}
		switch r.URL.Path {
		case "/rest/system/resource":
			_, _ = w.Write([]byte(`{"board-name":"lab","version":"7.16.1","password":"CANARY-MT-SECRET"}`))
		case "/rest/ip/service":
			_, _ = w.Write([]byte(`[
				{"name":"telnet","disabled":"true","port":"23"},
				{"name":"ftp","disabled":"true","port":"21"},
				{"name":"www","disabled":"true","port":"80"},
				{"name":"www-ssl","disabled":"false","port":"443"},
				{"name":"ssh","disabled":"false","port":"22"}
			]`))
		case "/rest/snmp":
			_, _ = w.Write([]byte(`{"enabled":"true","trap-community":"CANARY-SNMP-COMMUNITY"}`))
		case "/rest/snmp/community":
			_, _ = w.Write([]byte(`[]`))
		case "/rest/ip/dns":
			_, _ = w.Write([]byte(`{"allow-remote-requests":"false","servers":"1.1.1.1"}`))
		case "/rest/system/logging/action":
			_, _ = w.Write([]byte(`[{"name":"remote","target":"remote","remote":"10.0.0.8"}]`))
		default:
			http.NotFound(w, r)
		}
	})
	defer srv.Close()
	t.Setenv("MT_USER", "ro")
	t.Setenv("MT_KEY", "fixture-mikrotik")
	res, err := (MikroTik{}).Collect(context.Background(), Target{
		AssetID: "rtr-1", Class: netsec.AssetRouter, Scope: "lab", Origin: origin,
		UsernameEnv: "MT_USER", CredentialEnv: "MT_KEY", Authorized: true, AllowLoopback: true, TLSRootCAs: pool, AllowedCIDRs: []string{"127.0.0.1/32"},
	})
	if err != nil {
		t.Fatal(err)
	}
	got := evidenceMap(res)
	if !got["dev.mgmt.encrypted_only"] {
		t.Fatalf("expected encrypted management evidence, got %+v", res.Evidence)
	}
	if !got["dev.snmp.legacy_disabled"] {
		t.Fatalf("expected legacy SNMP disabled evidence, got %+v", res.Evidence)
	}
	if !got["dev.dns.open_resolver_disabled"] {
		t.Fatalf("expected closed resolver evidence, got %+v", res.Evidence)
	}
	if !got["dev.logging.remote_enabled"] {
		t.Fatalf("expected remote logging evidence, got %+v", res.Evidence)
	}
	if _, claimed := got["dev.firmware.supported"]; claimed {
		t.Fatal("version inventory must not claim firmware support")
	}
	encoded := stringify(res)
	for _, secret := range []string{"fixture-mikrotik", "CANARY-MT-SECRET", "CANARY-SNMP-COMMUNITY"} {
		if strings.Contains(encoded, secret) {
			t.Fatalf("secret %q escaped into MikroTik result", secret)
		}
	}
	for _, ev := range res.Evidence {
		if ev.Verification != "unverified" {
			t.Fatalf("MikroTik evidence claimed verification: %+v", ev)
		}
	}
}

func TestMikroTikPlaintextServiceFailsEncryptedManagement(t *testing.T) {
	srv, pool, origin := vendorServerFunc(t, func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/rest/system/resource":
			_, _ = w.Write([]byte(`{"version":"7.16.1"}`))
		case "/rest/ip/service":
			_, _ = w.Write([]byte(`[{"name":"telnet","disabled":"false"},{"name":"www-ssl","disabled":"false"}]`))
		default:
			http.NotFound(w, r)
		}
	})
	defer srv.Close()
	t.Setenv("MT_USER", "ro")
	t.Setenv("MT_KEY", "fixture-mikrotik")
	res, err := (MikroTik{}).Collect(context.Background(), Target{
		AssetID: "rtr-1", Class: netsec.AssetRouter, Scope: "lab", Origin: origin,
		UsernameEnv: "MT_USER", CredentialEnv: "MT_KEY", Authorized: true, AllowLoopback: true, TLSRootCAs: pool, AllowedCIDRs: []string{"127.0.0.1/32"},
	})
	if err != nil {
		t.Fatal(err)
	}
	got := evidenceMap(res)
	enabled, ok := got["dev.mgmt.encrypted_only"]
	if !ok || enabled {
		t.Fatalf("enabled telnet must fail encrypted management, got %+v", res.Evidence)
	}
}

func TestOPNsenseDoesNotTreatUpdateStatusAsFirmwareSupport(t *testing.T) {
	srv, pool, origin := vendorServerFunc(t, func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			t.Errorf("OPNsense used %s", r.Method)
		}
		switch r.URL.Path {
		case "/api/core/firmware/info":
			_, _ = w.Write([]byte(`{"product":{"product_version":"24.7.11","product_name":"OPNsense"},"status":"ok"}`))
		case "/api/core/firmware/status":
			_, _ = w.Write([]byte(`{"status":"ok","status_msg":"Updates available"}`))
		case "/api/syslog/settings/get":
			_, _ = w.Write([]byte(`{"syslog":{"destinations":{"destination":[{"enabled":"1","hostname":"logs.example","transport":"tls4"}]}}}`))
		case "/api/unbound/settings/get":
			_, _ = w.Write([]byte(`{"unbound":{"general":{"enabled":"1"},"acls":{"acl":[{"enabled":"1","action":"allow","networks":"10.0.0.0/24"}]}}}`))
		default:
			http.NotFound(w, r)
		}
	})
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
	got := evidenceMap(res)
	if _, claimed := got["dev.firmware.supported"]; claimed {
		t.Fatal("firmware update status must not claim vendor support")
	}
	if !got["dev.logging.remote_enabled"] {
		t.Fatalf("expected remote syslog evidence, got %+v", res.Evidence)
	}
	if !got["dev.dns.open_resolver_disabled"] {
		t.Fatalf("expected unbound ACL evidence, got %+v", res.Evidence)
	}
	if strings.Contains(stringify(res), "fixture-secret") {
		t.Fatal("OPNsense credential leaked")
	}
}

func TestProxmoxCollectsVersionWithoutClaimingFirmwareSupport(t *testing.T) {
	srv, pool, origin := vendorServerFunc(t, func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api2/json/version":
			_, _ = w.Write([]byte(`{"data":{"version":"8.2.4","release":"8.2"}}`))
		case "/api2/json/cluster/firewall/options":
			_, _ = w.Write([]byte(`{"data":{"enable":1,"policy_in":"DROP"}}`))
		default:
			http.NotFound(w, r)
		}
	})
	defer srv.Close()
	t.Setenv("PVE_TOKEN", "user@pam!ro=uuid")
	res, err := (Proxmox{}).Collect(context.Background(), Target{
		AssetID: "hv-1", Class: netsec.AssetHypervisor, Scope: "lab", Origin: origin,
		CredentialEnv: "PVE_TOKEN", Authorized: true, AllowLoopback: true, TLSRootCAs: pool, AllowedCIDRs: []string{"127.0.0.1/32"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if res.Observations["version"] != "8.2.4" {
		t.Fatalf("expected Proxmox version observation, got %+v", res.Observations)
	}
	if _, claimed := evidenceMap(res)["dev.firmware.supported"]; claimed {
		t.Fatal("Proxmox version must not claim firmware support")
	}
}

func TestPrinterHTTPSCollectsLegacyProtocolEvidenceFromStatusXML(t *testing.T) {
	srv, pool, origin := vendorServerFunc(t, func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/DevMgmt/ProductStatusDyn.xml", "/DevMgmt/ProductConfigDyn.xml":
			_, _ = w.Write([]byte(`<ProductConfigDyn><NetworkServices><Telnet enabled="false"/><FTP enabled="false"/><HTTP enabled="false"/><HTTPS enabled="true"/></NetworkServices></ProductConfigDyn>`))
		default:
			http.NotFound(w, r)
		}
	})
	defer srv.Close()
	t.Setenv("PRN_TOKEN", "printer-ro")
	res, err := (PrinterHTTPS{}).Collect(context.Background(), Target{
		AssetID: "prn-1", Class: netsec.AssetPrinter, Scope: "lab", Origin: origin,
		CredentialEnv: "PRN_TOKEN", Authorized: true, AllowLoopback: true, TLSRootCAs: pool, AllowedCIDRs: []string{"127.0.0.1/32"},
	})
	if err != nil {
		t.Fatal(err)
	}
	got := evidenceMap(res)
	if !got["dev.printer.legacy_protocols_disabled"] {
		t.Fatalf("expected printer legacy protocol evidence, got %+v", res.Evidence)
	}
	if strings.Contains(stringify(res), "printer-ro") {
		t.Fatal("printer credential leaked")
	}
}

func evidenceMap(res Result) map[string]bool {
	out := map[string]bool{}
	for _, ev := range res.Evidence {
		if ev.Boolean != nil {
			out[ev.Key] = *ev.Boolean
		}
	}
	return out
}
