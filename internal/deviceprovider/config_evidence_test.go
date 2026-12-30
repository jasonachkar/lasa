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
    {"name":"api","disabled":"true"},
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
		case "/rest/system/logging":
			_, _ = w.Write([]byte(`[{"action":"remote","topics":"account","disabled":"false"}]`))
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
			_, _ = w.Write([]byte(`<ProductConfigDyn><NetworkServices><Telnet enabled="false"/><FTP enabled="false"/><HTTP enabled="false"/><HTTPS enabled="true"/><SNMPv1 enabled="false"/><SNMPv2c enabled="false"/></NetworkServices></ProductConfigDyn>`))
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

func TestHTTPSReachabilityDoesNotClaimEncryptedOnlyManagement(t *testing.T) {
	check := func(t *testing.T, name string, res Result, err error) {
		t.Helper()
		if err != nil {
			t.Fatalf("%s collect: %v", name, err)
		}
		if _, claimed := evidenceMap(res)["dev.mgmt.encrypted_only"]; claimed {
			t.Fatalf("%s claimed encrypted-only management from HTTPS reachability alone", name)
		}
	}

	httpsSrv, httpsPool, httpsOrigin := vendorServer(t, "", `{"ok":true}`)
	defer httpsSrv.Close()
	t.Setenv("HTTPS_TOKEN", "fixture-https")
	res, err := HTTPSInventory{id: "https-readonly", classes: []netsec.AssetClass{netsec.AssetFirewall}}.Collect(context.Background(), Target{
		AssetID: "fw-1", Class: netsec.AssetFirewall, Scope: "lab", Origin: httpsOrigin,
		CredentialEnv: "HTTPS_TOKEN", Authorized: true, AllowLoopback: true, TLSRootCAs: httpsPool, AllowedCIDRs: []string{"127.0.0.1/32"},
	})
	check(t, "https-readonly", res, err)

	unifiSrv, unifiPool, unifiOrigin := vendorServer(t, "/proxy/network/integration/v1/info", `{"applicationVersion":"10.6.109"}`)
	defer unifiSrv.Close()
	t.Setenv("UNIFI_KEY", "fixture-unifi")
	res, err = (UniFi{}).Collect(context.Background(), Target{
		AssetID: "ap-1", Class: netsec.AssetWirelessAP, Scope: "lab", Origin: unifiOrigin,
		CredentialEnv: "UNIFI_KEY", Authorized: true, AllowLoopback: true, TLSRootCAs: unifiPool, AllowedCIDRs: []string{"127.0.0.1/32"},
	})
	check(t, "unifi-api", res, err)

	pveSrv, pvePool, pveOrigin := vendorServer(t, "", `{"data":{"version":"8.2.4"}}`)
	defer pveSrv.Close()
	t.Setenv("PVE_TOKEN", "user@pam!ro=uuid")
	res, err = (Proxmox{}).Collect(context.Background(), Target{
		AssetID: "hv-1", Class: netsec.AssetHypervisor, Scope: "lab", Origin: pveOrigin,
		CredentialEnv: "PVE_TOKEN", Authorized: true, AllowLoopback: true, TLSRootCAs: pvePool, AllowedCIDRs: []string{"127.0.0.1/32"},
	})
	check(t, "proxmox-api", res, err)

	vsSrv, vsPool, vsOrigin := vendorServer(t, "/api/appliance/system/version", `{"version":"8.0"}`)
	defer vsSrv.Close()
	t.Setenv("VS_TOKEN", "fixture-vsphere")
	res, err = (VSphere{}).Collect(context.Background(), Target{
		AssetID: "hv-1", Class: netsec.AssetHypervisor, Scope: "lab", Origin: vsOrigin,
		CredentialEnv: "VS_TOKEN", Authorized: true, AllowLoopback: true, TLSRootCAs: vsPool, AllowedCIDRs: []string{"127.0.0.1/32"},
	})
	check(t, "vsphere-api", res, err)

	opnSrv, opnPool, opnOrigin := vendorServer(t, "", `{"product":{"product_version":"24.7.11"}}`)
	defer opnSrv.Close()
	t.Setenv("OPN_USER", "ro")
	t.Setenv("OPN_KEY", "fixture-secret")
	res, err = OPNsense{}.Collect(context.Background(), Target{
		AssetID: "fw-1", Class: netsec.AssetFirewall, Scope: "lab", Origin: opnOrigin,
		UsernameEnv: "OPN_USER", CredentialEnv: "OPN_KEY", Authorized: true,
		AllowLoopback: true, TLSRootCAs: opnPool, AllowedCIDRs: []string{"127.0.0.1/32"},
	})
	check(t, "opnsense-api", res, err)

	prnSrv, prnPool, prnOrigin := vendorServer(t, "", `<ProductStatusDyn></ProductStatusDyn>`)
	defer prnSrv.Close()
	t.Setenv("PRN_TOKEN", "printer-ro")
	res, err = (PrinterHTTPS{}).Collect(context.Background(), Target{
		AssetID: "prn-1", Class: netsec.AssetPrinter, Scope: "lab", Origin: prnOrigin,
		CredentialEnv: "PRN_TOKEN", Authorized: true, AllowLoopback: true, TLSRootCAs: prnPool, AllowedCIDRs: []string{"127.0.0.1/32"},
	})
	check(t, "printer-https", res, err)
}

func TestUniFiCollectsWirelessAndGuestEvidenceWithoutRetainingSecrets(t *testing.T) {
	const siteID = "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"
	const corpID = "11111111-2222-3333-4444-555555555555"
	const guestID = "66666666-7777-8888-9999-aaaaaaaaaaaa"
	const guestNet = "bbbbbbbb-cccc-dddd-eeee-ffffffffffff"
	srv, pool, origin := vendorServerFunc(t, func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			t.Errorf("UniFi used %s", r.Method)
		}
		switch r.URL.Path {
		case "/proxy/network/integration/v1/info":
			_, _ = w.Write([]byte(`{"applicationVersion":"10.6.109"}`))
		case "/proxy/network/integration/v1/sites":
			_, _ = w.Write([]byte(`{"data":[{"id":"` + siteID + `","name":"Lab Site","internalReference":"default"}]}`))
		case "/proxy/network/integration/v1/sites/" + siteID + "/wifi/broadcasts":
			_, _ = w.Write([]byte(`{"count":2,"totalCount":2,"offset":0,"data":[
				{"id":"` + corpID + `","name":"Corp-SSID","enabled":true,"securityConfiguration":{"type":"WPA3_ENTERPRISE"},"network":{"type":"SPECIFIC","networkId":"cccccccc-dddd-eeee-ffff-000000000001"}},
				{"id":"` + guestID + `","name":"Guest-SSID","enabled":true,"securityConfiguration":{"type":"WPA3_PERSONAL"},"network":{"type":"SPECIFIC","networkId":"` + guestNet + `"}}
			]}`))
		case "/proxy/network/integration/v1/sites/" + siteID + "/wifi/broadcasts/" + corpID:
			_, _ = w.Write([]byte(`{"id":"` + corpID + `","name":"Corp-SSID","enabled":true,"clientIsolationEnabled":false,"securityConfiguration":{"type":"WPA3_ENTERPRISE","passphrase":"CANARY-UNIFI-PSK"},"network":{"type":"SPECIFIC","networkId":"cccccccc-dddd-eeee-ffff-000000000001"}}`))
		case "/proxy/network/integration/v1/sites/" + siteID + "/wifi/broadcasts/" + guestID:
			_, _ = w.Write([]byte(`{"id":"` + guestID + `","name":"Guest-SSID","enabled":true,"clientIsolationEnabled":true,"hotspotConfiguration":{"type":"CAPTIVE_PORTAL"},"securityConfiguration":{"type":"WPA3_PERSONAL","passphrase":"CANARY-UNIFI-GUEST"},"network":{"type":"SPECIFIC","networkId":"` + guestNet + `"}}`))
		case "/proxy/network/integration/v1/sites/" + siteID + "/networks/" + guestNet:
			_, _ = w.Write([]byte(`{"id":"` + guestNet + `","enabled":true,"isolationEnabled":true}`))
		case "/proxy/network/integration/v1/sites/" + siteID + "/networks":
			_, _ = w.Write([]byte(`{"count":2,"totalCount":2,"offset":0,"data":[
				{"id":"cccccccc-dddd-eeee-ffff-000000000001","name":"Corporate","enabled":true,"isolationEnabled":false,"management":"GATEWAY"},
				{"id":"` + guestNet + `","name":"Guest","enabled":true,"isolationEnabled":true,"management":"GATEWAY"}
			]}`))
		case "/proxy/network/integration/v1/sites/" + siteID + "/devices":
			_, _ = w.Write([]byte(`{"data":[{"id":"dddddddd-eeee-ffff-0000-111111111111","name":"AP-1","firmwareVersion":"7.0.0","mac":"aa:bb:cc:dd:ee:ff","ip":"10.9.8.7"}]}`))
		default:
			http.NotFound(w, r)
		}
	})
	defer srv.Close()
	t.Setenv("UNIFI_KEY", "fixture-unifi")
	res, err := (UniFi{}).Collect(context.Background(), Target{
		AssetID: "ap-1", SiteID: siteID, Class: netsec.AssetWirelessAP, Scope: "lab", Origin: origin,
		CredentialEnv: "UNIFI_KEY", Authorized: true, AllowLoopback: true, TLSRootCAs: pool, AllowedCIDRs: []string{"127.0.0.1/32"},
	})
	if err != nil {
		t.Fatal(err)
	}
	got := evidenceMap(res)
	if !got["dev.wifi.strong_security"] {
		t.Fatalf("expected strong wireless evidence, got %+v", res.Evidence)
	}
	if !got["dev.guest.isolated"] {
		t.Fatalf("expected guest isolation evidence, got %+v", res.Evidence)
	}
	if _, claimed := got["dev.firmware.supported"]; claimed {
		t.Fatal("UniFi firmwareVersion must not claim firmware support")
	}
	encoded := stringify(res)
	for _, leak := range []string{"fixture-unifi", "CANARY-UNIFI-PSK", "CANARY-UNIFI-GUEST", "Corp-SSID", "Guest-SSID", "aa:bb:cc:dd:ee:ff", "10.9.8.7"} {
		if strings.Contains(encoded, leak) {
			t.Fatalf("UniFi result retained %q", leak)
		}
	}
	for _, ev := range res.Evidence {
		if ev.Verification != "unverified" {
			t.Fatalf("UniFi evidence claimed verification: %+v", ev)
		}
	}
}

func TestUniFiOpenWirelessAndUnisolatedGuestFailClosed(t *testing.T) {
	const siteID = "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"
	const guestID = "66666666-7777-8888-9999-aaaaaaaaaaaa"
	srv, pool, origin := vendorServerFunc(t, func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/proxy/network/integration/v1/info":
			_, _ = w.Write([]byte(`{"applicationVersion":"10.6.109"}`))
		case "/proxy/network/integration/v1/sites":
			_, _ = w.Write([]byte(`{"data":[{"id":"` + siteID + `","name":"Lab","internalReference":"default"}]}`))
		case "/proxy/network/integration/v1/sites/" + siteID + "/wifi/broadcasts":
			_, _ = w.Write([]byte(`{"count":1,"totalCount":1,"offset":0,"data":[{"id":"` + guestID + `","name":"Open-Guest","enabled":true,"securityConfiguration":{"type":"OPEN"},"network":{"type":"NATIVE"}}]}`))
		case "/proxy/network/integration/v1/sites/" + siteID + "/wifi/broadcasts/" + guestID:
			_, _ = w.Write([]byte(`{"id":"` + guestID + `","enabled":true,"clientIsolationEnabled":false,"hotspotConfiguration":{"type":"CAPTIVE_PORTAL"},"securityConfiguration":{"type":"OPEN"}}`))
		default:
			http.NotFound(w, r)
		}
	})
	defer srv.Close()
	t.Setenv("UNIFI_KEY", "fixture-unifi")
	res, err := (UniFi{}).Collect(context.Background(), Target{
		AssetID: "ap-1", SiteID: siteID, Class: netsec.AssetWirelessAP, Scope: "lab", Origin: origin,
		CredentialEnv: "UNIFI_KEY", Authorized: true, AllowLoopback: true, TLSRootCAs: pool, AllowedCIDRs: []string{"127.0.0.1/32"},
	})
	if err != nil {
		t.Fatal(err)
	}
	got := evidenceMap(res)
	if strong, ok := got["dev.wifi.strong_security"]; !ok || strong {
		t.Fatalf("open wireless must produce a failing security evidence value, got %+v", res.Evidence)
	}
	if isolated, ok := got["dev.guest.isolated"]; !ok || isolated {
		t.Fatalf("unisolated guest must produce a failing isolation evidence value, got %+v", res.Evidence)
	}
}

func TestUniFiSitesOnlyFixtureRemainsReachableWithoutInventedConfig(t *testing.T) {
	srv, pool, origin := vendorServer(t, "/proxy/network/integration/v1/info", `{"applicationVersion":"10.6.109"}`)
	defer srv.Close()
	t.Setenv("UNIFI_KEY", "fixture-unifi")
	res, err := (UniFi{}).Collect(context.Background(), Target{
		AssetID: "ap-1", Class: netsec.AssetWirelessAP, Scope: "lab", Origin: origin,
		CredentialEnv: "UNIFI_KEY", Authorized: true, AllowLoopback: true, TLSRootCAs: pool, AllowedCIDRs: []string{"127.0.0.1/32"},
	})
	if err != nil {
		t.Fatal(err)
	}
	got := evidenceMap(res)
	if !got["dev.inventory.api_reachable"] {
		t.Fatal("empty site inventory lost reachability evidence")
	}
	if _, ok := got["dev.wifi.strong_security"]; ok {
		t.Fatal("empty site inventory invented wireless evidence")
	}
	if _, ok := got["dev.guest.isolated"]; ok {
		t.Fatal("empty site inventory invented guest isolation evidence")
	}
}

func TestVSphereCollectsApplianceAccessWithoutClaimingFirmwareSupport(t *testing.T) {
	srv, pool, origin := vendorServerFunc(t, func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			t.Errorf("vSphere used %s", r.Method)
		}
		switch r.URL.Path {
		case "/api/appliance/system/version":
			_, _ = w.Write([]byte(`{"version":"8.0.2","product":"VMware vCenter Server"}`))
		case "/api/appliance/access/ssh":
			_, _ = w.Write([]byte(`true`))
		case "/api/appliance/access/shell":
			_, _ = w.Write([]byte(`{"enabled":false,"timeout":0}`))
		case "/api/appliance/ntp":
			_, _ = w.Write([]byte(`["10.0.0.53","ntp.lab.internal"]`))
		default:
			http.NotFound(w, r)
		}
	})
	defer srv.Close()
	t.Setenv("VS_TOKEN", "fixture-vsphere")
	res, err := (VSphere{}).Collect(context.Background(), Target{
		AssetID: "hv-1", Class: netsec.AssetHypervisor, Scope: "lab", Origin: origin,
		CredentialEnv: "VS_TOKEN", Authorized: true, AllowLoopback: true, TLSRootCAs: pool, AllowedCIDRs: []string{"127.0.0.1/32"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if res.Observations["version"] != "8.0.2" {
		t.Fatalf("expected vSphere version observation, got %+v", res.Observations)
	}
	if res.Observations["ssh_enabled"] != "true" {
		t.Fatalf("expected SSH access observation, got %+v", res.Observations)
	}
	if res.Observations["shell_enabled"] != "false" {
		t.Fatalf("expected shell access observation, got %+v", res.Observations)
	}
	if res.Observations["ntp_server_count"] != "2" {
		t.Fatalf("expected NTP server count, got %+v", res.Observations)
	}
	if _, claimed := evidenceMap(res)["dev.firmware.supported"]; claimed {
		t.Fatal("vSphere version must not claim firmware support")
	}
	encoded := stringify(res)
	for _, leak := range []string{"fixture-vsphere", "10.0.0.53", "ntp.lab.internal"} {
		if strings.Contains(encoded, leak) {
			t.Fatalf("vSphere result retained %q", leak)
		}
	}
	for _, ev := range res.Evidence {
		if ev.Verification != "unverified" {
			t.Fatalf("vSphere evidence claimed verification: %+v", ev)
		}
	}
}

func TestVSphereEmptySSHResponseDoesNotClaimDisabledAccess(t *testing.T) {
	srv, pool, origin := vendorServerFunc(t, func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/appliance/system/version":
			_, _ = w.Write([]byte(`{"version":"8.0"}`))
		case "/api/appliance/access/ssh":
			w.WriteHeader(http.StatusOK)
		default:
			http.NotFound(w, r)
		}
	})
	defer srv.Close()
	t.Setenv("VS_TOKEN", "fixture-vsphere")
	res, err := (VSphere{}).Collect(context.Background(), Target{
		AssetID: "hv-1", Class: netsec.AssetHypervisor, Scope: "lab", Origin: origin,
		CredentialEnv: "VS_TOKEN", Authorized: true, AllowLoopback: true, TLSRootCAs: pool, AllowedCIDRs: []string{"127.0.0.1/32"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if res.Observations["ssh_enabled"] == "false" {
		t.Fatal("empty SSH response was treated as disabled access")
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

func TestUCISecurityQuotedSectionAndMikroTikMultiTopicLogging(t *testing.T) {
	// Quoted UCI section type emitted by `uci export wireless`
	wifi, telnet := readUCISecurity([]byte("config 'wifi-iface' 'default_radio0'\n\toption mode 'ap'\n\toption encryption 'none'\nconfig 'telnet' 't0'\n\toption enable '1'\n"))
	if wifi == nil || *wifi {
		t.Errorf("quoted wifi-iface with encryption='none' should yield wifi=false, got %v", wifi)
	}
	if !telnet {
		t.Errorf("quoted telnet section with enable='1' should yield telnet=true")
	}

	// RouterOS multiple remote logging rules + comma-separated topics
	actions := []byte(`[{"name":"syslog","target":"remote","remote":"10.0.0.8"}]`)
	rulesMulti := []byte(`[
		{"action":"syslog","topics":"system","disabled":"false"},
		{"action":"syslog","topics":"info,account","disabled":"false"}
	]`)
	if remote, ok := mikrotikRemoteLogging(actions, rulesMulti); !ok || !remote {
		t.Errorf("mikrotikRemoteLogging multi-rule with info,account = (%v, %v), want (true, true)", remote, ok)
	}
	rulesNegated := []byte(`[{"action":"syslog","topics":"info,!account","disabled":"false"}]`)
	if remote, ok := mikrotikRemoteLogging(actions, rulesNegated); !ok || remote {
		t.Errorf("mikrotikRemoteLogging negated !account = (%v, %v), want (false, true)", remote, ok)
	}
}
