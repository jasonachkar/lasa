package deviceprovider

import (
	"context"
	"os"
	"testing"

	"github.com/jasonachkar/lasa/internal/netsec"
)

// These run only in the Live device integrations workflow, against software the
// job starts itself. Fixture tests cover the other providers.

func liveValues(t *testing.T, p Provider, target Target) map[string]bool {
	t.Helper()
	got, err := p.Collect(context.Background(), target)
	if err != nil {
		t.Fatal(err)
	}
	values := map[string]bool{}
	for _, e := range got.Evidence {
		if e.Boolean != nil {
			values[e.Key] = *e.Boolean
		} else {
			values[e.Key] = true
		}
	}
	return values
}

func TestLiveSNMPv3Agent(t *testing.T) {
	addr := os.Getenv("LASA_LIVE_SNMP_ADDR")
	if addr == "" {
		t.Skip("set by the live device workflow")
	}
	target := Target{AssetID: "live-snmp", Class: netsec.AssetRouter, Scope: "ci", Origin: addr, AllowedCIDRs: []string{"172.16.0.0/12"},
		UsernameEnv: "LASA_LIVE_SNMP_USER", CredentialEnv: "LASA_LIVE_SNMP_AUTH", PrivacyEnv: "LASA_LIVE_SNMP_PRIV", Authorized: true}
	got := liveValues(t, SNMPv3{}, target)
	for _, key := range []string{"dev.inventory.sysdescr_present", "dev.inventory.sysservices", "dev.ipv4.forwarding"} {
		if _, ok := got[key]; !ok {
			t.Errorf("no %s from a real agent: %v", key, got)
		}
	}
}

func TestLiveOpenWrtExport(t *testing.T) {
	weak, strong := os.Getenv("LASA_LIVE_OPENWRT_WEAK"), os.Getenv("LASA_LIVE_OPENWRT_STRONG")
	if weak == "" || strong == "" {
		t.Skip("set by the live device workflow")
	}
	for path, want := range map[string]bool{weak: false, strong: true} {
		got := liveValues(t, OpenWrtImport{}, Target{AssetID: "live-ap", Class: netsec.AssetWirelessAP, Scope: "ci", ImportPath: path, Authorized: true})
		if value, ok := got["dev.wifi.strong_security"]; !ok || value != want {
			t.Errorf("%s: wifi strength = %v (present %v), want %v", path, value, ok, want)
		}
	}
}
