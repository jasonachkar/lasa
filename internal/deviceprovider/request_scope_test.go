package deviceprovider

import (
	"context"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/jasonachkar/lasa/internal/netsec"
)

func TestRouterOSRequestsOnlyNecessaryProperties(t *testing.T) {
	var requests atomic.Int32
	srv, pool, origin := vendorServerFunc(t, func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		expected := map[string]string{
			"/rest/system/resource":       "version",
			"/rest/ip/service":            "name,disabled",
			"/rest/ip/dns":                "allow-remote-requests",
			"/rest/system/logging/action": "name,target,remote",
			"/rest/system/logging":        "action,topics,disabled",
			"/rest/snmp":                  "enabled",
			"/rest/snmp/community":        "security,read-access,write-access",
		}
		if props, ok := expected[r.URL.Path]; !ok || r.URL.Query().Get(".proplist") != props {
			t.Errorf("unscoped RouterOS request to %s", r.URL.Path)
		}
		if _, _, ok := r.BasicAuth(); !ok {
			t.Error("expected a RouterOS API identity")
		}
		switch r.URL.Path {
		case "/rest/system/resource":
			_, _ = w.Write([]byte(`[{"version":"7.17.0"}]`))
		case "/rest/ip/dns":
			_, _ = w.Write([]byte(`[{"allow-remote-requests":"false"}]`))
		case "/rest/snmp":
			_, _ = w.Write([]byte(`[{"enabled":"false"}]`))
		case "/rest/snmp/community":
			t.Error("fetched unnecessary community settings")
		case "/rest/system/logging/action":
			_, _ = w.Write([]byte(`[{"name":"unused","target":"remote","remote":"192.0.2.1"}]`))
		case "/rest/system/logging":
			_, _ = w.Write([]byte(`[{"action":"memory","topics":"account","disabled":"false"}]`))
		default:
			http.NotFound(w, r)
		}
	})
	defer srv.Close()
	t.Setenv("MT_SECURITY_RO", "operator")
	t.Setenv("MT_SECURITY_API", "test-only")
	target := Target{AssetID: "gateway", Class: netsec.AssetRouter, Scope: "lab", Authorized: true, Origin: origin, CredentialEnv: "MT_SECURITY_API", UsernameEnv: "MT_SECURITY_RO", AllowLoopback: true, TLSRootCAs: pool, AllowedCIDRs: []string{"127.0.0.1/32"}}
	r, err := (MikroTik{}).Collect(t.Context(), target)
	if err != nil {
		t.Fatal(err)
	}
	if got := evidenceMap(r); got["dev.logging.remote_enabled"] || !got["dev.snmp.legacy_disabled"] || !got["dev.dns.open_resolver_disabled"] || r.Observations["version"] != "7.17.0" {
		t.Errorf("incorrect settings: %v", got)
	}
	target.UsernameEnv = ""
	n := requests.Load()
	if _, err = (MikroTik{}).Collect(t.Context(), target); err == nil || n != requests.Load() {
		t.Error("contacted RouterOS without a scoped basic-auth user")
	}
}

func TestUnscopedControllerCannotExpandSiteAuthorization(t *testing.T) {
	var reads atomic.Int32
	srv, pool, origin := vendorServerFunc(t, func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, "/info") {
			_, _ = w.Write([]byte(`{"applicationVersion":"10.6.109"}`))
			return
		}
		if strings.Contains(r.URL.Path, "/sites") {
			reads.Add(1)
		}
		_, _ = w.Write([]byte(`{"offset":0,"totalCount":2,"count":2,"data":[{"id":"aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"},{"id":"bbbbbbbb-aaaa-cccc-dddd-eeeeeeeeeeee"}]}`))
	})
	defer srv.Close()
	t.Setenv("CONTROLLER_API", "fixture")
	res, err := (UniFi{}).Collect(context.Background(), Target{AssetID: "gateway", Class: netsec.AssetWirelessAP, Scope: "lab", Authorized: true, Origin: origin, CredentialEnv: "CONTROLLER_API", AllowLoopback: true, TLSRootCAs: pool, AllowedCIDRs: []string{"127.0.0.1/32"}})
	if err != nil || reads.Load() > 0 || len(res.Evidence) != 1 {
		t.Fatalf("controller expanded into %d requests outside a site authorization (%v)", reads.Load(), err)
	}
}

func TestManagementInventoryRejectsNonJSONAndErrorPayloads(t *testing.T) {
	for _, value := range []string{"<html>login</html>", `null`, `{"error":"authentication failed"}`, `{"version":1,"version":2}`} {
		srv, pool, origin := vendorServer(t, "", value)
		t.Setenv("TEST_MGMT_API", "fixture")
		res, err := (HTTPSInventory{id: "https-readonly", classes: []netsec.AssetClass{netsec.AssetRouter}}).Collect(t.Context(), Target{AssetID: "gateway", Class: netsec.AssetRouter, Scope: "lab", Authorized: true, Origin: origin, CredentialEnv: "TEST_MGMT_API", AllowLoopback: true, TLSRootCAs: pool, AllowedCIDRs: []string{"127.0.0.1/32"}})
		srv.Close()
		if err == nil || len(res.Evidence) > 0 {
			t.Error("unsupported management document claimed successful inventory")
		}
	}
}
