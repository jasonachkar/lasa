package deviceprovider

import (
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jasonachkar/lasa/internal/netsec"
)

func TestProviderSessionKeepsCredentialScopeAndRate(t *testing.T) {
	var calls atomic.Int32
	var first, last atomic.Int64
	srv, pool, origin := vendorServerFunc(t, func(w http.ResponseWriter, r *http.Request) {
		if calls.Add(1) == 1 {
			first.Store(time.Now().UnixNano())
		}
		last.Store(time.Now().UnixNano())
		_, _ = w.Write([]byte(`{"version":"8.2.1"}`))
	})
	defer srv.Close()
	t.Setenv("LAB_RO_USER", "tester")
	t.Setenv("LAB_RO_API", "scoped-fixture")
	target := Target{AssetID: "gateway", Class: netsec.AssetRouter, Scope: "lab", Authorized: true, Origin: origin, CredentialEnv: "LAB_RO_API", UsernameEnv: "LAB_RO_USER", AllowLoopback: true, TLSRootCAs: pool, AllowedCIDRs: []string{"127.0.0.1/32"}}
	generic := HTTPSInventory{id: "https-readonly", classes: []netsec.AssetClass{netsec.AssetRouter}}
	for _, suffix := range []string{"/admin", "?limit=3", "#redirect", "/api/../api"} {
		bad := target
		bad.Origin += suffix
		if _, err := generic.Collect(t.Context(), bad); err == nil || calls.Load() > 0 {
			t.Errorf("accepted non-origin %s", suffix)
		}
		calls.Store(0)
	}
	if _, err := (MikroTik{}).Collect(t.Context(), target); err != nil {
		t.Fatal(err)
	}
	if calls.Load() < 4 || last.Load()-first.Load() < int64(250*time.Millisecond) {
		t.Errorf("each of %d API requests received a new rate budget", calls.Load())
	}
	calls.Store(0)
	target.ExpiresAt = time.Now().Add(20 * time.Millisecond)
	_, _ = (MikroTik{}).Collect(t.Context(), target)
	if calls.Load() > 1 {
		t.Errorf("sent %d requests despite expiring grant", calls.Load())
	}
}

func TestProviderResponseBudgetAppliesToConfigurationEndpoints(t *testing.T) {
	srv, pool, origin := vendorServer(t, "", `{"version":"8.2.1","unused":"`+strings.Repeat("x", maxProviderBytes)+`"}`)
	defer srv.Close()
	t.Setenv("PVE_FIXTURE", "local-api")
	_, err := (Proxmox{}).Collect(t.Context(), Target{AssetID: "host", Class: netsec.AssetHypervisor, Scope: "lab", Authorized: true, Origin: origin, CredentialEnv: "PVE_FIXTURE", AllowLoopback: true, TLSRootCAs: pool, AllowedCIDRs: []string{"127.0.0.1/32"}})
	if err == nil {
		t.Fatal("accepted an oversized management response")
	}
}
