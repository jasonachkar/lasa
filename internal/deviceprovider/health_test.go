package deviceprovider

import (
	"context"
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/jasonachkar/lasa/internal/domain"
	"github.com/jasonachkar/lasa/internal/netsec"
	"github.com/jasonachkar/lasa/internal/report"
)

func TestProvidersExposeHealthNormalizeAndEvidenceTypes(t *testing.T) {
	authorized := Target{AssetID: "dev-1", Class: netsec.AssetFirewall, Scope: "lab", Origin: "https://device.test", Authorized: true, ImportPath: "/tmp/report.json"}
	unauthorized := authorized
	unauthorized.Authorized = false
	for _, p := range Registry() {
		if len(p.SupportedEvidence()) == 0 {
			t.Fatalf("%s declared no evidence types", p.ID())
		}
		if _, err := p.Normalize(Result{Evidence: []domain.EvidenceRecord{{Key: "dev.mgmt.encrypted_only"}}}); err != nil {
			t.Fatalf("%s normalize: %v", p.ID(), err)
		}
		health := p.Health(context.Background(), unauthorized)
		if health.OK || health.Status != "unauthorized" {
			t.Fatalf("%s reported healthy without authorization: %+v", p.ID(), health)
		}
		_ = p.Health(context.Background(), authorized)
	}
	if health := (LASAAgent{}).Health(context.Background(), Target{AssetID: "host:1", Class: netsec.AssetLinuxServer, Scope: "lab", Authorized: true}); health.Status != "missing_report" {
		t.Fatalf("lasa agent health without report: %+v", health)
	}
}

func TestHTTPSInventoryUniFiAndVSphereCollectAuthorizedFixtures(t *testing.T) {
	srv, pool, origin := vendorServer(t, "", `{"version":"1.2.3"}`)
	defer srv.Close()
	t.Setenv("HTTPS_TOKEN", "fixture-https")
	https := HTTPSInventory{id: "https-readonly", classes: []netsec.AssetClass{netsec.AssetFirewall}}
	res, err := https.Collect(context.Background(), Target{
		AssetID: "fw-1", Class: netsec.AssetFirewall, Scope: "lab", Origin: origin,
		CredentialEnv: "HTTPS_TOKEN", Authorized: true, AllowLoopback: true, TLSRootCAs: pool, AllowedCIDRs: []string{"127.0.0.1/32"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(stringify(res), "fixture-https") {
		t.Fatal("HTTPS credential leaked into observations")
	}
	if health := https.Health(context.Background(), Target{AssetID: "fw-1", Class: netsec.AssetFirewall, Scope: "lab", Origin: origin, Authorized: true}); !health.OK {
		t.Fatalf("authorized HTTPS health: %+v", health)
	}

	t.Setenv("UNIFI_KEY", "fixture-unifi")
	unifiSrv, unifiPool, unifiOrigin := vendorServer(t, "/proxy/network/integration/v1/info", `{"applicationVersion":"10.6.109"}`)
	defer unifiSrv.Close()
	if _, err := (UniFi{}).Collect(context.Background(), Target{
		AssetID: "ap-1", Class: netsec.AssetWirelessAP, Scope: "lab", Origin: unifiOrigin,
		CredentialEnv: "UNIFI_KEY", Authorized: true, AllowLoopback: true, TLSRootCAs: unifiPool, AllowedCIDRs: []string{"127.0.0.1/32"},
	}); err != nil {
		t.Fatal(err)
	}

	t.Setenv("VS_TOKEN", "fixture-vsphere")
	vsSrv, vsPool, vsOrigin := vendorServer(t, "/api/appliance/system/version", `{"version":"8.0"}`)
	defer vsSrv.Close()
	if _, err := (VSphere{}).Collect(context.Background(), Target{
		AssetID: "hv-1", Class: netsec.AssetHypervisor, Scope: "lab", Origin: vsOrigin,
		CredentialEnv: "VS_TOKEN", Authorized: true, AllowLoopback: true, TLSRootCAs: vsPool, AllowedCIDRs: []string{"127.0.0.1/32"},
	}); err != nil {
		t.Fatal(err)
	}

	t.Setenv("MT_USER", "ro")
	t.Setenv("MT_KEY", "fixture-mikrotik")
	mtSrv, mtPool, mtOrigin := vendorServerFunc(t, func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			t.Errorf("MikroTik used %s", r.Method)
		}
		_, _ = w.Write([]byte(`{"board-name":"lab","version":"7.16"}`))
	})
	defer mtSrv.Close()
	if _, err := (MikroTik{}).Collect(context.Background(), Target{
		AssetID: "rtr-1", Class: netsec.AssetRouter, Scope: "lab", Origin: mtOrigin,
		UsernameEnv: "MT_USER", CredentialEnv: "MT_KEY", Authorized: true, AllowLoopback: true, TLSRootCAs: mtPool, AllowedCIDRs: []string{"127.0.0.1/32"},
	}); err != nil {
		t.Fatal(err)
	}
}

func TestLASAAgentCollectsLocalReportWithoutClaimingVerification(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "host.json")
	snap := domain.Snapshot{
		Schema:     domain.SchemaVersion,
		ScanID:     "scan-1",
		Complete:   true,
		Completed:  time.Now().UTC(),
		Host:       domain.Host{ID: "host:1", OS: "linux", Architecture: "amd64"},
		Assessment: &domain.BaselineAssessment{Verdict: domain.VerdictFail},
	}
	domain.EmptyCollections(&snap)
	raw, err := report.Marshal(snap)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := (LASAAgent{}).Collect(context.Background(), Target{AssetID: "host:1", Class: netsec.AssetLinuxServer, Scope: "lab", Authorized: true}); err == nil {
		t.Fatal("missing report path accepted")
	}
	res, err := (LASAAgent{}).Collect(context.Background(), Target{
		AssetID: "host:1", Class: netsec.AssetLinuxServer, Scope: "lab", ImportPath: path, Authorized: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Evidence) == 0 {
		t.Fatal("expected host report evidence")
	}
	for _, ev := range res.Evidence {
		if ev.Verification != "unverified" {
			t.Fatalf("decoded report claimed verification: %+v", ev)
		}
	}
	encoded, _ := json.Marshal(res)
	if strings.Contains(string(encoded), "BEGIN") {
		t.Fatal("private key material appeared in agent result")
	}
}

func TestObserveInventoryKeepsVersionFieldsOnly(t *testing.T) {
	got := observeInventory([]byte(`{"version":"1.0","password":"CANARY-SECRET","data":{"version":"2.0"}}`))
	if got["version"] != "2.0" && got["version"] != "1.0" {
		t.Fatalf("version not observed: %+v", got)
	}
	if _, ok := got["password"]; ok {
		t.Fatal("secret field retained from inventory JSON")
	}
	raw := observeInventory([]byte("not-json"))
	if raw["response_bytes"] == "" {
		t.Fatalf("non-JSON inventory lost byte count: %+v", raw)
	}
}
