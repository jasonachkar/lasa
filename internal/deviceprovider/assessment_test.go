package deviceprovider

import (
	"encoding/json"
	"net/http"
	"testing"
	"time"

	"github.com/jasonachkar/lasa/internal/domain"
	"github.com/jasonachkar/lasa/internal/netsec"
)

func TestLiveAssessmentRequiresScopedAuthenticatedMeasurements(t *testing.T) {
	fixtures := map[string]string{
		"/rest/system/resource": `{"version":"7.16.1"}`,
		"/rest/ip/service":      `[{"name":"ftp","disabled":true},{"name":"telnet","disabled":false},{"name":"www","disabled":true},{"name":"api","disabled":true}]`,
		"/rest/ip/dns":          `[{"allow-remote-requests":"false"}]`,
	}
	srv, roots, origin := vendorServerFunc(t, func(w http.ResponseWriter, r *http.Request) {
		if user, pass, ok := r.BasicAuth(); !ok || user != "reader" || pass != "local-test-value" {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		if raw, ok := fixtures[r.URL.Path]; ok {
			_, _ = w.Write([]byte(raw))
			return
		}
		http.NotFound(w, r)
	})
	defer srv.Close()
	t.Setenv("MT_RO_USER", "reader")
	t.Setenv("MT_RO_KEY", "local-test-value")
	target := Target{AssetID: "edge", Class: netsec.AssetRouter, Scope: "lab", Authorized: true, Origin: origin, CredentialEnv: "MT_RO_KEY", UsernameEnv: "MT_RO_USER", AllowLoopback: true, TLSRootCAs: roots, AllowedCIDRs: []string{"127.0.0.1/32"}, ExpiresAt: time.Now().UTC().Add(2 * time.Minute)}
	live, err := Assess(t.Context(), "mikrotik-rest", target)
	if err != nil {
		t.Fatal(err)
	}
	if live.Verdict != domain.VerdictFail || live.Asset.Enrollment != netsec.EnrollmentEnrolled || live.Asset.LastAssessed.IsZero() {
		t.Fatalf("verified violation missing: %+v", live)
	}
	results := func(a netsec.Asset, at time.Time) map[string]domain.ControlStatus {
		out := map[string]domain.ControlStatus{}
		for _, r := range netsec.AssessDeviceControlsAt(a, at) {
			out[r.ControlID] = r.Status
		}
		return out
	}
	now := time.Now().UTC()
	got := results(live.Asset, now)
	if got["LASA-NET-RTR-0004"] != domain.ControlFail || got["LASA-NET-RTR-0009"] != domain.ControlPass || got["LASA-NET-RTR-0005"] != domain.ControlUnknown || got["LASA-NET-RTR-0007"] != domain.ControlUnknown {
		t.Fatalf("overstated or incomplete results: %+v", got)
	}
	if results(live.Asset, target.ExpiresAt)["LASA-NET-RTR-0009"] != domain.ControlUnknown {
		t.Error("control outlived authorization")
	}
	b, err := json.Marshal(live.Asset)
	if err != nil {
		t.Fatal(err)
	}
	var replay netsec.Asset
	if err = json.Unmarshal(b, &replay); err != nil {
		t.Fatal(err)
	}
	if results(replay, now)["LASA-NET-RTR-0009"] != domain.ControlUnknown {
		t.Fatal("JSON forged a live receipt")
	}
	delete(fixtures, "/rest/ip/service")
	partial, err := Assess(t.Context(), "mikrotik-rest", target)
	if err != nil || partial.Verdict != domain.VerdictInconclusive {
		t.Fatalf("partial read looked healthy: %+v %v", partial, err)
	}
	t.Setenv("MT_RO_KEY", "wrong-fixture-value")
	if _, err = Assess(t.Context(), "mikrotik-rest", target); err == nil {
		t.Error("accepted failed authentication")
	}
}

func TestProviderCannotPromoteOfflineOrUnboundEvidence(t *testing.T) {
	t.Setenv("MT_RO_KEY", "fixture")
	target := Target{AssetID: "edge", Class: netsec.AssetRouter, Scope: "lab", Authorized: true, Origin: "https://127.0.0.1:0", CredentialEnv: "MT_RO_KEY", UsernameEnv: "MT_RO_USER"}
	for _, id := range []string{"structured-config-import", "openwrt-offline", "lasa-agent", "unknown", "mikrotik-rest"} {
		if _, err := Assess(t.Context(), id, target); err == nil {
			t.Errorf("accepted unsupported provider or absent expiry %s", id)
		}
	}
}
