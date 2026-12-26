package netsec

import (
	"context"
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/jasonachkar/lasa/internal/domain"
)

func buildLabEnvironment(now time.Time) Environment {
	snaps := []domain.Snapshot{
		{ScanID: "s-lnx", Completed: now, Host: domain.Host{ID: "lnx-app-01", OS: "linux", Distribution: "ubuntu 24.04"}, Assessment: &domain.BaselineAssessment{Verdict: domain.VerdictPass, TotalControls: 10, Passed: 10}},
		{ScanID: "s-win", Completed: now, Host: domain.Host{ID: "win-wks-01", OS: "windows", Distribution: "Windows 11"}, Assessment: &domain.BaselineAssessment{Verdict: domain.VerdictFail, TotalControls: 10, Passed: 7, Failed: 3}},
		{ScanID: "s-mac", Completed: now, Host: domain.Host{ID: "mac-dev-01", OS: "darwin", Distribution: "macOS 27"}, Assessment: &domain.BaselineAssessment{Verdict: domain.VerdictInconclusive, TotalControls: 10, Passed: 7, Unknown: 3}},
	}
	imp := TopologyImport{
		Source:      "lab_authorized_export",
		CollectedAt: now,
		Scope:       "isolated-lab",
		Segments: []NetworkSegment{
			{ID: "seg-server", Name: "Servers", VLAN: 20, Zone: "server", Sensitive: true},
			{ID: "seg-guest", Name: "Guest", VLAN: 99, Zone: "guest", Guest: true, Untrusted: true},
			{ID: "seg-mgmt", Name: "Management", VLAN: 10, Zone: "management", Sensitive: true},
		},
		Assets: []Asset{
			{ID: "rtr-1", Class: AssetRouter, ClassificationState: ClassVerified, Enrollment: EnrollmentImported, Segments: []string{"seg-mgmt", "seg-server"}, DeviceEvidence: map[string]string{"dev.mgmt.wan_exposed": "true", "dev.mgmt.encrypted_only": "true", "dev.firmware.supported": "true"}},
			{ID: "fw-1", Class: AssetFirewall, ClassificationState: ClassVerified, Enrollment: EnrollmentImported, Segments: []string{"seg-mgmt"}, DeviceEvidence: map[string]string{"dev.fw.default_deny_inbound": "true", "dev.fw.any_to_any_allow_count": "0"}},
			{ID: "sw-1", Class: AssetNetworkSwitch, ClassificationState: ClassVerified, Enrollment: EnrollmentImported, Segments: []string{"seg-mgmt"}, DeviceEvidence: map[string]string{}},
			{ID: "ap-1", Class: AssetWirelessAP, ClassificationState: ClassVerified, Enrollment: EnrollmentImported, Segments: []string{"seg-guest"}, DeviceEvidence: map[string]string{"dev.wifi.strong_security": "true", "dev.guest.isolated": "false"}},
			{ID: "prt-1", Class: AssetPrinter, ClassificationState: ClassVerified, Enrollment: EnrollmentImported, Segments: []string{"seg-server"}, DeviceEvidence: map[string]string{"dev.printer.legacy_protocols_disabled": "false"}},
			{ID: "nas-1", Class: AssetNAS, ClassificationState: ClassVerified, Enrollment: EnrollmentImported, Segments: []string{"seg-server"}, DeviceEvidence: map[string]string{"dev.nas.immutable_snapshots": "true", "dev.nas.guest_access_disabled": "false"}},
			{ID: "hyp-1", Class: AssetHypervisor, ClassificationState: ClassVerified, Enrollment: EnrollmentImported, Segments: []string{"seg-mgmt", "seg-server"}, DeviceEvidence: map[string]string{"dev.mgmt.isolated_vlan": "true"}},
			{ID: "iot-1", Class: AssetIoTDevice, ClassificationState: ClassInferred, Enrollment: EnrollmentUnverified, Segments: []string{"seg-server"}, EvidenceSource: "passive_neighbor", Model: "SHOULD_BE_CLEARED"},
			{ID: "clone-1", StableHostID: "lnx-app-01", Class: AssetLinuxServer, ClassificationState: ClassVerified, Enrollment: EnrollmentImported, Segments: []string{"seg-server"}},
		},
		Connections: []ConnectionRecord{
			{ID: "c1", Kind: ConnHostToHost, SourceAssetID: "iot-1", DestAssetID: "rtr-1", Service: "telnet", DestPort: 23, IsAdminPlane: true, State: ConnObserved, TransportSecurity: EvVerifiedWeak, EndpointAuth: EvVerifiedWeak, EvidenceSource: "lab"},
			{ID: "c2", Kind: ConnHostToStorage, SourceAssetID: "host:win-wks-01", DestAssetID: "nas-1", Service: "smb", DestPort: 445, State: ConnObserved, TransportSecurity: EvVerifiedWeak, EndpointAuth: EvVerifiedStrong, EvidenceSource: "lab"},
			{ID: "c3", Kind: ConnGuestToHost, SourceAssetID: "host:lnx-app-01", DestAssetID: "hyp-1", Service: "https", DestPort: 443, IsAdminPlane: true, State: ConnObserved, TransportSecurity: EvVerifiedStrong, EndpointAuth: EvVerifiedStrong, Isolation: EvVerifiedStrong, EvidenceSource: "lab"},
			{ID: "c4", Kind: ConnHostToHost, SourceAssetID: "iot-1", DestAssetID: "fw-1", Service: "https", DestPort: 443, State: ConnBlockedByPolicy, Isolation: EvVerifiedStrong, EvidenceSource: "fw_policy"},
		},
		Relationships: []TrustRelationship{
			{ID: "t1", FromAssetID: "iot-1", ToAssetID: "nas-1", Type: "authorized_to_access", Confidence: "high", EvidenceSource: "lab"},
			{ID: "t2", FromAssetID: "nas-1", ToAssetID: "iot-1", Type: "depends_on", Confidence: "low", EvidenceSource: "lab"}, // cycle test
		},
	}
	return CombineOfflineReports(snaps, []TopologyImport{imp}, now)
}

func TestLabEnvironmentSegmentationImpactCounterfactualAndPrivacy(t *testing.T) {
	now := time.Now().UTC()
	env := buildLabEnvironment(now)

	// Unverified passive neighbor must never claim verified model.
	for _, a := range env.Assets {
		if a.ID == "iot-1" && a.Model != "" {
			t.Fatalf("passive inferred asset must not assert exact model, got %q", a.Model)
		}
	}
	// Duplicate stable host ID conflict must be detected.
	if env.InventorySummary.ConflictCount == 0 {
		t.Fatal("expected duplicate_host_id conflict for clone-1 vs host:lnx-app-01")
	}
	// Missing switch device evidence must return UNKNOWN (never fabricated PASS).
	swUnknown := 0
	for _, dr := range env.DeviceResults {
		if dr.AssetID == "sw-1" && dr.Status == domain.ControlUnknown {
			swUnknown++
		}
	}
	if swUnknown == 0 {
		t.Fatal("switch with empty device evidence must report UNKNOWN controls")
	}

	// Hypothetical compromise impact must be cycle-safe, hypothetical=true, and classify blocked fw-1 as protected.
	imp, err := AnalyzeCompromiseImpact(env, "iot-1", ImpactOptions{MaxDepth: 4, MaxAssets: 50})
	if err != nil {
		t.Fatal(err)
	}
	if !imp.Hypothetical || imp.StrongCount < 2 || imp.ProtectedCount < 1 {
		t.Fatalf("unexpected impact report: %+v", imp)
	}

	// Counterfactual simulation must reduce findings without mutating live env.
	cf := SimulateCounterfactual(env, "iot-1", []CounterfactualChange{
		{Kind: ChangeIsolateUnmanaged},
		{Kind: ChangeRestrictAdminTrust, AssetID: "iot-1"},
	})
	if !cf.Simulated || cf.FindingsReduced <= 0 {
		t.Fatalf("expected counterfactual reduction, got %+v", cf)
	}

	// Posture summary separates coverage from risk index and never claims compromise probability.
	sum := SummarizePosture(env, PostureFilter{})
	if sum.IsCompromiseProb || sum.TotalAssets != len(env.Assets) {
		t.Fatalf("unexpected posture summary: %+v", sum)
	}
}

func TestSafeAPIClientBlocksSSRFAndUnapprovedHosts(t *testing.T) {
	c := SafeAPIClient{AllowedHosts: map[string]bool{"169.254.169.254": true}}
	if _, err := c.FetchReadOnly(context.Background(), "http://example.com"); err == nil {
		t.Fatal("must reject non-HTTPS scheme")
	}
	if _, err := c.FetchReadOnly(context.Background(), "https://unapproved.example.invalid/api"); err == nil {
		t.Fatal("must reject unapproved host")
	}
	if _, err := c.FetchReadOnly(context.Background(), "https://169.254.169.254/latest/meta-data/"); err == nil || !strings.Contains(err.Error(), "SSRF") {
		t.Fatalf("must block cloud metadata IP, got %v", err)
	}
}

func TestLocalPassiveModeIsStrictlyOfflineAndHonest(t *testing.T) {
	now := time.Now().UTC()
	snap := domain.Snapshot{
		ScanID: "local-1", Completed: now,
		Host:    domain.Host{ID: "mac-local", OS: "darwin"},
		Sockets: []domain.Socket{{Protocol: "tcp", Address: "127.0.0.1", Port: 8443, State: "LISTEN"}},
	}
	env := BuildLocalPassiveEnvironment(snap, now)
	if env.Mode != ModeLocalPassive || len(env.MissingVisibilityHints) == 0 {
		t.Fatalf("passive mode must disclose visibility limitations: %+v", env)
	}
	if !env.TopologyRedactedDefault {
		t.Fatal("topology must default to redacted for exports")
	}
}

type failingRoundTripper struct{}

func (failingRoundTripper) RoundTrip(r *http.Request) (*http.Response, error) {
	return nil, fmt.Errorf("unexpected outbound network request during offline scan: %s", r.URL.String())
}

func TestDefaultLocalScanMakesZeroNetworkRequests(t *testing.T) {
	orig := http.DefaultTransport
	http.DefaultTransport = failingRoundTripper{}
	defer func() { http.DefaultTransport = orig }()

	now := time.Now().UTC()
	env := BuildLocalPassiveEnvironment(domain.Snapshot{
		ScanID:    "offline-zero-net",
		Completed: now,
		Host:      domain.Host{ID: "mac-offline", OS: "darwin"},
		Sockets:   []domain.Socket{{Protocol: "tcp", Address: "0.0.0.0", Port: 22, State: "LISTEN"}},
	}, now)
	_ = SummarizePosture(env, PostureFilter{})
	_ = SimulateCounterfactual(env, "host:mac-offline", []CounterfactualChange{{Kind: ChangeIsolateUnmanaged}})
	_, _ = AnalyzeCompromiseImpact(env, "host:mac-offline", ImpactOptions{})
}
