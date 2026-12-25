package assessment

import (
	"strings"
	"testing"
	"time"

	"github.com/jasonachkar/lasa/internal/domain"
)

func TestCrossPlatformCatalogCountsAndUniqueness(t *testing.T) {
	all := Catalog()
	if len(all) != 2755 {
		t.Fatalf("expected 2755 total controls across Linux+Windows+macOS, got %d", len(all))
	}

	seen := make(map[string]bool, len(all))
	for _, sp := range all {
		if sp.ID == "" {
			t.Fatal("catalog contains control with empty ID")
		}
		if seen[sp.ID] {
			t.Fatalf("duplicate control ID across multi-OS catalog: %s", sp.ID)
		}
		seen[sp.ID] = true
		if sp.Evaluate == nil {
			t.Fatalf("control %s has nil Evaluate function", sp.ID)
		}
	}

	linuxSpecs := CatalogForOS("linux")
	defaultSpecs := CatalogForOS("")
	winSpecs := CatalogForOS("windows")
	macSpecs := CatalogForOS("darwin")

	if len(linuxSpecs) != 935 {
		t.Fatalf("expected 935 Linux controls, got %d", len(linuxSpecs))
	}
	if len(defaultSpecs) != 935 {
		t.Fatalf("expected CatalogForOS(\"\") to default to 935 Linux controls, got %d", len(defaultSpecs))
	}
	if len(winSpecs) != 1058 {
		t.Fatalf("expected 1058 Windows controls, got %d", len(winSpecs))
	}
	if len(macSpecs) != 762 {
		t.Fatalf("expected 762 macOS controls, got %d", len(macSpecs))
	}

	// Verify strict OS partitioning: zero overlap between OS catalogs.
	for _, sp := range linuxSpecs {
		if ok, _ := sp.AppliesToOS("windows"); ok {
			t.Fatalf("Linux control %s must not apply to windows", sp.ID)
		}
		if ok, _ := sp.AppliesToOS("darwin"); ok {
			t.Fatalf("Linux control %s must not apply to darwin", sp.ID)
		}
	}
	for _, sp := range winSpecs {
		if !strings.HasPrefix(sp.ID, "LASA-WIN-") {
			t.Fatalf("Windows catalog contains unexpected control ID %s", sp.ID)
		}
		if ok, _ := sp.AppliesToOS("linux"); ok {
			t.Fatalf("Windows control %s must not apply to linux", sp.ID)
		}
		if ok, _ := sp.AppliesToOS("darwin"); ok {
			t.Fatalf("Windows control %s must not apply to darwin", sp.ID)
		}
	}
	for _, sp := range macSpecs {
		if !strings.HasPrefix(sp.ID, "LASA-MACOS-") {
			t.Fatalf("macOS catalog contains unexpected control ID %s", sp.ID)
		}
		if ok, _ := sp.AppliesToOS("linux"); ok {
			t.Fatalf("macOS control %s must not apply to linux", sp.ID)
		}
		if ok, _ := sp.AppliesToOS("windows"); ok {
			t.Fatalf("macOS control %s must not apply to windows", sp.ID)
		}
	}

	// Verify every control referenced in NamedOverlayControls exists in Catalog().
	for overlay, ids := range NamedOverlayControls {
		if len(ids) == 0 {
			t.Errorf("overlay %q has no controls", overlay)
		}
		for _, id := range ids {
			if !seen[id] {
				t.Errorf("overlay %q references unknown control ID %s", overlay, id)
			}
		}
	}
}

func TestCrossPlatformBaselinesRegisteredAndAutoResolution(t *testing.T) {
	winBaselines := []string{
		"windows-workstation", "windows-developer", "windows-enterprise",
		"windows-server", "windows-server-core", "windows-domain-controller",
		"windows-high-security", "windows-cloud-server", "windows-vm",
		"windows-container-host",
	}
	macBaselines := []string{
		"macos-personal", "macos-developer", "macos-enterprise",
		"macos-high-security", "macos-build-agent", "macos-vm",
		"macos-intel", "macos-apple-silicon",
	}
	linuxBaselines := []string{
		"general", "workstation", "server", "hardened", "container", "wsl",
	}

	for _, bl := range append(append(linuxBaselines, winBaselines...), macBaselines...) {
		if !ValidBaselines[bl] || !IsValidBaseline(bl) {
			t.Errorf("baseline %q missing from ValidBaselines / IsValidBaseline", bl)
		}
	}
	for _, bl := range append(winBaselines, macBaselines...) {
		if _, ok := NamedOverlayControls[bl]; !ok {
			t.Errorf("cross-platform baseline %q missing from NamedOverlayControls", bl)
		}
	}
	if IsValidBaseline("not-a-real-baseline") {
		t.Error("IsValidBaseline returned true for bogus baseline")
	}

	// Auto baseline resolution matrix across Linux, Windows, and macOS.
	cases := []struct {
		name string
		req  string
		plat *domain.PlatformInfo
		want string
		auto bool
	}{
		{"linux_nil", "auto", nil, "general", true},
		{"linux_native", "", &domain.PlatformInfo{DistroFamily: "debian", DistroID: "ubuntu", Environment: "native"}, "general", true},
		{"linux_wsl2", "auto", &domain.PlatformInfo{DistroFamily: "debian", Environment: "wsl2"}, "wsl", true},
		{"linux_container", "auto", &domain.PlatformInfo{Environment: "container"}, "container", true},
		{"linux_explicit", "hardened", &domain.PlatformInfo{Environment: "wsl2"}, "hardened", false},

		{"windows_workstation", "auto", &domain.PlatformInfo{DistroFamily: "windows", DistroID: "windows-11", Arch: "amd64"}, "windows-workstation", true},
		{"windows_server_id", "", &domain.PlatformInfo{DistroFamily: "windows", DistroID: "windows-server-2022"}, "windows-server", true},
		{"windows_dc_env", "auto", &domain.PlatformInfo{DistroFamily: "windows", DistroID: "windows", Environment: "domain-controller"}, "windows-server", true},
		{"windows_scm_init", "auto", &domain.PlatformInfo{InitSystem: "scm"}, "windows-workstation", true},
		{"windows_explicit", "windows-domain-controller", &domain.PlatformInfo{DistroFamily: "windows"}, "windows-domain-controller", false},

		{"macos_arm64", "auto", &domain.PlatformInfo{DistroFamily: "darwin", DistroID: "macos", Arch: "arm64"}, "macos-apple-silicon", true},
		{"macos_aarch64", "", &domain.PlatformInfo{InitSystem: "launchd", Arch: "aarch64"}, "macos-apple-silicon", true},
		{"macos_intel", "auto", &domain.PlatformInfo{DistroFamily: "darwin", DistroID: "macos", Arch: "x86_64"}, "macos-personal", true},
		{"macos_explicit", "macos-high-security", &domain.PlatformInfo{DistroFamily: "darwin", Arch: "arm64"}, "macos-high-security", false},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, auto := ResolveBaseline(tc.req, tc.plat)
			if got != tc.want || auto != tc.auto {
				t.Fatalf("ResolveBaseline(%q, %+v) = (%q, %v), want (%q, %v)", tc.req, tc.plat, got, auto, tc.want, tc.auto)
			}
		})
	}
}

func TestCrossPlatformEvaluateEndToEnd(t *testing.T) {
	now := time.Date(2026, 12, 19, 14, 0, 0, 0, time.UTC)

	t.Run("empty_snapshots_never_false_pass", func(t *testing.T) {
		for _, tc := range []struct {
			osName   string
			arch     string
			dist     string
			wantAuto string
		}{
			{"linux", "amd64", "Ubuntu 24.04", "general"},
			{"windows", "amd64", "Windows 11 Pro", "windows-workstation"},
			{"windows", "amd64", "Windows Server 2022", "windows-server"},
			{"darwin", "arm64", "macOS 15.2", "macos-apple-silicon"},
			{"darwin", "amd64", "macOS 15.2", "macos-personal"},
		} {
			snap := &domain.Snapshot{
				Schema:    domain.SchemaVersion,
				ScanID:    "empty-" + tc.osName,
				Completed: now,
				Host:      domain.Host{ID: "h-" + tc.osName, OS: tc.osName, Architecture: tc.arch, Distribution: tc.dist},
			}
			results, assess, _ := Evaluate(snap, Options{Baseline: "auto"})
			if want := len(CatalogForOS(tc.osName)); len(results) != want {
				t.Fatalf("%s (%s): expected %d results, got %d", tc.osName, tc.dist, want, len(results))
			}
			if assess.Baseline != tc.wantAuto || !assess.AutoDetected {
				t.Fatalf("%s (%s): expected auto baseline %q, got %q (auto=%v)", tc.osName, tc.dist, tc.wantAuto, assess.Baseline, assess.AutoDetected)
			}
			if assess.Passed != 0 || assess.Verdict == domain.VerdictPass {
				t.Fatalf("%s (%s): empty snapshot must never PASS (passed=%d verdict=%s)", tc.osName, tc.dist, assess.Passed, assess.Verdict)
			}
			// Policy fingerprint matches ComputePolicyFingerprint(baseline, baseline, nil, nil, now).
			wantFP := ComputePolicyFingerprint(tc.wantAuto, tc.wantAuto, nil, nil, now)
			if assess.PolicyFingerprint != wantFP {
				t.Fatalf("%s (%s): policy fingerprint mismatch: Evaluate=%s ComputePolicyFingerprint=%s", tc.osName, tc.dist, assess.PolicyFingerprint, wantFP)
			}
		}
	})

	t.Run("linux_secure_and_insecure", func(t *testing.T) {
		sec := &domain.Snapshot{
			Host:      domain.Host{ID: "lin-sec", OS: "linux"},
			Platform:  &domain.PlatformInfo{Environment: "native"},
			Completed: now,
			Observations: []domain.Observation{
				domain.Fact("lin-sec", "kernel.randomize_va_space", "2", "/proc/sys/kernel/randomize_va_space", "kernel", domain.Observed, now),
				domain.Fact("lin-sec", "ssh.installed", "true", "/etc/ssh/sshd_config", "ssh", domain.Observed, now),
				domain.Fact("lin-sec", "ssh.permit_root_login", "no", "/etc/ssh/sshd_config", "ssh", domain.Observed, now),
			},
		}
		resSec, _, _ := Evaluate(sec, Options{Baseline: "server"})
		if len(resSec) != 935 {
			t.Fatalf("expected 935 Linux results, got %d", len(resSec))
		}
		secMap := mapByID(resSec)
		if secMap["LASA-KRN-001"].Status != domain.ControlPass || secMap["LASA-SSH-001"].Status != domain.ControlPass {
			t.Fatalf("expected Linux secure controls PASS, got KRN-001=%s SSH-001=%s", secMap["LASA-KRN-001"].Status, secMap["LASA-SSH-001"].Status)
		}

		bad := &domain.Snapshot{
			Host:      domain.Host{ID: "lin-bad", OS: "linux"},
			Platform:  &domain.PlatformInfo{Environment: "native"},
			Completed: now,
			Observations: []domain.Observation{
				domain.Fact("lin-bad", "kernel.randomize_va_space", "0", "/proc/sys/kernel/randomize_va_space", "kernel", domain.Observed, now),
				domain.Fact("lin-bad", "ssh.installed", "true", "/etc/ssh/sshd_config", "ssh", domain.Observed, now),
				domain.Fact("lin-bad", "ssh.permit_root_login", "yes", "/etc/ssh/sshd_config", "ssh", domain.Observed, now),
			},
		}
		resBad, assessBad, findingsBad := Evaluate(bad, Options{Baseline: "server", EmitFindings: true})
		badMap := mapByID(resBad)
		if badMap["LASA-KRN-001"].Status != domain.ControlFail || badMap["LASA-SSH-001"].Status != domain.ControlFail {
			t.Fatalf("expected Linux insecure controls FAIL, got KRN-001=%s SSH-001=%s", badMap["LASA-KRN-001"].Status, badMap["LASA-SSH-001"].Status)
		}
		if assessBad.Verdict != domain.VerdictFail || len(findingsBad) < 2 {
			t.Fatalf("expected Linux insecure VerdictFail and >=2 findings, got verdict=%s findings=%d", assessBad.Verdict, len(findingsBad))
		}
	})

	t.Run("windows_secure_and_insecure", func(t *testing.T) {
		sec := &domain.Snapshot{
			Host:      domain.Host{ID: "win-sec", OS: "windows", Architecture: "amd64"},
			Completed: now,
			Observations: []domain.Observation{
				domain.Fact("win-sec", "win.platform.is_server", "true", "registry", "win-platform", domain.Observed, now),
				domain.Fact("win-sec", "win.def.realtime_protection", "true", "wmi:MSFT_MpPreference", "win-defender", domain.Observed, now),
				domain.Fact("win-sec", "win.smb.v1_server_disabled", "true", "registry", "win-smb", domain.Observed, now),
				domain.Fact("win-sec", "win.auth.wdigest_use_logon_credential", "0", "registry", "win-auth", domain.Observed, now),
			},
		}
		resSec, assessSec, _ := Evaluate(sec, Options{Baseline: "auto"})
		if len(resSec) != 1058 {
			t.Fatalf("expected 1058 Windows results, got %d", len(resSec))
		}
		if assessSec.Baseline != "windows-server" || !assessSec.AutoDetected {
			t.Fatalf("expected auto baseline windows-server from win.platform.is_server=true, got %q (auto=%v)", assessSec.Baseline, assessSec.AutoDetected)
		}
		secMap := mapByID(resSec)
		for _, id := range []string{"LASA-WIN-DEF-002", "LASA-WIN-SMB-001", "LASA-WIN-AUTH-005"} {
			if secMap[id].Status != domain.ControlPass {
				t.Fatalf("expected %s PASS, got %s (%s)", id, secMap[id].Status, secMap[id].Reason)
			}
		}

		bad := &domain.Snapshot{
			Host:      domain.Host{ID: "win-bad", OS: "windows", Architecture: "amd64"},
			Completed: now,
			Observations: []domain.Observation{
				domain.Fact("win-bad", "win.def.realtime_protection", "false", "wmi:MSFT_MpPreference", "win-defender", domain.Observed, now),
				domain.Fact("win-bad", "win.smb.v1_server_disabled", "false", "registry", "win-smb", domain.Observed, now),
				domain.Fact("win-bad", "win.auth.wdigest_use_logon_credential", "1", "registry", "win-auth", domain.Observed, now),
			},
		}
		resBad, assessBad, findingsBad := Evaluate(bad, Options{Baseline: "windows-server", EmitFindings: true})
		badMap := mapByID(resBad)
		for _, id := range []string{"LASA-WIN-DEF-002", "LASA-WIN-SMB-001", "LASA-WIN-AUTH-005"} {
			if badMap[id].Status != domain.ControlFail {
				t.Fatalf("expected %s FAIL, got %s (%s)", id, badMap[id].Status, badMap[id].Reason)
			}
		}
		if assessBad.Verdict != domain.VerdictFail || len(findingsBad) < 3 {
			t.Fatalf("expected Windows insecure VerdictFail and >=3 findings, got verdict=%s findings=%d", assessBad.Verdict, len(findingsBad))
		}
	})

	t.Run("darwin_secure_and_insecure", func(t *testing.T) {
		sec := &domain.Snapshot{
			Host:      domain.Host{ID: "mac-sec", OS: "darwin"},
			Completed: now,
			Observations: []domain.Observation{
				domain.Fact("mac-sec", "macos.platform.arch", "arm64", "sysctl:hw.machine", "macos-platform", domain.Observed, now),
				domain.Fact("mac-sec", "macos.storage.filevault.enabled", "true", "fdesetup", "macos-storage", domain.Observed, now),
				domain.Fact("mac-sec", "macos.gatekeeper.enabled", "true", "spctl", "macos-gatekeeper", domain.Observed, now),
				domain.Fact("mac-sec", "macos.firewall.alf.enabled", "true", "socketfilterfw", "macos-firewall", domain.Observed, now),
			},
		}
		resSec, assessSec, _ := Evaluate(sec, Options{Baseline: "auto"})
		if len(resSec) != 762 {
			t.Fatalf("expected 762 macOS results, got %d", len(resSec))
		}
		if assessSec.Baseline != "macos-apple-silicon" || !assessSec.AutoDetected {
			t.Fatalf("expected auto baseline macos-apple-silicon from macos.platform.arch=arm64, got %q (auto=%v)", assessSec.Baseline, assessSec.AutoDetected)
		}
		secMap := mapByID(resSec)
		for _, id := range []string{"LASA-MACOS-STOR-001", "LASA-MACOS-GK-001", "LASA-MACOS-FW-001"} {
			if secMap[id].Status != domain.ControlPass {
				t.Fatalf("expected %s PASS, got %s (%s)", id, secMap[id].Status, secMap[id].Reason)
			}
		}

		bad := &domain.Snapshot{
			Host:      domain.Host{ID: "mac-bad", OS: "darwin", Architecture: "arm64"},
			Completed: now,
			Observations: []domain.Observation{
				domain.Fact("mac-bad", "macos.storage.filevault.enabled", "false", "fdesetup", "macos-storage", domain.Observed, now),
				domain.Fact("mac-bad", "macos.gatekeeper.enabled", "false", "spctl", "macos-gatekeeper", domain.Observed, now),
				domain.Fact("mac-bad", "macos.firewall.alf.enabled", "false", "socketfilterfw", "macos-firewall", domain.Observed, now),
			},
		}
		resBad, assessBad, findingsBad := Evaluate(bad, Options{Baseline: "macos-apple-silicon", EmitFindings: true})
		badMap := mapByID(resBad)
		for _, id := range []string{"LASA-MACOS-STOR-001", "LASA-MACOS-GK-001", "LASA-MACOS-FW-001"} {
			if badMap[id].Status != domain.ControlFail {
				t.Fatalf("expected %s FAIL, got %s (%s)", id, badMap[id].Status, badMap[id].Reason)
			}
		}
		if assessBad.Verdict != domain.VerdictFail || len(findingsBad) < 3 {
			t.Fatalf("expected macOS insecure VerdictFail and >=3 findings, got verdict=%s findings=%d", assessBad.Verdict, len(findingsBad))
		}
	})
}

func mapByID(results []domain.ControlResult) map[string]domain.ControlResult {
	out := make(map[string]domain.ControlResult, len(results))
	for _, r := range results {
		out[r.ID] = r
	}
	return out
}
