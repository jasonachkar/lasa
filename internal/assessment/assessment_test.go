package assessment

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/jasonachkar/lasa/internal/domain"
)

func TestCatalogInvariantsAndMissingEvidenceNeverPasses(t *testing.T) {
	specs := Catalog()
	if len(specs) < 100 {
		t.Fatalf("expected at least 100 controls in catalog, got %d", len(specs))
	}
	seen := map[string]bool{}
	domains := map[string]int{}
	for _, s := range specs {
		if seen[s.ID] {
			t.Fatalf("duplicate control ID %s", s.ID)
		}
		seen[s.ID] = true
		domains[s.Domain]++
		if s.Title == "" || s.Domain == "" || s.Expected == "" || s.Explanation == "" || s.Impact == "" || s.Remediation == "" || s.Verification == "" {
			t.Errorf("control %s has incomplete metadata", s.ID)
		}
		if len(s.References) == 0 {
			t.Errorf("control %s lacks references", s.ID)
		}
		if s.Evaluate == nil {
			t.Errorf("control %s has nil Evaluate function", s.ID)
		}
	}
	if len(domains) < 15 {
		t.Fatalf("expected >= 15 security domains, got %d (%v)", len(domains), domains)
	}

	// Empty snapshot (no observations collected) must NEVER produce PASS for any control!
	emptySnap := &domain.Snapshot{
		Host:     domain.Host{ID: "h1"},
		Platform: &domain.PlatformInfo{Environment: "native"},
	}
	results, assess, _ := Evaluate(emptySnap, Options{Baseline: "server"})
	for _, r := range results {
		if r.Status == domain.ControlPass {
			t.Errorf("control %s returned PASS with ZERO evidence collected!", r.ID)
		}
	}
	if assess.Verdict == domain.VerdictPass {
		t.Fatalf("empty snapshot must never produce VerdictPass: %+v", assess)
	}
}

func TestBaselineAutoDetectionAndCustomPolicy(t *testing.T) {
	if b, auto := ResolveBaseline("auto", &domain.PlatformInfo{Environment: "wsl2"}); b != "wsl" || !auto {
		t.Fatalf("expected wsl auto-detect, got %q %v", b, auto)
	}
	if b, auto := ResolveBaseline("auto", &domain.PlatformInfo{Environment: "rootless-container"}); b != "container" || !auto {
		t.Fatalf("expected container auto-detect, got %q %v", b, auto)
	}
	if b, auto := ResolveBaseline("hardened", &domain.PlatformInfo{Environment: "wsl2"}); b != "hardened" || auto {
		t.Fatalf("explicit baseline must override auto-detect, got %q %v", b, auto)
	}

	// Test custom organizational policy YAML
	dir := t.TempDir()
	pfPath := filepath.Join(dir, "org.yaml")
	yamlContent := `apiVersion: lasa.baseline/v1
name: org-custom
extends: general
require:
  - LASA-KRN-014
optional:
  - LASA-NET-001
exclude:
  - id: LASA-LOG-006
    reason: "managed by central log collector"
`
	if err := os.WriteFile(pfPath, []byte(yamlContent), 0o600); err != nil {
		t.Fatal(err)
	}
	pf, err := LoadPolicyFile(pfPath)
	if err != nil {
		t.Fatalf("LoadPolicyFile: %v", err)
	}

	snap := &domain.Snapshot{
		Host:     domain.Host{ID: "h1"},
		Platform: &domain.PlatformInfo{Environment: "native"},
		Observations: []domain.Observation{
			domain.Fact("h1", "kernel.kexec_load_disabled", "0", "/proc/sys/kernel/kexec_load_disabled", "kernel", domain.Observed, time.Now().UTC()),
		},
	}
	results, assess, _ := Evaluate(snap, Options{Policy: pf, EmitFindings: true})
	if assess.Baseline != "org-custom" {
		t.Fatalf("expected custom baseline name org-custom, got %q", assess.Baseline)
	}
	byID := map[string]domain.ControlResult{}
	for _, r := range results {
		byID[r.ID] = r
	}
	if !byID["LASA-KRN-014"].Mandatory || byID["LASA-KRN-014"].Status != domain.ControlFail {
		t.Fatalf("expected LASA-KRN-014 mandatory FAIL, got %+v", byID["LASA-KRN-014"])
	}
	if byID["LASA-NET-001"].Mandatory {
		t.Fatalf("expected LASA-NET-001 to be optional via policy override")
	}
	if byID["LASA-LOG-006"].Status != domain.ControlNotAssessed {
		t.Fatalf("excluded control must be NOT_ASSESSED (never PASS), got %+v", byID["LASA-LOG-006"])
	}
}

func TestContainerAndHardenedControlBranches(t *testing.T) {
	now := time.Now().UTC()
	// Container snapshot with privileged PID 1, seccomp=0, docker.sock, risky file caps
	ctrSnap := &domain.Snapshot{
		Host:     domain.Host{ID: "c1"},
		Platform: &domain.PlatformInfo{Environment: "container"},
		Processes: []domain.Process{
			{ID: "p1", PID: 1, Name: "app", Identity: domain.Credentials{UID: [4]uint32{0, 0, 0, 0}}, Seccomp: 0, Capabilities: map[string]uint64{"eff": 1 << 21}},
		},
		Files: []domain.File{
			{ID: "f1", Path: "/usr/bin", Mode: 0o777, UID: 1000},
			{ID: "f2", Path: "/usr/bin/tool", Mode: 0o755, Capabilities: "cap_sys_admin+ep"},
			{ID: "f3", Path: "/var/run/docker.sock", Kind: "socket", Mode: 0o666},
		},
		Vulnerabilities: []domain.Vulnerability{
			{ID: "CVE-2025-1111", Package: "openssl", InstalledVersion: "1.0", FixedVersion: "1.1", Severity: "high", Ecosystem: "Alpine:v3.20", AdvisorySource: "OSV/Alpine:v3.20"},
		},
		VulnDB: &domain.VulnDBStatus{Available: true, DistroCovered: true, AdvisoryCount: 100, AgeHours: 1},
		Observations: []domain.Observation{
			domain.Fact("c1", "pkg.count", "10", "apk", "packages", domain.Observed, now),
			domain.Fact("p1", "isolation.seccomp", "0", "/proc/1/status", "process", domain.Observed, now),
			domain.Fact("p1", "isolation.no_new_privs", "0", "/proc/1/status", "process", domain.Observed, now),
			domain.Fact("p1", "identity.euid", "0", "/proc/1/status", "process", domain.Observed, now),
			domain.Fact("p1", "capability.mask", "200000", "/proc/1/status", "process", domain.Observed, now),
		},
	}
	ctrRes, ctrAssess, ctrFindings := Evaluate(ctrSnap, Options{Baseline: "container", EmitFindings: true})
	if ctrAssess.Verdict != domain.VerdictFail {
		t.Fatalf("expected insecure container FAIL, got %+v", ctrAssess)
	}
	if len(ctrFindings) == 0 {
		t.Fatal("expected findings for insecure container and CVE")
	}
	byID := map[string]domain.ControlResult{}
	for _, r := range ctrRes {
		byID[r.ID] = r
	}
	for _, id := range []string{"LASA-CTR-001", "LASA-CTR-002", "LASA-CTR-003", "LASA-CTR-004", "LASA-FS-004", "LASA-FS-005", "LASA-FS-006", "LASA-PKG-004"} {
		if byID[id].Status != domain.ControlFail {
			t.Errorf("expected %s FAIL, got %+v", id, byID[id])
		}
	}

	// Hardened host with SELinux, lockdown, module sig_enforce, mounts, and WSL controls N/A
	hardSnap := &domain.Snapshot{
		Host:     domain.Host{ID: "h2"},
		Platform: &domain.PlatformInfo{Environment: "native"},
		Files:    []domain.File{{ID: "f1", Path: "/usr/bin", Mode: 0o755, UID: 0}},
		Observations: []domain.Observation{
			domain.Fact("h2", "kernel.security.lockdown", "none [integrity] confidentiality", "/sys/kernel/security/lockdown", "kernel", domain.Observed, now),
			domain.Fact("h2", "kernel.module.sig_enforce", "Y", "/sys/module/module/parameters/sig_enforce", "kernel", domain.Observed, now),
			domain.Fact("h2", "kernel.unprivileged_userns_clone", "0", "/proc/sys/kernel/unprivileged_userns_clone", "kernel", domain.Observed, now),
			domain.Fact("h2", "mac.apparmor_enabled", "0", "/sys/module/apparmor/parameters/enabled", "mac", domain.Observed, now),
			domain.Fact("h2", "mac.selinux_config", "enforcing", "/etc/selinux/config", "mac", domain.Observed, now),
			domain.Fact("h2", "mount.var_tmp.separate", "1", "/proc/mounts", "storage", domain.Observed, now),
			domain.Fact("h2", "mount.var_tmp.nodev", "1", "/proc/mounts", "storage", domain.Observed, now),
			domain.Fact("h2", "mount.var_tmp.nosuid", "1", "/proc/mounts", "storage", domain.Observed, now),
			domain.Fact("h2", "fim.baseline_mismatch_count", "0", "baseline.json", "integrity", domain.Observed, now),
			domain.Fact("h2", "fim.baseline_missing_count", "0", "baseline.json", "integrity", domain.Observed, now),
			domain.Fact("h2", "fim.baseline_verified_count", "5", "baseline.json", "integrity", domain.Observed, now),
			domain.Fact("h2", "fim.baseline_complete", "true", "baseline.json", "integrity", domain.Observed, now),
			domain.Fact("h2", "ssh.installed", "false", "/etc/ssh/sshd_config", "ssh", domain.Observed, now),
			domain.Fact("h2", "sudo.installed", "false", "/etc/sudoers", "sudo", domain.Observed, now),
			domain.Fact("h2", "svc.systemd_present", "0", "/etc/systemd/system", "services", domain.Observed, now),
			domain.Fact("h2", "cron.present", "0", "/etc/crontab", "services", domain.Observed, now),
			domain.Fact("h2", "boot.grub_present", "0", "/boot/grub/grub.cfg", "storage", domain.Observed, now),
		},
	}
	hRes, _, _ := Evaluate(hardSnap, Options{Baseline: "hardened"})
	hByID := map[string]domain.ControlResult{}
	for _, r := range hRes {
		hByID[r.ID] = r
	}
	for _, id := range []string{"LASA-KRN-016", "LASA-KRN-017", "LASA-KRN-018", "LASA-MAC-003", "LASA-MNT-004", "LASA-INT-004"} {
		if hByID[id].Status != domain.ControlPass {
			t.Errorf("expected %s PASS, got %+v", id, hByID[id])
		}
	}
	for _, id := range []string{"LASA-SSH-001", "LASA-SUDO-001", "LASA-SVC-001", "LASA-PER-001", "LASA-BOOT-002", "LASA-WSL-001", "LASA-CTR-001"} {
		if hByID[id].Status != domain.ControlNotApplicable {
			t.Errorf("expected %s NOT_APPLICABLE, got %+v", id, hByID[id])
		}
	}
}

func TestStrictCompletenessAndFalseAssuranceRegressions(t *testing.T) {
	now := time.Now().UTC()

	// 1. LASA-INT-001 on RPM/Alpine/Arch is NEVER NOT_APPLICABLE; incomplete/unsupported -> UNKNOWN; confirmed mismatch -> FAIL even when incomplete!
	rpmSnap := &domain.Snapshot{
		Host:     domain.Host{ID: "h-rpm"},
		Platform: &domain.PlatformInfo{Environment: "native", PackageManager: "dnf"},
		Observations: []domain.Observation{
			domain.Fact("h-rpm", "pkg.manager", "dnf", "packages", "packages", domain.Observed, now),
			domain.Fact("h-rpm", "fim.pkg_provider", "rpm-unsupported-db", "integrity:rpm-unsupported-db", "integrity", domain.Observed, now),
			domain.Fact("h-rpm", "fim.pkg_complete", "false", "integrity:rpm-unsupported-db", "integrity", domain.Observed, now),
			domain.Fact("h-rpm", "fim.pkg_mismatch_count", "unknown", "integrity:rpm-unsupported-db", "integrity", domain.Unknown, now),
		},
	}
	rRes, _, _ := Evaluate(rpmSnap, Options{Baseline: "server"})
	for _, r := range rRes {
		if r.ID == "LASA-INT-001" && r.Status != domain.ControlUnknown {
			t.Fatalf("expected LASA-INT-001 UNKNOWN on unsupported RPM DB (never NOT_APPLICABLE/PASS), got %+v", r)
		}
	}

	// Confirmed mismatch while incomplete MUST still FAIL!
	partialFailSnap := &domain.Snapshot{
		Host:     domain.Host{ID: "h-pf"},
		Platform: &domain.PlatformInfo{Environment: "native"},
		Observations: []domain.Observation{
			domain.Fact("h-pf", "fim.pkg_provider", "dpkg", "integrity:dpkg", "integrity", domain.Observed, now),
			domain.Fact("h-pf", "fim.pkg_complete", "false", "integrity:dpkg", "integrity", domain.Observed, now),
			domain.Fact("h-pf", "fim.pkg_verified_count", "10", "integrity:dpkg", "integrity", domain.Observed, now),
			domain.Fact("h-pf", "fim.pkg_mismatch_count", "1", "integrity:dpkg", "integrity", domain.Observed, now),
			domain.Fact("h-pf", "fim.pkg_unreadable_count", "2", "integrity:dpkg", "integrity", domain.Observed, now),
		},
	}
	pfRes, _, _ := Evaluate(partialFailSnap, Options{Baseline: "server"})
	for _, r := range pfRes {
		if r.ID == "LASA-INT-001" && r.Status != domain.ControlFail {
			t.Fatalf("expected confirmed mismatch to FAIL even when incomplete, got %+v", r)
		}
	}

	// 2. LASA-WSL-003 with missing mountinfo MUST be UNKNOWN (never PASS!), and manual mount without metadata MUST FAIL even when automount=false!
	wslNoMountSnap := &domain.Snapshot{
		Host:     domain.Host{ID: "h-wsl"},
		Platform: &domain.PlatformInfo{Environment: "wsl2", WSLVersion: 2},
		Observations: []domain.Observation{
			domain.Fact("h-wsl", "platform.environment", "wsl2", "platform", "platform", domain.Observed, now),
			domain.Fact("h-wsl", "wsl.automount_enabled", "false", "/etc/wsl.conf", "platform", domain.Observed, now),
			domain.Fact("h-wsl", "wsl.automount_metadata", "false", "/etc/wsl.conf", "platform", domain.Observed, now),
			domain.Fact("h-wsl", "wsl.windows_mounts", "", "/proc/self/mountinfo", "platform", domain.Unknown, now),
			domain.Fact("h-wsl", "wsl.windows_mounts_without_metadata", "", "/proc/self/mountinfo", "platform", domain.Unknown, now),
		},
	}
	wRes, _, _ := Evaluate(wslNoMountSnap, Options{Baseline: "wsl"})
	for _, r := range wRes {
		if r.ID == "LASA-WSL-003" && r.Status != domain.ControlUnknown {
			t.Fatalf("expected LASA-WSL-003 UNKNOWN when mountinfo missing, got %+v", r)
		}
	}

	wslManualMountSnap := &domain.Snapshot{
		Host:     domain.Host{ID: "h-wsl2"},
		Platform: &domain.PlatformInfo{Environment: "wsl2", WSLVersion: 2},
		Observations: []domain.Observation{
			domain.Fact("h-wsl2", "platform.environment", "wsl2", "platform", "platform", domain.Observed, now),
			domain.Fact("h-wsl2", "wsl.automount_enabled", "false", "/etc/wsl.conf", "platform", domain.Observed, now),
			domain.Fact("h-wsl2", "wsl.automount_metadata", "false", "/etc/wsl.conf", "platform", domain.Observed, now),
			domain.Fact("h-wsl2", "wsl.windows_mounts", "1", "/proc/self/mountinfo", "platform", domain.Observed, now),
			domain.Fact("h-wsl2", "wsl.windows_mounts_without_metadata", "1", "/proc/self/mountinfo", "platform", domain.Observed, now),
		},
	}
	w2Res, _, _ := Evaluate(wslManualMountSnap, Options{Baseline: "wsl"})
	for _, r := range w2Res {
		if r.ID == "LASA-WSL-003" && r.Status != domain.ControlFail {
			t.Fatalf("expected LASA-WSL-003 FAIL on manual DrvFs mount without metadata even when automount=false, got %+v", r)
		}
	}

	// 3. LASA-PKG-004 partial/future VulnDB MUST NEVER PASS, while confirmed critical CVE MUST FAIL even on partial DB.
	pkgPartialSnap := &domain.Snapshot{
		Host: domain.Host{ID: "h-pkg"},
		VulnDB: &domain.VulnDBStatus{
			Available: true, DistroCovered: true, Partial: true, AdvisoryCount: 10, InvalidRecords: 2,
		},
	}
	pRes, _, _ := Evaluate(pkgPartialSnap, Options{Baseline: "general"})
	for _, r := range pRes {
		if r.ID == "LASA-PKG-004" && r.Status != domain.ControlUnknown {
			t.Fatalf("expected LASA-PKG-004 UNKNOWN on partial DB with 0 CVEs, got %+v", r)
		}
	}
	pkgFutureSnap := &domain.Snapshot{
		Host: domain.Host{ID: "h-pkg-fut"},
		VulnDB: &domain.VulnDBStatus{
			Available: true, DistroCovered: true, FutureTimestamp: true, Reason: "future timestamp",
		},
	}
	pfRes2, _, _ := Evaluate(pkgFutureSnap, Options{Baseline: "general"})
	for _, r := range pfRes2 {
		if r.ID == "LASA-PKG-004" && r.Status != domain.ControlUnknown {
			t.Fatalf("expected LASA-PKG-004 UNKNOWN on future timestamp DB, got %+v", r)
		}
	}
	pkgPartialWithCVE := &domain.Snapshot{
		Host: domain.Host{ID: "h-pkg-cve"},
		VulnDB: &domain.VulnDBStatus{
			Available: true, DistroCovered: true, Partial: true, AdvisoryCount: 10,
		},
		Vulnerabilities: []domain.Vulnerability{
			{ID: "CVE-2025-9999", Package: "openssl", InstalledVersion: "3.0.1", Severity: "critical"},
		},
	}
	pcRes, _, _ := Evaluate(pkgPartialWithCVE, Options{Baseline: "general"})
	for _, r := range pcRes {
		if r.ID == "LASA-PKG-004" && r.Status != domain.ControlFail {
			t.Fatalf("expected LASA-PKG-004 FAIL when confirmed critical CVE exists even on partial DB, got %+v", r)
		}
	}

	// 4. LASA-WSL-007: WSL1 NOT_APPLICABLE, WSL2 active default-deny PASS.
	wsl1Snap := &domain.Snapshot{
		Host:     domain.Host{ID: "h-wsl1"},
		Platform: &domain.PlatformInfo{Environment: "wsl1", WSLVersion: 1},
		Observations: []domain.Observation{
			domain.Fact("h-wsl1", "platform.environment", "wsl1", "platform", "platform", domain.Observed, now),
			domain.Fact("h-wsl1", "platform.wsl_version", "1", "platform", "platform", domain.Observed, now),
		},
	}
	w1Res, _, _ := Evaluate(wsl1Snap, Options{Baseline: "wsl"})
	for _, r := range w1Res {
		if r.ID == "LASA-WSL-007" && r.Status != domain.ControlNotApplicable {
			t.Fatalf("expected LASA-WSL-007 NOT_APPLICABLE on WSL1, got %+v", r)
		}
	}
	wsl2FW := &domain.Snapshot{
		Host:     domain.Host{ID: "h-wsl2-fw"},
		Platform: &domain.PlatformInfo{Environment: "wsl2", WSLVersion: 2},
		Observations: []domain.Observation{
			domain.Fact("h-wsl2-fw", "platform.environment", "wsl2", "platform", "platform", domain.Observed, now),
			domain.Fact("h-wsl2-fw", "platform.wsl_version", "2", "platform", "platform", domain.Observed, now),
			domain.Fact("h-wsl2-fw", "firewall.active", "true", "nftables", "firewall", domain.Observed, now),
			domain.Fact("h-wsl2-fw", "firewall.default_input_deny", "true", "nftables", "firewall", domain.Observed, now),
		},
	}
	w2FWRes, _, _ := Evaluate(wsl2FW, Options{Baseline: "wsl"})
	for _, r := range w2FWRes {
		if r.ID == "LASA-WSL-007" && r.Status != domain.ControlPass {
			t.Fatalf("expected LASA-WSL-007 PASS on WSL2 with active drop firewall, got %+v", r)
		}
	}
}

func TestComposableOverlaysConflictsAndExpiringExceptions(t *testing.T) {
	tmp := t.TempDir()
	conflictFile := filepath.Join(tmp, "conflict.yaml")
	_ = os.WriteFile(conflictFile, []byte("apiVersion: lasa.baseline/v1\nname: bad\nrequire: [LASA-SSH-001]\nexclude:\n  - id: LASA-SSH-001\n    reason: conflict\n"), 0o600)
	if _, err := LoadPolicyFile(conflictFile); err == nil {
		t.Fatal("expected LoadPolicyFile to reject require+exclude conflict")
	}

	unknownOv := filepath.Join(tmp, "ov.yaml")
	_ = os.WriteFile(unknownOv, []byte("apiVersion: lasa.baseline/v1\nname: badov\noverlays: [nonexistent-overlay]\n"), 0o600)
	if _, err := LoadPolicyFile(unknownOv); err == nil {
		t.Fatal("expected LoadPolicyFile to reject unknown overlay")
	}

	validFile := filepath.Join(tmp, "valid.yaml")
	_ = os.WriteFile(validFile, []byte("apiVersion: lasa.baseline/v1\nname: prod-db\nextends: general\noverlays: [database]\nexclude:\n  - id: LASA-KRN-001\n    reason: expired exception\n    expires: 2020-01-01\n  - id: LASA-KRN-002\n    reason: active exception\n    expires: 2099-01-01\n"), 0o600)
	pf, err := LoadPolicyFile(validFile)
	if err != nil {
		t.Fatalf("valid policy failed: %v", err)
	}
	snap := &domain.Snapshot{
		Host:      domain.Host{ID: "h-ov"},
		Completed: time.Date(2026, 6, 1, 0, 0, 0, 0, time.UTC),
		Platform:  &domain.PlatformInfo{Environment: "native"},
	}
	results, assess, _ := Evaluate(snap, Options{Policy: pf})
	byID := map[string]domain.ControlResult{}
	for _, r := range results {
		byID[r.ID] = r
	}
	if byID["LASA-KRN-001"].Status == domain.ControlNotAssessed {
		t.Fatalf("expired exception MUST NOT exclude LASA-KRN-001: %+v", byID["LASA-KRN-001"])
	}
	if byID["LASA-KRN-002"].Status != domain.ControlNotAssessed {
		t.Fatalf("active exception should exclude LASA-KRN-002 as NOT_ASSESSED, got %+v", byID["LASA-KRN-002"])
	}
	if !byID["LASA-MNT-008"].Mandatory {
		t.Fatalf("database overlay should mark LASA-MNT-008 mandatory: %+v", byID["LASA-MNT-008"])
	}
	if assess.AssuranceMetrics == nil || assess.AssuranceMetrics.TotalControls != len(results) {
		t.Fatalf("expected populated AssuranceMetrics, got %+v", assess.AssuranceMetrics)
	}
}
