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
