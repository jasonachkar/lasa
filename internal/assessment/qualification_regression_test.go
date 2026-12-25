package assessment

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/jasonachkar/lasa/internal/domain"
)

func TestQualificationFalsePassRegressions(t *testing.T) {
	now := time.Date(2026, 12, 17, 12, 0, 0, 0, time.UTC)

	findCtrl := func(results []domain.ControlResult, id string) domain.ControlResult {
		for _, r := range results {
			if r.ID == id {
				return r
			}
		}
		t.Fatalf("control %s not found", id)
		return domain.ControlResult{}
	}

	// 1. LASA-CTR-004: empty files / incomplete FS -> UNKNOWN; crio.sock -> FAIL.
	ctrEmpty := &domain.Snapshot{
		Host:      domain.Host{ID: "h1", OS: "linux"},
		Platform:  &domain.PlatformInfo{Environment: "container"},
		Completed: now,
	}
	res, _, _ := Evaluate(ctrEmpty, Options{Baseline: "container"})
	if r := findCtrl(res, "LASA-CTR-004"); r.Status != domain.ControlUnknown {
		t.Fatalf("LASA-CTR-004 with 0 files must be UNKNOWN, got %s (%s)", r.Status, r.Reason)
	}
	ctrCrio := &domain.Snapshot{
		Host:      domain.Host{ID: "h1", OS: "linux"},
		Platform:  &domain.PlatformInfo{Environment: "container"},
		Coverage:  []domain.Coverage{{Collector: "filesystem", Complete: true, Attempted: 1, Successful: 1}},
		Files:     []domain.File{{ID: "f1", Path: "/run/crio/crio.sock", Mode: 0o660}},
		Completed: now,
	}
	res, _, _ = Evaluate(ctrCrio, Options{Baseline: "container"})
	if r := findCtrl(res, "LASA-CTR-004"); r.Status != domain.ControlFail {
		t.Fatalf("LASA-CTR-004 with crio.sock must FAIL, got %s", r.Status)
	}

	// 2. LASA-PKG-004: 0 packages -> UNKNOWN; low CVE alone -> PASS (when packages present & fresh DB).
	pkgEmpty := &domain.Snapshot{
		Host:      domain.Host{ID: "h1", OS: "linux"},
		VulnDB:    &domain.VulnDBStatus{Available: true, DistroCovered: true, AdvisoryCount: 100},
		Completed: now,
	}
	res, _, _ = Evaluate(pkgEmpty, Options{Baseline: "server"})
	if r := findCtrl(res, "LASA-PKG-004"); r.Status != domain.ControlUnknown {
		t.Fatalf("LASA-PKG-004 with 0 packages must be UNKNOWN, got %s (%s)", r.Status, r.Reason)
	}
	pkgLowOnly := &domain.Snapshot{
		Host:     domain.Host{ID: "h1", OS: "linux"},
		Packages: []domain.Package{{Name: "curl", Version: "8.0"}},
		Coverage: []domain.Coverage{{Collector: "packages", Complete: true, Attempted: 1, Successful: 1}},
		VulnDB:   &domain.VulnDBStatus{Available: true, DistroCovered: true, AdvisoryCount: 100},
		Vulnerabilities: []domain.Vulnerability{
			{ID: "CVE-2026-0001", Package: "curl", InstalledVersion: "8.0", Severity: "low"},
		},
		Completed: now,
	}
	res, _, _ = Evaluate(pkgLowOnly, Options{Baseline: "server"})
	if r := findCtrl(res, "LASA-PKG-004"); r.Status != domain.ControlPass {
		t.Fatalf("LASA-PKG-004 with only a low CVE must PASS (not overridden to FAIL by resource_outcomes), got %s (%s)", r.Status, r.Reason)
	}

	// 3. LASA-SVC-009: missing one of the two observations must be UNKNOWN.
	svcPartial := &domain.Snapshot{
		Host: domain.Host{ID: "h1", OS: "linux"},
		Observations: []domain.Observation{
			{ID: "o1", Subject: "h1", Key: "svc.writable_init_scripts", State: domain.Observed, Value: "0"},
		},
		Completed: now,
	}
	res, _, _ = Evaluate(svcPartial, Options{Baseline: "server"})
	if r := findCtrl(res, "LASA-PER-006"); r.Status != domain.ControlUnknown {
		t.Fatalf("LASA-SVC-009 migration for extended hooks with only init_scripts observed must be UNKNOWN, got %s", r.Status)
	}

	// 4. LASA-WSL-001 / 002 / 005: persistent config alone without runtime observation must be UNKNOWN.
	wslCfgOnly := &domain.Snapshot{
		Host:     domain.Host{ID: "h1", OS: "linux"},
		Platform: &domain.PlatformInfo{Environment: "wsl2"},
		Observations: []domain.Observation{
			{ID: "o1", Subject: "h1", Key: "platform.wsl_version", State: domain.Observed, Value: "2"},
			{ID: "o2", Subject: "h1", Key: "wsl.interop_enabled", State: domain.Observed, Value: "false"},
			{ID: "o3", Subject: "h1", Key: "wsl.append_windows_path", State: domain.Observed, Value: "false"},
			{ID: "o4", Subject: "h1", Key: "wsl.systemd_enabled", State: domain.Observed, Value: "true"},
		},
		Completed: now,
	}
	res, _, _ = Evaluate(wslCfgOnly, Options{Baseline: "wsl"})
	for _, id := range []string{"LASA-WSL-001", "LASA-WSL-002", "LASA-WSL-005"} {
		if r := findCtrl(res, id); r.Status != domain.ControlUnknown {
			t.Fatalf("%s without runtime observation must be UNKNOWN, got %s (%s)", id, r.Status, r.Reason)
		}
	}

	// 5. LASA-FS-004: 0 search-path dirs -> UNKNOWN; group-writable SUID -> FAIL.
	fsNoSearch := &domain.Snapshot{
		Host:      domain.Host{ID: "h1", OS: "linux"},
		Coverage:  []domain.Coverage{{Collector: "filesystem", Complete: true, Attempted: 1, Successful: 1}},
		Files:     []domain.File{{ID: "f1", Path: "/etc/passwd", Mode: 0o644, UID: 0, GID: 0, Device: 1, Inode: 2}},
		Completed: now,
	}
	res, _, _ = Evaluate(fsNoSearch, Options{Baseline: "server"})
	if r := findCtrl(res, "LASA-FS-004"); r.Status != domain.ControlUnknown {
		t.Fatalf("LASA-FS-004 with 0 search dirs must be UNKNOWN, got %s", r.Status)
	}
	fsGrpSUID := &domain.Snapshot{
		Host:     domain.Host{ID: "h1", OS: "linux"},
		Coverage: []domain.Coverage{{Collector: "filesystem", Complete: true, Attempted: 2, Successful: 2}},
		Files: []domain.File{
			{ID: "f1", Path: "/usr/bin", Mode: 0o040755, UID: 0, GID: 0, Device: 1, Inode: 2, ACL: domain.NotObserved},
			{ID: "f2", Path: "/usr/bin/badsuid", Mode: 0o104775, UID: 0, GID: 0, Device: 1, Inode: 3},
		},
		Completed: now,
	}
	res, _, _ = Evaluate(fsGrpSUID, Options{Baseline: "server"})
	if r := findCtrl(res, "LASA-FS-004"); r.Status != domain.ControlFail {
		t.Fatalf("LASA-FS-004 with group-writable SUID (4775) must FAIL, got %s", r.Status)
	}

	// 6. Conflicting Observed values for same host key must degrade to UNKNOWN.
	conflictSnap := &domain.Snapshot{
		Host: domain.Host{ID: "h1", OS: "linux"},
		Observations: []domain.Observation{
			{ID: "o1", Subject: "h1", Key: "ssh.permit_root_login", State: domain.Observed, Value: "no"},
			{ID: "o2", Subject: "h1", Key: "ssh.permit_root_login", State: domain.Observed, Value: "yes"},
		},
		Completed: now,
	}
	res, _, _ = Evaluate(conflictSnap, Options{Baseline: "server"})
	if r := findCtrl(res, "LASA-SSH-001"); r.Status != domain.ControlUnknown {
		t.Fatalf("conflicting ssh.permit_root_login observations must yield UNKNOWN, got %s", r.Status)
	}

	// 7. obsVal must ignore non-Observed state.
	ctx := &EvalContext{
		Obs: map[string]domain.Observation{
			"k": {Key: "k", State: domain.Unknown, Value: "should-not-be-read"},
		},
	}
	if got := ctx.obsVal("k"); got != "" {
		t.Fatalf("obsVal must return empty string for Unknown state, got %q", got)
	}

	// 8. Cross-platform OS-scoping:
	//    - All 371 Linux controls report AppliesToOS("windows") == false.
	//    - Evaluating an empty Windows snapshot evaluates all 380 Windows controls
	//      with 0 false PASS and 0 FAIL (every control UNKNOWN or NOT_APPLICABLE).
	linuxSpecs := CatalogForOS("linux")
	if len(linuxSpecs) != 935 {
		t.Fatalf("expected 935 Linux controls (371 legacy + 564 v4), got %d", len(linuxSpecs))
	}
	for _, sp := range linuxSpecs {
		if ok, _ := sp.AppliesToOS("windows"); ok {
			t.Fatalf("Linux control %s must report AppliesToOS(\"windows\") == false", sp.ID)
		}
	}
	winSnap := &domain.Snapshot{
		Host:      domain.Host{ID: "win-1", OS: "windows"},
		Completed: now,
	}
	res, assess, _ := Evaluate(winSnap, Options{Baseline: "windows-workstation"})
	winSpecs := CatalogForOS("windows")
	if len(res) != len(winSpecs) || len(winSpecs) != 1058 {
		t.Fatalf("expected %d Windows control results (1058), got %d", len(winSpecs), len(res))
	}
	if assess.Passed != 0 || assess.Failed != 0 || assess.Unknown+assess.NotApplicable != len(winSpecs) {
		t.Fatalf("Windows snapshot with missing evidence must yield 0 PASS, 0 FAIL, and %d UNKNOWN+NOT_APPLICABLE; got pass=%d fail=%d unk=%d na=%d err=%d",
			len(winSpecs), assess.Passed, assess.Failed, assess.Unknown, assess.NotApplicable, assess.Errors)
	}
	for _, r := range res {
		if r.Status == domain.ControlPass {
			t.Fatalf("Windows control %s produced FALSE PASS with missing evidence", r.ID)
		}
	}
}

func TestLoadPolicyFileRejectsInvalidAssuranceAndNormalizesKeys(t *testing.T) {
	dir := t.TempDir()
	badPath := filepath.Join(dir, "bad.yaml")
	if err := os.WriteFile(badPath, []byte("apiVersion: lasa.baseline/v1\nname: bad\nmin_assurance: bogus_level\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadPolicyFile(badPath); err == nil {
		t.Fatal("expected LoadPolicyFile to reject unrecognized min_assurance")
	}

	goodPath := filepath.Join(dir, "good.yaml")
	if err := os.WriteFile(goodPath, []byte("apiVersion: lasa.baseline/v1\nname: good\ncontrol_assurance:\n  lasa-ssh-001: kernel_enforced\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	pf, err := LoadPolicyFile(goodPath)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if got := pf.RequiredAssuranceLevel("LASA-SSH-001"); got != domain.AssuranceKernelEnforced {
		t.Fatalf("expected AssuranceKernelEnforced for lowercase key, got %v", got)
	}
}
