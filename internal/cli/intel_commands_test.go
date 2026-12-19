//go:build linux

package cli

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/jasonachkar/lasa/internal/assessment"
	"github.com/jasonachkar/lasa/internal/domain"
	"github.com/jasonachkar/lasa/internal/remediation"
	"github.com/jasonachkar/lasa/internal/report"
)

func TestIntelCLICommandsRemediatePolicyAndCycloneDX(t *testing.T) {
	tmp := t.TempDir()
	now := time.Date(2026, 6, 1, 0, 0, 0, 0, time.UTC)
	snap := domain.Snapshot{
		Schema:         domain.SchemaVersion,
		ScanID:         "scan-intel-01",
		ScannerVersion: "0.6.0",
		Profile:        "deep",
		Started:        now,
		Completed:      now,
		Host:           domain.Host{ID: "h-cli", OS: "linux", Architecture: "amd64", Distribution: "Ubuntu 24.04"},
		Packages: []domain.Package{
			{Name: "openssl", Version: "3.0.13-0ubuntu3", Arch: "amd64", Distro: "ubuntu", Manager: "apt"},
		},
		ControlResults: []domain.ControlResult{
			{ID: "LASA-SSH-001", Domain: "ssh", Severity: "critical", Mandatory: true, Status: domain.ControlFail, Title: "Disable PermitRootLogin", Remediation: "Set PermitRootLogin no"},
		},
		Assessment: &domain.BaselineAssessment{
			Baseline:         "server",
			Verdict:          domain.VerdictFail,
			AssuranceMetrics: &domain.AssuranceMetrics{CompletenessPercent: 95.0},
		},
	}
	rawSnap, err := report.Marshal(snap)
	if err != nil {
		t.Fatal(err)
	}
	reportPath := filepath.Join(tmp, "report.json")
	if err := os.WriteFile(reportPath, rawSnap, 0o600); err != nil {
		t.Fatal(err)
	}

	// 1. lasa report --input report.json --format cyclonedx
	var out, errOut bytes.Buffer
	cmd := New(&out, &errOut)
	cmd.SetArgs([]string{"report", "--input", reportPath, "--format", "cyclonedx"})
	if err := cmd.Execute(); err != nil {
		t.Fatalf("report cyclonedx failed: %v (stderr=%s)", err, errOut.String())
	}
	if !strings.Contains(out.String(), `"bomFormat": "CycloneDX"`) || !strings.Contains(out.String(), "pkg:deb/ubuntu/openssl@") {
		t.Fatalf("unexpected CycloneDX output: %s", out.String())
	}

	// 2. lasa remediate --input report.json --format json
	out.Reset()
	errOut.Reset()
	cmd = New(&out, &errOut)
	cmd.SetArgs([]string{"remediate", "--input", reportPath, "--format", "json"})
	if err := cmd.Execute(); err != nil {
		t.Fatalf("remediate failed: %v", err)
	}
	var plan map[string]any
	if err := json.Unmarshal(out.Bytes(), &plan); err != nil {
		t.Fatalf("invalid remediate JSON: %v", err)
	}
	if plan["total_failures"].(float64) != 1 {
		t.Fatalf("expected total_failures=1, got %v", plan)
	}

	// 3. lasa policy check --policy pol.yaml --input report.json (expects exit code 4 on failing control)
	polPath := filepath.Join(tmp, "pol.yaml")
	_ = os.WriteFile(polPath, []byte("apiVersion: lasa.policy/v1\nname: gate\nrules:\n  - id: P1\n    title: SSH root must pass\n    severity: critical\n    type: control_must_pass\n    target: LASA-SSH-001\n"), 0o600)
	out.Reset()
	errOut.Reset()
	cmd = New(&out, &errOut)
	cmd.SetArgs([]string{"policy", "check", "--policy", polPath, "--input", reportPath, "--format", "json"})
	err = cmd.Execute()
	if ExitCode(err) != 4 {
		t.Fatalf("expected exit code 4 on failed policy gate, got err=%v code=%d out=%s", err, ExitCode(err), out.String())
	}
}

func TestRemediateVerifyPlanCLIAndApplyOutputErrors(t *testing.T) {
	tmp := t.TempDir()
	t1 := time.Date(2026, 6, 1, 10, 0, 0, 0, time.UTC)
	tPlan := t1.Add(1 * time.Minute)
	tExec := t1.Add(3 * time.Minute)
	t2 := t1.Add(5 * time.Minute)
	hostID := "host-verify-cli"
	ridTarget := domain.Hash(hostID, "file", "mnt:[1]", "1:100", "/usr/local/bin")
	ridReplaced := domain.Hash(hostID, "file", "mnt:[1]", "1:999", "/usr/local/bin")
	ridOther := domain.Hash(hostID, "file", "mnt:[1]", "1:200", "/usr/bin")
	policyFP := assessment.ComputePolicyFingerprint("server", "server", nil, nil, t1)

	mkHost := func(bootID, mntNS string) domain.Host {
		return domain.Host{
			ID: hostID, BootID: bootID, OS: "linux", Scope: "Host Linux scan",
			MountNamespace: mntNS, UserNamespace: "user:[2]", PIDNamespace: "pid:[3]",
		}
	}
	mkAssess := func(fp string, verdict domain.Verdict) *domain.BaselineAssessment {
		return &domain.BaselineAssessment{
			Baseline: "server", Verdict: verdict, PolicyFingerprint: fp, PolicyFingerprintVersion: assessment.PolicyFingerprintVersion,
		}
	}
	baseCov := []domain.Coverage{{Collector: "filesystem", Complete: true}}
	targetFile := func(mode uint32, inode uint64) domain.File {
		return domain.File{
			ID: "f-target", Path: "/usr/local/bin", Inode: inode, Device: 1,
			Mode: 0o040000 | mode, UID: 0, GID: 0, Kind: "directory",
			ACL: domain.NotObserved, MountNamespace: "mnt:[1]", FSType: 0xef53, MountID: 44,
		}
	}
	otherFile := domain.File{
		ID: "f-other", Path: "/usr/bin", Inode: 200, Device: 1,
		Mode: 0o040755, UID: 0, GID: 0, Kind: "directory",
		ACL: domain.NotObserved, MountNamespace: "mnt:[1]", FSType: 0xef53, MountID: 44,
	}
	metaObs := func(id string, mode uint32, inode uint64, path string, at time.Time) domain.Observation {
		return domain.Fact(id, "file.metadata",
			"mode="+fmt.Sprintf("%04o", mode)+" uid=0 gid=0 inode="+fmt.Sprintf("%d", inode)+" device=1",
			path, "filesystem", domain.Observed, at)
	}
	aclCapObs := func(id, path string, at time.Time) []domain.Observation {
		return []domain.Observation{
			domain.Fact(id, "file.acl_present", "false", path, "filesystem", domain.Observed, at),
			domain.Fact(id, "file.capability", "false", path, "filesystem", domain.Observed, at),
		}
	}
	fileObs := func(id string, mode uint32, inode uint64, path string, at time.Time) []domain.Observation {
		out := []domain.Observation{metaObs(id, mode, inode, path, at)}
		return append(out, aclCapObs(id, path, at)...)
	}

	writeSnap := func(name string, s domain.Snapshot) string {
		t.Helper()
		raw, err := report.Marshal(s)
		if err != nil {
			t.Fatal(err)
		}
		p := filepath.Join(tmp, name)
		if err := os.WriteFile(p, raw, 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}

	beforeSnap := domain.Snapshot{
		Schema: domain.SchemaVersion, ScanID: "scan-b", ScannerVersion: "0.7.0", Profile: "deep",
		Started: t1, Completed: t1, Host: mkHost("boot-1", "mnt:[1]"),
		Coverage: baseCov, Assessment: mkAssess(policyFP, domain.VerdictFail),
		Files:        []domain.File{targetFile(0o777, 100), otherFile},
		Observations: append(fileObs("f-target", 0o777, 100, "/usr/local/bin", t1), fileObs("f-other", 0o755, 200, "/usr/bin", t1)...),
		ControlResults: []domain.ControlResult{{
			ID: "LASA-FS-004", Domain: "filesystem", Status: domain.ControlFail,
			ResourceOutcomes: []domain.ResourceOutcome{
				{ResourceID: ridTarget, ResourceType: "directory", ResourceName: "/usr/local/bin", Status: domain.ControlFail},
				{ResourceID: ridOther, ResourceType: "directory", ResourceName: "/usr/bin", Status: domain.ControlPass},
			},
		}},
	}
	beforePath := writeSnap("before.json", beforeSnap)
	afterFixedPath := writeSnap("after-fixed.json", domain.Snapshot{
		Schema: domain.SchemaVersion, ScanID: "scan-a1", ScannerVersion: "0.7.0", Profile: "deep",
		Started: t2, Completed: t2, Host: mkHost("boot-1", "mnt:[1]"),
		Coverage: baseCov, Assessment: mkAssess(policyFP, domain.VerdictPass),
		Files:        []domain.File{targetFile(0o755, 100), otherFile},
		Observations: append(fileObs("f-target", 0o755, 100, "/usr/local/bin", t2), fileObs("f-other", 0o755, 200, "/usr/bin", t2)...),
		ControlResults: []domain.ControlResult{{
			ID: "LASA-FS-004", Domain: "filesystem", Status: domain.ControlPass,
			ResourceOutcomes: []domain.ResourceOutcome{
				{ResourceID: ridTarget, ResourceType: "directory", ResourceName: "/usr/local/bin", Status: domain.ControlPass},
				{ResourceID: ridOther, ResourceType: "directory", ResourceName: "/usr/bin", Status: domain.ControlPass},
			},
		}},
	})
	afterMissingPath := writeSnap("after-missing.json", domain.Snapshot{
		Schema: domain.SchemaVersion, ScanID: "scan-a2", ScannerVersion: "0.7.0", Profile: "deep",
		Started: t2, Completed: t2, Host: mkHost("boot-1", "mnt:[1]"),
		Coverage: baseCov, Assessment: mkAssess(policyFP, domain.VerdictPass),
		Files:        []domain.File{otherFile},
		Observations: fileObs("f-other", 0o755, 200, "/usr/bin", t2),
		ControlResults: []domain.ControlResult{{
			ID: "LASA-FS-004", Domain: "filesystem", Status: domain.ControlPass,
			ResourceOutcomes: []domain.ResourceOutcome{
				{ResourceID: ridOther, ResourceType: "directory", ResourceName: "/usr/bin", Status: domain.ControlPass},
			},
		}},
	})
	afterReplacedPath := writeSnap("after-replaced.json", domain.Snapshot{
		Schema: domain.SchemaVersion, ScanID: "scan-a3", ScannerVersion: "0.7.0", Profile: "deep",
		Started: t2, Completed: t2, Host: mkHost("boot-1", "mnt:[1]"),
		Coverage: baseCov, Assessment: mkAssess(policyFP, domain.VerdictPass),
		Files:        []domain.File{targetFile(0o755, 999), otherFile},
		Observations: append(fileObs("f-target", 0o755, 999, "/usr/local/bin", t2), fileObs("f-other", 0o755, 200, "/usr/bin", t2)...),
		ControlResults: []domain.ControlResult{{
			ID: "LASA-FS-004", Domain: "filesystem", Status: domain.ControlPass,
			ResourceOutcomes: []domain.ResourceOutcome{
				{ResourceID: ridReplaced, ResourceType: "directory", ResourceName: "/usr/local/bin", Status: domain.ControlPass},
				{ResourceID: ridOther, ResourceType: "directory", ResourceName: "/usr/bin", Status: domain.ControlPass},
			},
		}},
	})
	afterRebootPath := writeSnap("after-reboot.json", domain.Snapshot{
		Schema: domain.SchemaVersion, ScanID: "scan-a4", ScannerVersion: "0.7.0", Profile: "deep",
		Started: t2, Completed: t2, Host: mkHost("boot-2-rebooted", "mnt:[99]"),
		Coverage: baseCov, Assessment: mkAssess(policyFP, domain.VerdictPass),
		Files:        []domain.File{targetFile(0o755, 100), otherFile},
		Observations: append(fileObs("f-target", 0o755, 100, "/usr/local/bin", t2), fileObs("f-other", 0o755, 200, "/usr/bin", t2)...),
		ControlResults: []domain.ControlResult{{
			ID: "LASA-FS-004", Domain: "filesystem", Status: domain.ControlPass,
			ResourceOutcomes: []domain.ResourceOutcome{
				{ResourceID: ridTarget, ResourceType: "directory", ResourceName: "/usr/local/bin", Status: domain.ControlPass},
				{ResourceID: ridOther, ResourceType: "directory", ResourceName: "/usr/bin", Status: domain.ControlPass},
			},
		}},
	})
	afterDiffPolicyPath := writeSnap("after-diff-policy.json", domain.Snapshot{
		Schema: domain.SchemaVersion, ScanID: "scan-a5", ScannerVersion: "0.7.0", Profile: "deep",
		Started: t2, Completed: t2, Host: mkHost("boot-1", "mnt:[1]"),
		Coverage: baseCov, Assessment: mkAssess("different-policy-fingerprint-0000", domain.VerdictPass),
		Files:        []domain.File{targetFile(0o755, 100), otherFile},
		Observations: append(fileObs("f-target", 0o755, 100, "/usr/local/bin", t2), fileObs("f-other", 0o755, 200, "/usr/bin", t2)...),
		ControlResults: []domain.ControlResult{{
			ID: "LASA-FS-004", Domain: "filesystem", Status: domain.ControlPass,
			ResourceOutcomes: []domain.ResourceOutcome{
				{ResourceID: ridTarget, ResourceType: "directory", ResourceName: "/usr/local/bin", Status: domain.ControlPass},
				{ResourceID: ridOther, ResourceType: "directory", ResourceName: "/usr/bin", Status: domain.ControlPass},
			},
		}},
	})

	snapDigest, _ := remediation.ComputeSnapshotEvidenceDigest(&beforeSnap)
	plan := remediation.Plan{
		Schema: remediation.PlanSchemaVersion, HostID: hostID, BootID: "boot-1", Platform: "linux",
		MountNamespace: "mnt:[1]", UserNamespace: "user:[2]", PIDNamespace: "pid:[3]",
		Profile: "deep", CollectionScope: "Host Linux scan",
		Baseline: "server", PolicyFingerprint: policyFP, PolicyFingerprintVersion: assessment.PolicyFingerprintVersion,
		SnapshotScanID: "scan-b", SnapshotEvidenceDigest: snapDigest, SnapshotCompletedAt: t1, CreatedAt: tPlan, ExpiresAt: tPlan.Add(24 * time.Hour),
		Actions: []remediation.Action{{
			ID: "REM-DIR-TARGET", ControlID: "LASA-FS-004", Domain: "filesystem",
			TargetResource: "/usr/local/bin", TargetResourceID: ridTarget, TargetNamespace: "mnt:[1]",
			ResourceType: "directory", Operation: remediation.OpChmodDir, ResourceCategory: "search_dir",
			HasExpectedDevice: true, ExpectedDevice: 1,
			HasExpectedInode: true, ExpectedInode: 100,
			HasExpectedMountID: true, ExpectedMountID: 44,
			HasExpectedFSType: true, ExpectedFSType: 0xef53,
			HasExpectedUID: true, ExpectedUID: 0,
			HasExpectedGID: true, ExpectedGID: 0,
			HasExpectedMode: true, ExpectedBeforeMode: 0o777,
			ProposedMode: 0o755,
			Platform:     "linux", RiskTier: "low", Reversible: true,
		}},
	}
	d, err := plan.ComputeDigest()
	if err != nil {
		t.Fatal(err)
	}
	plan.PlanDigest = d
	planRaw, err := json.MarshalIndent(plan, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	planPath := filepath.Join(tmp, "plan.json")
	if err := os.WriteFile(planPath, planRaw, 0o600); err != nil {
		t.Fatal(err)
	}

	journal := remediation.ExecutionJournal{
		Schema: "lasa.remediation-journal/v1", PlanDigest: plan.PlanDigest,
		SnapshotEvidenceDigest: plan.SnapshotEvidenceDigest,
		HostID:                 hostID, BootID: "boot-1", DryRun: false, StartedAt: tExec, UpdatedAt: tExec,
		Records: []remediation.ExecutionRecord{{
			ActionID: "REM-DIR-TARGET", AttemptID: "attempt-cli-1", ExecutionID: "attempt-cli-1",
			Operation: remediation.OpChmodDir, TargetResource: "/usr/local/bin", ResourceType: "directory",
			DryRun: false, State: "mutation_verified", Status: "applied_verified",
			BeforeMode: "0777", AfterMode: "0755", Timestamp: tExec,
			HasDevice: true, Device: 1, HasInode: true, Inode: 100,
			HasMountID: true, MountID: 44, HasFSMagic: true, FSMagic: 0xef53,
			HasUID: true, UID: 0, HasGID: true, GID: 0,
			MutationAttemptedAt: tExec, MutationVerifiedAt: tExec,
		}},
	}
	jRaw, _ := json.MarshalIndent(journal, "", "  ")
	journalPath := filepath.Join(tmp, "journal.json")
	if err := os.WriteFile(journalPath, jRaw, 0o600); err != nil {
		t.Fatal(err)
	}

	runVerify := func(args ...string) ([]remediation.VerificationResult, error) {
		var out, errOut bytes.Buffer
		cmd := New(&out, &errOut)
		cmd.SetArgs(append([]string{"remediate", "verify"}, args...))
		err := cmd.Execute()
		if err != nil {
			return nil, err
		}
		var res []remediation.VerificationResult
		if uerr := json.Unmarshal(out.Bytes(), &res); uerr != nil {
			t.Fatalf("unmarshal verify output failed: %v (raw=%s)", uerr, out.String())
		}
		return res, nil
	}

	// 1. Exact resource FAIL -> PASS via --plan -> exact_planned_postcondition_verified + unproven provenance
	resFixed, err := runVerify("--plan", planPath, "--before", beforePath, "--after", afterFixedPath)
	if err != nil || len(resFixed) != 1 || resFixed[0].Status != remediation.VerifyExactPostcondition ||
		resFixed[0].VerificationMode != remediation.ModeExactPlannedPostcondition ||
		!resFixed[0].ExactPostconditionMatch ||
		resFixed[0].ExecutionProvenance != remediation.ProvenanceUnprovenSnapshot ||
		resFixed[0].PlanDigest != plan.PlanDigest ||
		resFixed[0].TargetResourceID != ridTarget {
		t.Fatalf("expected exact_planned_postcondition_verified with unproven provenance, got err=%v res=%+v", err, resFixed)
	}

	// 1a. CLI read-only journal-correlated verification (--plan + --journal) -> journal_correlated_verification!
	resJournal, err := runVerify("--plan", planPath, "--journal", journalPath, "--before", beforePath, "--after", afterFixedPath)
	if err != nil || len(resJournal) != 1 || !resJournal[0].ExactPostconditionMatch ||
		resJournal[0].VerificationMode != remediation.ModeJournalCorrelated ||
		resJournal[0].ExecutionProvenance != remediation.ProvenanceLocalJournal ||
		resJournal[0].JournalState != "mutation_verified" {
		t.Fatalf("expected journal_correlated_verification via CLI --journal, got err=%v res=%+v", err, resJournal)
	}

	// 1b. CLI post-reboot reassessment -> post_reboot_reassessment!
	resReboot, err := runVerify("--plan", planPath, "--before", beforePath, "--after", afterRebootPath)
	if err != nil || len(resReboot) != 1 ||
		resReboot[0].VerificationMode != remediation.ModePostRebootReassessment {
		t.Fatalf("expected post_reboot_reassessment via CLI after reboot, got err=%v res=%+v", err, resReboot)
	}

	// 1c. Same baseline name with different policy fingerprint -> incomparable_scope via CLI!
	resDiffPol, err := runVerify("--plan", planPath, "--before", beforePath, "--after", afterDiffPolicyPath)
	if err != nil || len(resDiffPol) != 1 || resDiffPol[0].Status != remediation.VerifyIncomparable {
		t.Fatalf("expected incomparable_scope for mismatched policy_fingerprint via CLI, got err=%v res=%+v", err, resDiffPol)
	}

	// 1d. Mismatched before snapshot ScanID against plan's SnapshotScanID -> MUST return incomparable_scope!
	wrongBeforePath := writeSnap("before-wrong-id.json", domain.Snapshot{
		Schema: domain.SchemaVersion, ScanID: "scan-different-99", ScannerVersion: "0.7.0", Profile: "deep",
		Started: t1, Completed: t1, Host: mkHost("boot-1", "mnt:[1]"),
		Coverage: baseCov, Assessment: mkAssess(policyFP, domain.VerdictFail),
		ControlResults: []domain.ControlResult{{
			ID: "LASA-FS-004", Domain: "filesystem", Status: domain.ControlFail,
			ResourceOutcomes: []domain.ResourceOutcome{
				{ResourceID: ridTarget, ResourceType: "directory", ResourceName: "/usr/local/bin", Status: domain.ControlFail},
			},
		}},
	})
	resWrongScan, err := runVerify("--plan", planPath, "--before", wrongBeforePath, "--after", afterFixedPath)
	if err != nil || len(resWrongScan) != 1 || resWrongScan[0].Status != remediation.VerifyIncomparable {
		t.Fatalf("expected incomparable_scope when before scan_id does not match plan snapshot_scan_id, got err=%v res=%+v", err, resWrongScan)
	}

	// 2. Unrelated aggregate PASS while target resource is missing -> MUST return unknown_lost_visibility (NEVER verified_fixed)!
	resMissing, err := runVerify("--plan", planPath, "--before", beforePath, "--after", afterMissingPath)
	if err != nil || len(resMissing) != 1 || resMissing[0].Status != remediation.VerifyUnknownLostVisibility {
		t.Fatalf("expected unknown_lost_visibility for missing target despite aggregate PASS, got err=%v res=%+v", err, resMissing)
	}

	// 3. Replaced resource at same path (different ResourceID) -> MUST return resource_replaced!
	resReplaced, err := runVerify("--plan", planPath, "--before", beforePath, "--after", afterReplacedPath)
	if err != nil || len(resReplaced) != 1 || resReplaced[0].Status != remediation.VerifyResourceReplaced {
		t.Fatalf("expected resource_replaced for replaced directory at same path, got err=%v res=%+v", err, resReplaced)
	}

	// 4. Backward-compatible control-level verification (without --plan) explicitly reports historical_control_comparison!
	resAgg, err := runVerify("--before", beforePath, "--after", afterMissingPath, "--control", "LASA-FS-004")
	if err != nil || len(resAgg) != 1 || resAgg[0].VerificationMode != remediation.ModeHistoricalControlComparison {
		t.Fatalf("expected historical_control_comparison verification mode without --plan, got err=%v res=%+v", err, resAgg)
	}

	// 5. Combining --plan and --control (or --journal without --plan) MUST be rejected!
	if _, err := runVerify("--plan", planPath, "--control", "LASA-FS-004", "--before", beforePath, "--after", afterFixedPath); err == nil {
		t.Fatal("expected combining --plan and --control to be rejected")
	}
	if _, err := runVerify("--journal", journalPath, "--before", beforePath, "--after", afterFixedPath); err == nil {
		t.Fatal("expected --journal without --plan to be rejected")
	}

	// 6. Execution output-write errors on `lasa remediate apply` MUST NOT be silently ignored!
	if localHost, herr := remediation.ResolveLocalHostIdentity(); herr == nil {
		now := time.Now().UTC()
		recOnlyPlan := remediation.Plan{
			Schema: remediation.PlanSchemaVersion, HostID: localHost.HostID, BootID: localHost.BootID,
			MountNamespace: localHost.MountNamespace, UserNamespace: localHost.UserNamespace, PIDNamespace: localHost.PIDNamespace,
			Profile: "deep", SnapshotScanID: "scan-apply-out", SnapshotCompletedAt: now.Add(-time.Minute),
			CreatedAt: now, ExpiresAt: now.Add(time.Hour),
			Actions: []remediation.Action{{
				ID: "REM-REC-ONLY", ControlID: "LASA-SSH-001", Domain: "ssh",
				TargetResource: "/etc/ssh/sshd_config", ResourceType: "ssh",
				Operation: remediation.OpRecommendationOnly, Executable: false, RecommendationOnly: true,
				RiskTier: "high", Platform: "linux",
			}},
		}
		recOnlyPlan.PlanDigest, _ = recOnlyPlan.ComputeDigest()
		rpRaw, _ := json.MarshalIndent(recOnlyPlan, "", "  ")
		rpPath := filepath.Join(tmp, "rec-only-plan.json")
		_ = os.WriteFile(rpPath, rpRaw, 0o600)

		// Point --output at an existing directory so write() MUST fail!
		badOutDir := filepath.Join(tmp, "not-a-file-dir")
		_ = os.MkdirAll(badOutDir, 0o700)
		var out, errOut bytes.Buffer
		cmd := New(&out, &errOut)
		cmd.SetArgs([]string{"remediate", "apply", "--plan", rpPath, "--dry-run=true", "--output", badOutDir})
		if err := cmd.Execute(); err == nil || !strings.Contains(err.Error(), "REMEDIATION_OUTPUT_FAILED") {
			t.Fatalf("expected REMEDIATION_OUTPUT_FAILED when apply --output fails, got err=%v", err)
		}
	}

	// 7. Mutated-on-disk + output-write failure MUST clearly report mutation SUCCEEDED and point to durable recovery records!
	mutRecs := []remediation.ExecutionRecord{{
		ActionID: "REM-1", Operation: remediation.OpChmodFile, TargetResource: "/opt/app.conf",
		DryRun: false, State: "mutation_verified", Status: "applied_verified",
		RollbackBundle: "/var/lib/lasa/recovery/rollback-abc.json",
		JournalPath:    "/var/lib/lasa/recovery/journal-def.json",
	}}
	errOutAfterMut := reportApplyOutcome(
		func([]byte) error { return errors.New("disk full") },
		mutRecs, nil, "plan.json", "/tmp/out.json", "/var/lib/lasa/recovery",
	)
	if errOutAfterMut == nil || !strings.Contains(errOutAfterMut.Error(), "REMEDIATION_OUTPUT_FAILED") ||
		!strings.Contains(errOutAfterMut.Error(), "SUCCEEDED on disk") ||
		!strings.Contains(errOutAfterMut.Error(), "journal-def.json") ||
		!strings.Contains(errOutAfterMut.Error(), "rollback-abc.json") {
		t.Fatalf("expected explicit mutation-succeeded + recovery paths error, got %v", errOutAfterMut)
	}
	// Partial failure + output write failure MUST preserve BOTH apply error and output error + recovery paths!
	errPartialAndOut := reportApplyOutcome(
		func([]byte) error { return errors.New("permission denied") },
		mutRecs, errors.New("action 2 failed"), "plan.json", "/tmp/out.json", "/var/lib/lasa/recovery",
	)
	if errPartialAndOut == nil || !strings.Contains(errPartialAndOut.Error(), "action 2 failed") ||
		!strings.Contains(errPartialAndOut.Error(), "permission denied") ||
		!strings.Contains(errPartialAndOut.Error(), "journal-def.json") {
		t.Fatalf("expected partial apply error + output error + recovery path, got %v", errPartialAndOut)
	}
}
