//go:build linux

package remediation

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/jasonachkar/lasa/internal/domain"
	"golang.org/x/sys/unix"
)

func TestCounterfactualSimulationDoesNotMutateOriginalAndReducesAuthzEdges(t *testing.T) {
	now := time.Now().UTC()
	hostID := "host-cf"
	origSnap := &domain.Snapshot{
		Host:      domain.Host{ID: hostID, UserNamespace: "user:[4026531837]"},
		Platform:  &domain.PlatformInfo{Environment: "native"},
		Completed: now,
		Processes: []domain.Process{
			{
				ID: "p-app", StableID: "s-app", PID: 42, Name: "app", Executable: "/usr/bin/app",
				Identity:   domain.Credentials{UID: [4]uint32{1000, 1000, 1000, 1000}, GID: [4]uint32{1000, 1000, 1000, 1000}},
				Namespaces: map[string]string{"user": "user:[4026531837]", "pid": "pid:[4026531836]", "mnt": "mnt:[4026531840]"},
			},
		},
		Files: []domain.File{
			{ID: "f-root", Path: "/", Mode: 0o040755, UID: 0, GID: 0, Kind: "directory", ACL: domain.NotObserved, ReadOnly: domain.NotObserved},
			{ID: "f-etc", Path: "/etc", Mode: 0o040755, UID: 0, GID: 0, Kind: "directory", ACL: domain.NotObserved, ReadOnly: domain.NotObserved},
			{ID: "f-sudo", Path: "/etc/sudoers", Inode: 1001, Device: 1, Mode: 0o100666, UID: 0, GID: 0, Kind: "sudoers", ACL: domain.NotObserved, ReadOnly: domain.NotObserved},
		},
		Observations: []domain.Observation{
			domain.Fact("p-app", "identity.euid", "1000", "/proc/42/status", "process", domain.Observed, now),
			domain.Fact("p-app", "namespace.user", "user:[4026531837]", "/proc/42/ns/user", "process", domain.Observed, now),
			domain.Fact("p-app", "namespace.pid", "pid:[4026531836]", "/proc/42/ns/pid", "process", domain.Observed, now),
			domain.Fact("p-app", "namespace.mnt", "mnt:[4026531840]", "/proc/42/ns/mnt", "process", domain.Observed, now),
			domain.Fact("f-root", "file.metadata", "mode=0755", "/", "filesystem", domain.Observed, now),
			domain.Fact("f-etc", "file.metadata", "mode=0755", "/etc", "filesystem", domain.Observed, now),
			domain.Fact("f-sudo", "file.metadata", "mode=0666", "/etc/sudoers", "filesystem", domain.Observed, now),
			domain.Fact(hostID, "fs.writable_sensitive_count", "1", "scoped roots", "filesystem", domain.Observed, now),
			domain.Fact(hostID, "kernel.randomize_va_space", "0", "/proc/sys/kernel/randomize_va_space", "kernel", domain.Observed, now),
		},
		ControlResults: []domain.ControlResult{
			{ID: "LASA-KRN-001", Domain: "kernel", Severity: "high", Status: domain.ControlFail, Mandatory: true, Expected: "kernel.randomize_va_space = 2", Actual: "0", Title: "Full ASLR"},
			{ID: "LASA-SSH-001", Domain: "ssh", Severity: "critical", Status: domain.ControlFail, Mandatory: true, Expected: "ssh.permit_root_login = no", Actual: "yes", Title: "Disable root SSH"},
		},
	}

	plan := Simulate(origSnap)
	if plan.Schema != PlanSchemaVersion || plan.PlanDigest == "" {
		t.Fatalf("expected versioned plan with digest, got schema=%q digest=%q", plan.Schema, plan.PlanDigest)
	}
	// Original snapshot MUST NOT be mutated!
	if origSnap.Files[2].Mode != 0o100666 {
		t.Fatalf("original snapshot file mode was mutated: %04o", origSnap.Files[2].Mode)
	}
	for _, o := range origSnap.Observations {
		if o.Key == "kernel.randomize_va_space" && o.Value != "0" {
			t.Fatalf("original snapshot observation was mutated: %s", o.Value)
		}
	}

	var fileAct, krnAct, sshAct *Action
	for i := range plan.Actions {
		a := &plan.Actions[i]
		switch {
		case a.Operation == OpChmodFile:
			fileAct = a
		case a.ControlID == "LASA-KRN-001":
			krnAct = a
		case a.ControlID == "LASA-SSH-001":
			sshAct = a
		}
	}
	if fileAct == nil || !fileAct.Executable || fileAct.Counterfactual == nil || fileAct.Counterfactual.Outcome != OutcomePredictedImprovement {
		t.Fatalf("expected executable low-risk chmod action with predicted_improvement counterfactual, got %+v", fileAct)
	}
	if krnAct == nil || krnAct.Counterfactual == nil || len(krnAct.Counterfactual.ControlsResolved) == 0 {
		t.Fatalf("expected kernel counterfactual resolving LASA-KRN-001, got %+v", krnAct)
	}
	if sshAct == nil || sshAct.Executable || !sshAct.RecommendationOnly || sshAct.RiskTier != "high" {
		t.Fatalf("CRITICAL: SSH remediation must remain high-risk recommendation-only, got %+v", sshAct)
	}
}

func TestVerificationStatusesAndLostVisibilityNeverFixed(t *testing.T) {
	act := Action{ID: "REM-KRN-001", ControlID: "LASA-KRN-001", TargetResource: "kernel.randomize_va_space"}
	before := &domain.Snapshot{ScanID: "s1", ControlResults: []domain.ControlResult{{ID: "LASA-KRN-001", Status: domain.ControlFail}, {ID: "LASA-KRN-002", Status: domain.ControlPass}}}

	// 1. Fixed cleanly
	afterFixed := &domain.Snapshot{ScanID: "s2", ControlResults: []domain.ControlResult{{ID: "LASA-KRN-001", Status: domain.ControlPass}, {ID: "LASA-KRN-002", Status: domain.ControlPass}}}
	if r := Verify(before, afterFixed, act); r.Status != VerifyFixed {
		t.Fatalf("expected verified_fixed, got %+v", r)
	}
	// 2. Lost visibility (UNKNOWN) MUST NEVER be classified as verified_fixed!
	afterUnknown := &domain.Snapshot{ScanID: "s3", ControlResults: []domain.ControlResult{{ID: "LASA-KRN-001", Status: domain.ControlUnknown}, {ID: "LASA-KRN-002", Status: domain.ControlPass}}}
	if r := Verify(before, afterUnknown, act); r.Status != VerifyUnknownLostVisibility {
		t.Fatalf("expected unknown_lost_visibility when post-scan is UNKNOWN, got %+v", r)
	}
	// 3. New issue introduced alongside fix
	afterNewIssue := &domain.Snapshot{ScanID: "s4", ControlResults: []domain.ControlResult{{ID: "LASA-KRN-001", Status: domain.ControlPass}, {ID: "LASA-KRN-002", Status: domain.ControlFail}}}
	if r := Verify(before, afterNewIssue, act); r.Status != VerifyNewIssueIntroduced {
		t.Fatalf("expected new_issue_introduced, got %+v", r)
	}
}

func TestControlledRemediationLifecycleSecurityAndRollback(t *testing.T) {
	tmp := t.TempDir()
	recoveryDir := filepath.Join(tmp, "recovery")
	target := filepath.Join(tmp, "secret.conf")
	if err := os.WriteFile(target, []byte("config"), 0o666); err != nil {
		t.Fatal(err)
	}
	if err := unix.Chmod(target, 0o666); err != nil {
		t.Fatal(err)
	}
	var st unix.Stat_t
	if err := unix.Lstat(target, &st); err != nil {
		t.Fatal(err)
	}

	now := time.Now().UTC()
	plan := Plan{
		Schema:              PlanSchemaVersion,
		HostID:              "host-abc",
		SnapshotCompletedAt: now,
		CreatedAt:           now,
		ExpiresAt:           now.Add(1 * time.Hour),
		Actions: []Action{
			{
				ID:                 "REM-FILE-1",
				Domain:             "filesystem",
				TargetResource:     target,
				ResourceType:       "file",
				Operation:          OpChmodFile,
				Executable:         true,
				RecommendationOnly: false,
				RiskTier:           "low",
				ExpectedInode:      st.Ino,
				ExpectedDevice:     uint64(st.Dev),
				ExpectedBeforeMode: 0o666,
				ProposedMode:       0o600,
				Reversible:         true,
			},
		},
	}
	digest, err := plan.ComputeDigest()
	if err != nil {
		t.Fatal(err)
	}
	plan.PlanDigest = digest

	// 1. Wrong host rejected
	if _, err := ApplyPlan(plan, ApplyOptions{HostID: "wrong-host", DryRun: true}); err == nil {
		t.Fatal("expected cross-host plan rejection")
	}
	// 2. Tampered digest rejected
	tampered := plan
	tampered.Actions = append([]Action(nil), plan.Actions...)
	tampered.Actions[0].ProposedMode = 0o777
	if _, err := ApplyPlan(tampered, ApplyOptions{HostID: "host-abc", DryRun: true}); err == nil {
		t.Fatal("expected tampered plan digest rejection")
	}
	// 3. Missing approval digest rejected for non-dry-run
	if _, err := ApplyPlan(plan, ApplyOptions{HostID: "host-abc", DryRun: false}); err == nil {
		t.Fatal("expected execution without --approve-digest to be rejected")
	}
	// 4. Arbitrary non-allowlisted operation rejected
	badOp := plan
	badOp.Actions = []Action{{ID: "EVIL", Operation: "shell_exec", Executable: true, TargetResource: "/bin/sh", ExpectedInode: 1, ProposedMode: 0o600}}
	badOp.PlanDigest, _ = badOp.ComputeDigest()
	if _, err := ApplyPlan(badOp, ApplyOptions{HostID: "host-abc", DryRun: true}); err == nil {
		t.Fatal("expected arbitrary non-allowlisted operation rejection")
	}
	// 5. Dry-run succeeds without mutating file!
	dryRecs, err := ApplyPlan(plan, ApplyOptions{HostID: "host-abc", DryRun: true})
	if err != nil || len(dryRecs) != 1 || dryRecs[0].Status != "dry_run_ok" {
		t.Fatalf("dry-run failed: %v %+v", err, dryRecs)
	}
	_ = unix.Lstat(target, &st)
	if st.Mode&0o7777 != 0o666 {
		t.Fatalf("dry-run mutated file mode to %04o!", st.Mode&0o7777)
	}

	// 6. Approved execution applies fchmod 0600, verifies, and writes private 0600 rollback bundle!
	recs, err := ApplyPlan(plan, ApplyOptions{
		HostID:         "host-abc",
		ApprovedDigest: digest,
		DryRun:         false,
		RecoveryDir:    recoveryDir,
	})
	if err != nil || len(recs) != 1 || recs[0].Status != "applied_verified" {
		t.Fatalf("approved apply failed: %v %+v", err, recs)
	}
	_ = unix.Lstat(target, &st)
	if st.Mode&0o7777 != 0o600 {
		t.Fatalf("expected post-apply mode 0600, got %04o", st.Mode&0o7777)
	}

	// 7. Rollback restores original mode 0666 cleanly!
	rbRec, err := Rollback(recs[0].RollbackBundle)
	if err != nil || rbRec.Status != "rolled_back" {
		t.Fatalf("rollback failed: %v %+v", err, rbRec)
	}
	_ = unix.Lstat(target, &st)
	if st.Mode&0o7777 != 0o666 {
		t.Fatalf("expected post-rollback mode 0666, got %04o", st.Mode&0o7777)
	}

	// 8. Symlink attack rejected via O_NOFOLLOW!
	sym := filepath.Join(tmp, "link.conf")
	if err := os.Symlink(target, sym); err != nil {
		t.Fatal(err)
	}
	symPlan := plan
	symPlan.Actions = []Action{plan.Actions[0]}
	symPlan.Actions[0].TargetResource = sym
	symPlan.PlanDigest, _ = symPlan.ComputeDigest()
	if _, err := ApplyPlan(symPlan, ApplyOptions{HostID: "host-abc", DryRun: true}); err == nil {
		t.Fatal("CRITICAL: symlink target was not rejected by O_NOFOLLOW!")
	}
}
