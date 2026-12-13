//go:build linux

package remediation

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/jasonachkar/lasa/internal/authz"
	"github.com/jasonachkar/lasa/internal/domain"
	"github.com/jasonachkar/lasa/internal/storage"
	"golang.org/x/sys/unix"
)

func testHostBinding() *HostBinding {
	return &HostBinding{
		HostID:         "host-local-verified-1",
		BootID:         "boot-uuid-1",
		MountNamespace: "mnt:[4026531840]",
		UserNamespace:  "user:[4026531837]",
		PIDNamespace:   "pid:[4026531836]",
		EffectiveUID:   os.Geteuid(),
	}
}

func TestCounterfactualTenInsecureFilesFixOneLeavesNine(t *testing.T) {
	now := time.Now().UTC()
	hostID := "host-cf-10"
	snap := &domain.Snapshot{
		Host:      domain.Host{ID: hostID, BootID: "b1", UserNamespace: "user:[4026531837]"},
		Platform:  &domain.PlatformInfo{Environment: "native"},
		Profile:   "deep",
		ScanID:    "scan-10",
		Completed: now,
		Files: []domain.File{
			{ID: "f-root", Path: "/", Mode: 0o040755, UID: 0, GID: 0, Kind: "directory", ACL: domain.NotObserved},
			{ID: "f-opt", Path: "/opt", Mode: 0o040755, UID: 0, GID: 0, Kind: "directory", ACL: domain.NotObserved},
		},
		Observations: []domain.Observation{
			domain.Fact("f-root", "file.metadata", "mode=0755", "/", "filesystem", domain.Observed, now),
			domain.Fact("f-opt", "file.metadata", "mode=0755", "/opt", "filesystem", domain.Observed, now),
			domain.Fact(hostID, "fs.writable_sensitive_count", "10", "scoped roots", "filesystem", domain.Observed, now),
		},
	}
	for i := 0; i < 10; i++ {
		p := fmt.Sprintf("/opt/service-%d.conf", i)
		id := fmt.Sprintf("f-svc-%d", i)
		snap.Files = append(snap.Files, domain.File{
			ID: id, Path: p, Inode: uint64(2000 + i), Device: 1,
			Mode: 0o100666, UID: 0, GID: 0, Kind: "service_config", ACL: domain.NotObserved,
		})
		snap.Observations = append(snap.Observations, domain.Fact(id, "file.metadata", "mode=0666", p, "filesystem", domain.Observed, now))
	}

	act := Action{
		ID:                 "REM-ONE",
		ControlID:          "LASA-FS-003",
		Domain:             "filesystem",
		TargetResource:     "/opt/service-0.conf",
		ResourceType:       "file",
		Operation:          OpChmodFile,
		ExpectedInode:      2000,
		ExpectedDevice:     1,
		ExpectedBeforeMode: 0o666,
		ProposedMode:       0o644,
		Platform:           "linux",
	}

	cf := SimulateCounterfactual(snap, act)
	// CRITICAL: fixing 1 of 10 insecure files MUST leave 9 remaining and MUST NOT resolve LASA-FS-003!
	if cf.RemainingInsecure != 9 {
		t.Fatalf("expected 9 remaining insecure files after fixing 1 of 10, got %d (%+v)", cf.RemainingInsecure, cf)
	}
	for _, resolved := range cf.ControlsResolved {
		if resolved == "LASA-FS-003" {
			t.Fatalf("FALSE FIX: fixing 1 of 10 insecure files must NOT claim LASA-FS-003 resolved!")
		}
	}
	// Original snapshot MUST remain untouched.
	if snap.Files[2].Mode != 0o100666 {
		t.Fatalf("original snapshot mutated: %04o", snap.Files[2].Mode)
	}
}

func TestVerificationHostScopeChronologyAndAlreadyPassing(t *testing.T) {
	t1 := time.Now().UTC().Add(-10 * time.Minute)
	t2 := time.Now().UTC()
	act := Action{ID: "REM-KRN-001", ControlID: "LASA-KRN-001", TargetResource: "kernel.randomize_va_space"}

	before := &domain.Snapshot{
		ScanID: "s1", Profile: "deep", Completed: t1, Host: domain.Host{ID: "host-A"},
		ControlResults: []domain.ControlResult{
			{ID: "LASA-KRN-001", Status: domain.ControlFail},
			{ID: "LASA-KRN-002", Status: domain.ControlPass},
		},
	}
	// 1. Different host MUST return VerifyIncomparable
	otherHost := &domain.Snapshot{
		ScanID: "s2", Profile: "deep", Completed: t2, Host: domain.Host{ID: "host-B"},
		ControlResults: []domain.ControlResult{{ID: "LASA-KRN-001", Status: domain.ControlPass}},
	}
	if r := Verify(before, otherHost, act); r.Status != VerifyIncomparable {
		t.Fatalf("expected incomparable_scope across hosts, got %+v", r)
	}
	// 2. Reversed chronology MUST return VerifyIncomparable
	olderAfter := &domain.Snapshot{
		ScanID: "s2", Profile: "deep", Completed: t1.Add(-1 * time.Minute), Host: domain.Host{ID: "host-A"},
		ControlResults: []domain.ControlResult{{ID: "LASA-KRN-001", Status: domain.ControlPass}},
	}
	if r := Verify(before, olderAfter, act); r.Status != VerifyIncomparable {
		t.Fatalf("expected incomparable_scope on inverted chronology, got %+v", r)
	}
	// 3. Already passing before remediation MUST return VerifyAlreadyPassing (never VerifyFixed!)
	alreadyPass := &domain.Snapshot{
		ScanID: "s1", Profile: "deep", Completed: t1, Host: domain.Host{ID: "host-A"},
		ControlResults: []domain.ControlResult{{ID: "LASA-KRN-001", Status: domain.ControlPass}},
	}
	afterPass := &domain.Snapshot{
		ScanID: "s2", Profile: "deep", Completed: t2, Host: domain.Host{ID: "host-A"},
		ControlResults: []domain.ControlResult{{ID: "LASA-KRN-001", Status: domain.ControlPass}},
	}
	if r := Verify(alreadyPass, afterPass, act); r.Status != VerifyAlreadyPassing {
		t.Fatalf("expected already_passing when control was PASS before remediation, got %+v", r)
	}
	// 4. Lost visibility (UNKNOWN) MUST return VerifyUnknownLostVisibility
	afterUnknown := &domain.Snapshot{
		ScanID: "s3", Profile: "deep", Completed: t2, Host: domain.Host{ID: "host-A"},
		ControlResults: []domain.ControlResult{
			{ID: "LASA-KRN-001", Status: domain.ControlUnknown},
			{ID: "LASA-KRN-002", Status: domain.ControlUnknown},
		},
	}
	rUnk := Verify(before, afterUnknown, act)
	if rUnk.Status != VerifyUnknownLostVisibility || len(rUnk.LostAssurance) != 1 {
		t.Fatalf("expected unknown_lost_visibility with LostAssurance=[LASA-KRN-002], got %+v", rUnk)
	}
}

func TestHardenedPlanValidationHostBindingAllowlistOpenat2ACLAndRollback(t *testing.T) {
	sandbox := t.TempDir()
	recoveryDir := filepath.Join(t.TempDir(), "recovery")
	if err := os.MkdirAll(recoveryDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := unix.Chmod(recoveryDir, 0o700); err != nil {
		t.Fatal(err)
	}

	target := filepath.Join(sandbox, "app.conf")
	if err := os.WriteFile(target, []byte("cfg"), 0o666); err != nil {
		t.Fatal(err)
	}
	if err := unix.Chmod(target, 0o666); err != nil {
		t.Fatal(err)
	}
	var st unix.Stat_t
	if err := unix.Lstat(target, &st); err != nil {
		t.Fatal(err)
	}

	host := testHostBinding()
	now := time.Now().UTC()
	pol := TrustedOperationPolicy{AllowedRoot: sandbox, AllowTestSandbox: true}

	makePlan := func(actions []Action) Plan {
		p := Plan{
			Schema:              PlanSchemaVersion,
			HostID:              host.HostID,
			BootID:              host.BootID,
			MountNamespace:      host.MountNamespace,
			Profile:             "deep",
			SnapshotScanID:      "scan-1",
			SnapshotCompletedAt: now.Add(-1 * time.Minute),
			CreatedAt:           now,
			ExpiresAt:           now.Add(1 * time.Hour),
			Actions:             actions,
		}
		d, err := p.ComputeDigest()
		if err != nil {
			t.Fatal(err)
		}
		p.PlanDigest = d
		return p
	}

	validAct := Action{
		ID:                 "REM-APP-1",
		ControlID:          "LASA-FS-002",
		Domain:             "filesystem",
		TargetResource:     target,
		ResourceType:       "file",
		ResourceCategory:   "sensitive_file",
		Operation:          OpChmodFile,
		Executable:         true,
		RecommendationOnly: false,
		RiskTier:           "low",
		Platform:           "linux",
		Reversible:         true,
		ExpectedInode:      st.Ino,
		ExpectedDevice:     uint64(st.Dev),
		HasExpectedOwner:   true,
		ExpectedUID:        st.Uid,
		ExpectedGID:        st.Gid,
		ExpectedBeforeMode: 0o666,
		ProposedMode:       0o644,
	}
	plan := makePlan([]Action{validAct})

	// 1. Omitted LocalHost MUST be rejected!
	if err := ValidatePlan(plan, ApplyOptions{DryRun: true, Policy: pol}); err == nil {
		t.Fatal("expected omitted LocalHost to be rejected")
	}
	// 2. Wrong BootID MUST be rejected!
	badBoot := *host
	badBoot.BootID = "different-boot-id"
	if err := ValidatePlan(plan, ApplyOptions{LocalHost: &badBoot, DryRun: true, Policy: pol}); err == nil {
		t.Fatal("expected changed boot_id to be rejected")
	}
	// 3. Offline-root / container profile MUST be rejected!
	offlinePlan := plan
	offlinePlan.Profile = "container"
	offlinePlan.PlanDigest, _ = offlinePlan.ComputeDigest()
	if err := ValidatePlan(offlinePlan, ApplyOptions{LocalHost: host, DryRun: true, Policy: pol}); err == nil {
		t.Fatal("expected container profile plan to be rejected")
	}
	// 4. Missing timestamps / future timestamps / >72h lifetime MUST be rejected!
	futurePlan := plan
	futurePlan.CreatedAt = now.Add(2 * time.Hour)
	futurePlan.ExpiresAt = now.Add(4 * time.Hour)
	futurePlan.PlanDigest, _ = futurePlan.ComputeDigest()
	if err := ValidatePlan(futurePlan, ApplyOptions{LocalHost: host, DryRun: true, Policy: pol}); err == nil {
		t.Fatal("expected future created_at plan to be rejected")
	}
	// 5. Strict JSON rejects unknown fields!
	unknownJSON := []byte(`{"schema":"lasa.remediation-plan/v1","evil_injected_field":true}`)
	var tmpPlan Plan
	if err := StrictDecodeJSON(unknownJSON, &tmpPlan); err == nil {
		t.Fatal("expected unknown JSON field to be rejected")
	}
	// 6. High-risk path (/etc/sudoers) rejected by TrustedOperationPolicy!
	sudoAct := validAct
	sudoAct.TargetResource = "/etc/sudoers"
	if err := ValidateTargetPathPolicy(TrustedOperationPolicy{AllowedRoot: "/"}, sudoAct); err == nil {
		t.Fatal("expected /etc/sudoers to be rejected by TrustedOperationPolicy")
	}
	// 7. Permission-adding mode transition (0644 -> 0666) rejected!
	addPermAct := validAct
	addPermAct.ExpectedBeforeMode = 0o644
	addPermAct.ProposedMode = 0o666
	if err := ValidateModeTransition(addPermAct); err == nil {
		t.Fatal("expected permission-adding mode transition to be rejected")
	}
	// 8. Stripping group read bit (0666 -> 0600) rejected to protect service daemons!
	stripGrpRead := validAct
	stripGrpRead.ExpectedBeforeMode = 0o666
	stripGrpRead.ProposedMode = 0o600
	if err := ValidateModeTransition(stripGrpRead); err == nil {
		t.Fatal("expected group-read-stripping mode transition to be rejected")
	}
	// 9. Ancestor symlink rejected by openat2 (not just leaf symlink)!
	realSub := filepath.Join(sandbox, "realdir")
	if err := os.Mkdir(realSub, 0o755); err != nil {
		t.Fatal(err)
	}
	subFile := filepath.Join(realSub, "inside.conf")
	if err := os.WriteFile(subFile, []byte("x"), 0o666); err != nil {
		t.Fatal(err)
	}
	_ = unix.Chmod(subFile, 0o666)
	var subSt unix.Stat_t
	_ = unix.Lstat(subFile, &subSt)
	symParent := filepath.Join(sandbox, "linkdir")
	if err := os.Symlink(realSub, symParent); err != nil {
		t.Fatal(err)
	}
	ancSymAct := validAct
	ancSymAct.TargetResource = filepath.Join(symParent, "inside.conf")
	ancSymAct.ExpectedInode = subSt.Ino
	ancSymAct.ExpectedDevice = uint64(subSt.Dev)
	ancSymPlan := makePlan([]Action{ancSymAct})
	if _, err := ApplyPlan(ancSymPlan, ApplyOptions{LocalHost: host, DryRun: true, Policy: pol}); err == nil {
		t.Fatal("CRITICAL: ancestor symlink was NOT rejected by openat2!")
	}

	// 10. Extended POSIX ACL presence MUST refuse automated chmod (would clobber ACL_MASK)!
	aclFile := filepath.Join(sandbox, "acl.conf")
	if err := os.WriteFile(aclFile, []byte("acl"), 0o666); err != nil {
		t.Fatal(err)
	}
	_ = unix.Chmod(aclFile, 0o666)
	aclBytes := authz.EncodePOSIXACLXattr([]authz.ACLEntry{
		{Tag: authz.ACLUserObj, Perms: 6},
		{Tag: authz.ACLUser, ID: 1000, Perms: 6},
		{Tag: authz.ACLGroupObj, Perms: 6},
		{Tag: authz.ACLMask, Perms: 6},
		{Tag: authz.ACLOther, Perms: 6},
	})
	if unix.Setxattr(aclFile, "system.posix_acl_access", aclBytes, 0) == nil {
		var aclSt unix.Stat_t
		_ = unix.Lstat(aclFile, &aclSt)
		aclAct := validAct
		aclAct.ID = "REM-ACL-1"
		aclAct.TargetResource = aclFile
		aclAct.ExpectedInode = aclSt.Ino
		aclAct.ExpectedDevice = uint64(aclSt.Dev)
		aclAct.ExpectedBeforeMode = aclSt.Mode & 0o7777
		aclPlan := makePlan([]Action{aclAct})
		if _, err := ApplyPlan(aclPlan, ApplyOptions{LocalHost: host, DryRun: true, Policy: pol}); err == nil {
			t.Fatal("CRITICAL: target with extended POSIX ACL was NOT rejected before chmod!")
		}
	}

	// 11. World/group-accessible recovery directory MUST be rejected!
	badRecDir := filepath.Join(t.TempDir(), "world-rec")
	_ = os.MkdirAll(badRecDir, 0o755)
	_ = unix.Chmod(badRecDir, 0o755)
	if _, err := ApplyPlan(plan, ApplyOptions{
		LocalHost: host, ApprovedDigest: plan.PlanDigest, DryRun: false, RecoveryDir: badRecDir, Policy: pol,
	}); err == nil {
		t.Fatal("expected group/world-accessible recovery directory to be rejected")
	}

	// 12. Partial execution journal: Action 1 succeeds, Action 2 fails -> Action 1's record & journal preserved!
	badAct2 := validAct
	badAct2.ID = "REM-FAIL-2"
	badAct2.TargetResource = filepath.Join(sandbox, "missing.conf")
	badAct2.ExpectedInode = 99999999
	partialPlan := makePlan([]Action{validAct, badAct2})
	recs, err := ApplyPlan(partialPlan, ApplyOptions{
		LocalHost: host, ApprovedDigest: partialPlan.PlanDigest, DryRun: false, RecoveryDir: recoveryDir, Policy: pol,
	})
	if err == nil {
		t.Fatal("expected partial plan to fail on action 2")
	}
	if len(recs) != 2 || recs[0].State != "mutation_verified" || recs[1].State != "mutation_failed" {
		t.Fatalf("expected 2 preserved records (mutation_verified + mutation_failed), got %+v", recs)
	}
	if strings.Contains(filepath.Base(recs[0].RollbackBundle), validAct.ID) {
		t.Fatalf("rollback filename must NOT incorporate untrusted Action.ID: %s", recs[0].RollbackBundle)
	}

	// 13. Hardened rollback: intervening change rejected, normal rollback verified, replay rejected!
	if err := unix.Chmod(target, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := RollbackWithOptions(recs[0].RollbackBundle, RollbackOptions{
		LocalHost: host, RecoveryDir: recoveryDir, Policy: pol,
	}); err == nil {
		t.Fatal("expected rollback to refuse overwriting intervening admin mode change (0644 -> 0600)")
	}
	// Restore applied mode 0644 so normal rollback verifies cleanly.
	_ = unix.Chmod(target, 0o644)
	rbRec, err := RollbackWithOptions(recs[0].RollbackBundle, RollbackOptions{
		LocalHost: host, RecoveryDir: recoveryDir, Policy: pol,
	})
	if err != nil || rbRec.State != "rollback_verified" {
		t.Fatalf("rollback failed: %v %+v", err, rbRec)
	}
	_ = unix.Lstat(target, &st)
	if st.Mode&0o7777 != 0o666 {
		t.Fatalf("expected restored mode 0666, got %04o", st.Mode&0o7777)
	}
	// Replay of already-applied rollback bundle MUST be rejected!
	if _, err := RollbackWithOptions(recs[0].RollbackBundle, RollbackOptions{
		LocalHost: host, RecoveryDir: recoveryDir, Policy: pol,
	}); err == nil {
		t.Fatal("expected replayed rollback bundle to be rejected")
	}

	// 14. Fabricated rollback bundle with self-consistent SHA-256 but NO matching ExecutionJournal entry MUST be rejected!
	fakeBundle := RollbackBundle{
		Schema: "lasa.remediation-rollback/v1", JournalFile: "nonexistent-journal.json",
		PlanDigest: plan.PlanDigest, HostID: host.HostID, BootID: host.BootID, MountNamespace: host.MountNamespace,
		ActionID: "FAKE-1", ControlID: "LASA-FS-003", Operation: OpChmodFile, TargetPath: target,
		Inode: st.Ino, Device: uint64(st.Dev), UID: st.Uid, GID: st.Gid,
		OriginalMode: 0o666, AppliedMode: 0o644, State: "active", CreatedAt: now,
	}
	fakeBundle.BundleDigest, _ = fakeBundle.ComputeBundleDigest()
	stRec, err := storage.OpenState(recoveryDir)
	if err != nil {
		t.Fatal(err)
	}
	fakeBase, err := saveSecureRollbackBundleState(stRec, fakeBundle)
	_ = stRec.Close()
	if err != nil {
		t.Fatal(err)
	}
	fakePath := filepath.Join(recoveryDir, fakeBase)
	if _, err := RollbackWithOptions(fakePath, RollbackOptions{
		LocalHost: host, RecoveryDir: recoveryDir, Policy: pol,
	}); err == nil {
		t.Fatal("CRITICAL: fabricated unjournaled rollback bundle was NOT rejected!")
	}

	// 14b. Interrupted crash recovery: journal stopped at `mutation_intent`!
	// Case A: crash AFTER fchmod (disk at 0644) -> RollbackWithOptions recovers and restores 0666!
	crashTarget := filepath.Join(sandbox, "crash.conf")
	_ = os.WriteFile(crashTarget, []byte("c"), 0o644)
	_ = unix.Chmod(crashTarget, 0o644)
	var cst unix.Stat_t
	_ = unix.Lstat(crashTarget, &cst)
	stCrash, err := storage.OpenState(recoveryDir)
	if err != nil {
		t.Fatal(err)
	}
	crashJournalName := "journal-crash-after.json"
	crashBundle := RollbackBundle{
		Schema: "lasa.remediation-rollback/v1", JournalFile: crashJournalName,
		PlanDigest: plan.PlanDigest, HostID: host.HostID, BootID: host.BootID, MountNamespace: host.MountNamespace,
		ActionID: "CRASH-1", ControlID: "LASA-FS-002", Operation: OpChmodFile, TargetPath: crashTarget,
		Inode: cst.Ino, Device: uint64(cst.Dev), UID: cst.Uid, GID: cst.Gid,
		OriginalMode: 0o666, AppliedMode: 0o644, State: "active", CreatedAt: now,
	}
	crashBundle.BundleDigest, _ = crashBundle.ComputeBundleDigest()
	crashBase, err := saveSecureRollbackBundleState(stCrash, crashBundle)
	if err != nil {
		t.Fatal(err)
	}
	crashJournal := ExecutionJournal{
		Schema: "lasa.remediation-journal/v1", PlanDigest: plan.PlanDigest, HostID: host.HostID, BootID: host.BootID,
		StartedAt: now, UpdatedAt: now,
		Records: []ExecutionRecord{{
			ActionID: "CRASH-1", TargetResource: crashTarget, State: "mutation_intent",
			RollbackBundle: filepath.Join(recoveryDir, crashBase), BundleDigest: crashBundle.BundleDigest,
		}},
	}
	cjRaw, _ := json.Marshal(crashJournal)
	if err := stCrash.AtomicFile(crashJournalName, cjRaw); err != nil {
		t.Fatal(err)
	}
	_ = stCrash.Close()
	recCrash, err := RollbackWithOptions(filepath.Join(recoveryDir, crashBase), RollbackOptions{
		LocalHost: host, RecoveryDir: recoveryDir, Policy: pol,
	})
	if err != nil || recCrash.State != "rollback_verified" {
		t.Fatalf("interrupted crash-after-fchmod recovery failed: err=%v rec=%+v", err, recCrash)
	}
	_ = unix.Lstat(crashTarget, &cst)
	if cst.Mode&0o7777 != 0o666 {
		t.Fatalf("expected crash recovery to restore 0666, got %04o", cst.Mode&0o7777)
	}

	// Case B: crash BEFORE fchmod (disk still at original 0666) -> reports mutation_never_occurred!
	stCrashB, _ := storage.OpenState(recoveryDir)
	crashJournalBName := "journal-crash-before.json"
	crashBundleB := crashBundle
	crashBundleB.JournalFile = crashJournalBName
	crashBundleB.ActionID = "CRASH-2"
	crashBundleB.BundleDigest, _ = crashBundleB.ComputeBundleDigest()
	crashBaseB, _ := saveSecureRollbackBundleState(stCrashB, crashBundleB)
	crashJournalB := ExecutionJournal{
		Schema: "lasa.remediation-journal/v1", PlanDigest: plan.PlanDigest, HostID: host.HostID, BootID: host.BootID,
		StartedAt: now, UpdatedAt: now,
		Records: []ExecutionRecord{{
			ActionID: "CRASH-2", TargetResource: crashTarget, State: "mutation_intent",
			RollbackBundle: filepath.Join(recoveryDir, crashBaseB), BundleDigest: crashBundleB.BundleDigest,
		}},
	}
	cjRawB, _ := json.Marshal(crashJournalB)
	_ = stCrashB.AtomicFile(crashJournalBName, cjRawB)
	_ = stCrashB.Close()
	recCrashB, err := RollbackWithOptions(filepath.Join(recoveryDir, crashBaseB), RollbackOptions{
		LocalHost: host, RecoveryDir: recoveryDir, Policy: pol,
	})
	if err != nil || recCrashB.State != "mutation_never_occurred" {
		t.Fatalf("expected crash-before-fchmod to report mutation_never_occurred, got err=%v rec=%+v", err, recCrashB)
	}

	// 14c. Missing Device or missing HasExpectedOwner MUST be rejected by ValidatePlan!
	noDevAct := validAct
	noDevAct.ExpectedDevice = 0
	if err := ValidatePlan(makePlan([]Action{noDevAct}), ApplyOptions{LocalHost: host, DryRun: true, Policy: pol}); err == nil {
		t.Fatal("missing expected_device must be rejected")
	}
	noOwnerAct := validAct
	noOwnerAct.HasExpectedOwner = false
	if err := ValidatePlan(makePlan([]Action{noOwnerAct}), ApplyOptions{LocalHost: host, DryRun: true, Policy: pol}); err == nil {
		t.Fatal("missing has_expected_owner must be rejected")
	}

	// 15. Executable plan missing BootID or MountNamespace MUST be rejected!
	noBootPlan := plan
	noBootPlan.BootID = ""
	noBootPlan.PlanDigest, _ = noBootPlan.ComputeDigest()
	if err := ValidatePlan(noBootPlan, ApplyOptions{LocalHost: host, DryRun: true, Policy: pol}); err == nil {
		t.Fatal("executable plan missing boot_id must be rejected")
	}

	// 16. Narrow write-bit-only transition: removing read or execute bit (0755 -> 0750) MUST be rejected!
	stripExec := validAct
	stripExec.ExpectedBeforeMode = 0o755
	stripExec.ProposedMode = 0o750
	if err := ValidateModeTransition(stripExec); err == nil {
		t.Fatal("removing non-write (read/exec) bits must be rejected by narrow write-bit-only policy")
	}

	// 17. Scoped ResourceID verification: identical path in different namespaces must NOT cross-match!
	rid1 := domain.Hash("h-scope", "file", "mnt:[1]", "1:100", "/opt/app.conf")
	rid2 := domain.Hash("h-scope", "file", "mnt:[2]", "2:200", "/opt/app.conf")
	bSnap := &domain.Snapshot{
		ScanID: "s1", Profile: "deep", Completed: now.Add(-time.Minute), Host: domain.Host{ID: "h-scope"},
		ControlResults: []domain.ControlResult{{
			ID: "LASA-FS-004", Status: domain.ControlFail,
			ResourceOutcomes: []domain.ResourceOutcome{
				{ResourceID: rid1, ResourceName: "/opt/app.conf", Status: domain.ControlFail},
				{ResourceID: rid2, ResourceName: "/opt/app.conf", Status: domain.ControlFail},
			},
		}},
	}
	// Only rid2 passed; rid1 (our target) is still FAIL -> Verify MUST NOT claim VerifyPartiallyFixed!
	aSnap := &domain.Snapshot{
		ScanID: "s2", Profile: "deep", Completed: now, Host: domain.Host{ID: "h-scope"},
		ControlResults: []domain.ControlResult{{
			ID: "LASA-FS-004", Status: domain.ControlFail,
			ResourceOutcomes: []domain.ResourceOutcome{
				{ResourceID: rid1, ResourceName: "/opt/app.conf", Status: domain.ControlFail},
				{ResourceID: rid2, ResourceName: "/opt/app.conf", Status: domain.ControlPass},
			},
		}},
	}
	vr := Verify(bSnap, aSnap, Action{ID: "A1", ControlID: "LASA-FS-004", TargetResource: "/opt/app.conf", TargetResourceID: rid1})
	if vr.Status != VerifyStillFailing {
		t.Fatalf("unrelated peer with same textual path in another namespace must NOT mark rid1 partially fixed, got %+v", vr)
	}

	// 18. Aggregate PASS while target resource is MISSING in after.ResourceOutcomes -> MUST return VerifyUnknownLostVisibility (NEVER VerifyFixed)!
	aggPassMissingTarget := &domain.Snapshot{
		ScanID: "s3", Profile: "deep", Completed: now, Host: domain.Host{ID: "h-scope"},
		ControlResults: []domain.ControlResult{{
			ID: "LASA-FS-004", Status: domain.ControlPass,
			ResourceOutcomes: []domain.ResourceOutcome{
				{ResourceID: rid2, ResourceName: "/opt/other.conf", Status: domain.ControlPass}, // rid1 missing!
			},
		}},
	}
	vrMissing := Verify(bSnap, aggPassMissingTarget, Action{ID: "A1", ControlID: "LASA-FS-004", ResourceType: "file", TargetResource: "/opt/app.conf", TargetResourceID: rid1})
	if vrMissing.Status != VerifyUnknownLostVisibility {
		t.Fatalf("aggregate PASS with missing target rid1 MUST return VerifyUnknownLostVisibility, got %+v", vrMissing)
	}

	// 18b. Replaced resource at the same path (different ResourceID) -> MUST return VerifyResourceReplaced (NEVER VerifyFixed)!
	ridReplaced := domain.Hash("h-scope", "file", "mnt:[1]", "1:9999", "/opt/app.conf")
	aggPassReplaced := &domain.Snapshot{
		ScanID: "s3b", Profile: "deep", Completed: now, Host: domain.Host{ID: "h-scope"},
		ControlResults: []domain.ControlResult{{
			ID: "LASA-FS-004", Status: domain.ControlPass,
			ResourceOutcomes: []domain.ResourceOutcome{
				{ResourceID: ridReplaced, ResourceName: "/opt/app.conf", Status: domain.ControlPass},
			},
		}},
	}
	vrReplaced := Verify(bSnap, aggPassReplaced, Action{ID: "A1", ControlID: "LASA-FS-004", ResourceType: "file", TargetResource: "/opt/app.conf", TargetResourceID: rid1})
	if vrReplaced.Status != VerifyResourceReplaced {
		t.Fatalf("replaced file at same path MUST return VerifyResourceReplaced, got %+v", vrReplaced)
	}

	// 18c. File/dir action missing TargetResourceID MUST return VerifyUnknownLostVisibility even when aggregate turns PASS!
	vrNoID := Verify(bSnap, aggPassReplaced, Action{ID: "A1", ControlID: "LASA-FS-004", ResourceType: "file", TargetResource: "/opt/app.conf"})
	if vrNoID.Status != VerifyUnknownLostVisibility {
		t.Fatalf("file action missing TargetResourceID must return VerifyUnknownLostVisibility, got %+v", vrNoID)
	}

	// 19. Ambiguous multi-match / missing identity in applyResourceTransition -> MUST return OutcomeUnknownImpact!
	ambigSnap := &domain.Snapshot{
		Host: domain.Host{ID: "h-ambig"}, Completed: now,
		Files: []domain.File{
			{ID: "fa", Path: "/opt/dup.conf", MountNamespace: "mnt:[1]", Inode: 10, Device: 1, Mode: 0o100666, Kind: "service_config"},
			{ID: "fb", Path: "/opt/dup.conf", MountNamespace: "mnt:[2]", Inode: 20, Device: 2, Mode: 0o100666, Kind: "service_config"},
		},
	}
	ambigCF := SimulateCounterfactual(ambigSnap, Action{
		ID: "AMB", ControlID: "LASA-FS-002", Domain: "filesystem", TargetResource: "/opt/dup.conf",
		ResourceType: "file", Operation: OpChmodFile, ProposedMode: 0o644,
	})
	if ambigCF.Outcome != OutcomeUnknownImpact {
		t.Fatalf("ambiguous multi-namespace target match must yield OutcomeUnknownImpact, got %+v", ambigCF)
	}

	// 20. Narrow production path allowlist rejects /var/log and unsupported resource_category!
	varLogAct := validAct
	varLogAct.TargetResource = "/var/log/app.log"
	if err := ValidateTargetPathPolicy(TrustedOperationPolicy{AllowedRoot: "/"}, varLogAct); err == nil {
		t.Fatal("production policy must reject /var/log shared daemon paths")
	}
	badCatAct := validAct
	badCatAct.ResourceCategory = "arbitrary_file"
	if err := ValidateTargetPathPolicy(pol, badCatAct); err == nil {
		t.Fatal("policy must reject unsupported resource_category")
	}

	// 21. Interrupted mutation_intent with intervening admin change (0600) MUST refuse without overwriting!
	stCrashC, _ := storage.OpenState(recoveryDir)
	crashTargetC := filepath.Join(sandbox, "crash-admin.conf")
	_ = os.WriteFile(crashTargetC, []byte("c"), 0o600)
	_ = unix.Chmod(crashTargetC, 0o600)
	var cstC unix.Stat_t
	_ = unix.Lstat(crashTargetC, &cstC)
	crashJournalCName := "journal-crash-admin.json"
	crashBundleC := RollbackBundle{
		Schema: "lasa.remediation-rollback/v1", JournalFile: crashJournalCName,
		PlanDigest: plan.PlanDigest, HostID: host.HostID, BootID: host.BootID, MountNamespace: host.MountNamespace,
		ActionID: "CRASH-ADMIN", ControlID: "LASA-FS-002", ResourceCategory: "sensitive_file", Operation: OpChmodFile, TargetPath: crashTargetC,
		Inode: cstC.Ino, Device: uint64(cstC.Dev), UID: cstC.Uid, GID: cstC.Gid,
		OriginalMode: 0o666, AppliedMode: 0o644, State: "active", CreatedAt: now,
	}
	crashBundleC.BundleDigest, _ = crashBundleC.ComputeBundleDigest()
	crashBaseC, _ := saveSecureRollbackBundleState(stCrashC, crashBundleC)
	crashJournalC := ExecutionJournal{
		Schema: "lasa.remediation-journal/v1", PlanDigest: plan.PlanDigest, HostID: host.HostID, BootID: host.BootID,
		StartedAt: now, UpdatedAt: now,
		Records: []ExecutionRecord{{
			ActionID: "CRASH-ADMIN", Operation: OpChmodFile, TargetResource: crashTargetC, State: "mutation_intent",
			RollbackBundle: filepath.Join(recoveryDir, crashBaseC), BundleDigest: crashBundleC.BundleDigest,
		}},
	}
	cjRawC, _ := json.Marshal(crashJournalC)
	_ = stCrashC.AtomicFile(crashJournalCName, cjRawC)
	_ = stCrashC.Close()
	if _, err := RollbackWithOptions(filepath.Join(recoveryDir, crashBaseC), RollbackOptions{
		LocalHost: host, RecoveryDir: recoveryDir, Policy: pol,
	}); err == nil || !strings.Contains(err.Error(), "intervening_admin_change") {
		t.Fatalf("expected intervening_admin_change refusal on admin-edited file, got %v", err)
	}
	_ = unix.Lstat(crashTargetC, &cstC)
	if cstC.Mode&0o7777 != 0o600 {
		t.Fatalf("admin-edited mode 0600 was overwritten: %04o", cstC.Mode&0o7777)
	}

	// Verify durable journal for CRASH-1 was updated to rollback_verified via pinned descriptor!
	stCheck, _ := storage.OpenState(recoveryDir)
	jCheckRaw, err := stCheck.ReadFile(crashJournalName, 1<<20)
	_ = stCheck.Close()
	if err != nil {
		t.Fatalf("failed reading crash journal after rollback: %v", err)
	}
	var jCheck ExecutionJournal
	if err := StrictDecodeJSON(jCheckRaw, &jCheck); err != nil || len(jCheck.Records) != 1 || jCheck.Records[0].State != "rollback_verified" {
		t.Fatalf("expected durable journal updated to rollback_verified, got err=%v journal=%+v", err, jCheck)
	}

	// 22. Crash during rollback itself (`rollback_attempted` with disk already restored to 0666)
	// MUST reconcile cleanly to `rollback_verified` + `rolled_back` without failing as fabricated!
	stRbCrash, _ := storage.OpenState(recoveryDir)
	rbCrashTarget := filepath.Join(sandbox, "rb-crash.conf")
	_ = os.WriteFile(rbCrashTarget, []byte("r"), 0o666)
	_ = unix.Chmod(rbCrashTarget, 0o666)
	var rbcSt unix.Stat_t
	_ = unix.Lstat(rbCrashTarget, &rbcSt)
	rbCrashJournalName := "journal-rb-crash.json"
	rbCrashBundle := RollbackBundle{
		Schema: "lasa.remediation-rollback/v1", JournalFile: rbCrashJournalName,
		PlanDigest: plan.PlanDigest, HostID: host.HostID, BootID: host.BootID, MountNamespace: host.MountNamespace,
		ActionID: "CRASH-RB", ControlID: "LASA-FS-002", ResourceCategory: "sensitive_file", Operation: OpChmodFile, TargetPath: rbCrashTarget,
		Inode: rbcSt.Ino, Device: uint64(rbcSt.Dev), UID: rbcSt.Uid, GID: rbcSt.Gid,
		OriginalMode: 0o666, AppliedMode: 0o644, State: "active", CreatedAt: now,
	}
	rbCrashBundle.BundleDigest, _ = rbCrashBundle.ComputeBundleDigest()
	rbCrashBase, _ := saveSecureRollbackBundleState(stRbCrash, rbCrashBundle)
	rbCrashJournal := ExecutionJournal{
		Schema: "lasa.remediation-journal/v1", PlanDigest: plan.PlanDigest, HostID: host.HostID, BootID: host.BootID,
		StartedAt: now, UpdatedAt: now,
		Records: []ExecutionRecord{{
			ActionID: "CRASH-RB", Operation: OpChmodFile, TargetResource: rbCrashTarget, State: "rollback_attempted",
			RollbackBundle: filepath.Join(recoveryDir, rbCrashBase), BundleDigest: rbCrashBundle.BundleDigest,
		}},
	}
	rbcRaw, _ := json.Marshal(rbCrashJournal)
	_ = stRbCrash.AtomicFile(rbCrashJournalName, rbcRaw)
	_ = stRbCrash.Close()
	recRB, err := RollbackWithOptions(filepath.Join(recoveryDir, rbCrashBase), RollbackOptions{
		LocalHost: host, RecoveryDir: recoveryDir, Policy: pol,
	})
	if err != nil || recRB.State != "rollback_verified" || recRB.Status != "rolled_back" {
		t.Fatalf("expected crash during rollback_attempted to reconcile cleanly to rollback_verified, got err=%v rec=%+v", err, recRB)
	}
}
