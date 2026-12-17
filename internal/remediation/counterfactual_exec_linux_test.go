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

	"github.com/jasonachkar/lasa/internal/assessment"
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
			domain.Fact("f-root", "file.acl_present", "false", "/", "filesystem", domain.Observed, now),
			domain.Fact("f-root", "file.capability", "false", "/", "filesystem", domain.Observed, now),
			domain.Fact("f-opt", "file.metadata", "mode=0755", "/opt", "filesystem", domain.Observed, now),
			domain.Fact("f-opt", "file.acl_present", "false", "/opt", "filesystem", domain.Observed, now),
			domain.Fact("f-opt", "file.capability", "false", "/opt", "filesystem", domain.Observed, now),
			domain.Fact(hostID, "fs.writable_sensitive_count", "10", "scoped roots", "filesystem", domain.Observed, now),
		},
		Coverage: []domain.Coverage{
			{Collector: "filesystem", Complete: true},
		},
	}
	for i := 0; i < 10; i++ {
		p := fmt.Sprintf("/opt/service-%d.conf", i)
		id := fmt.Sprintf("f-svc-%d", i)
		snap.Files = append(snap.Files, domain.File{
			ID: id, Path: p, Inode: uint64(2000 + i), Device: 1,
			Mode: 0o100666, UID: 0, GID: 0, Kind: "service_config", ACL: domain.NotObserved,
		})
		snap.Observations = append(snap.Observations,
			domain.Fact(id, "file.metadata", "mode=0666", p, "filesystem", domain.Observed, now),
			domain.Fact(id, "file.acl_present", "false", p, "filesystem", domain.Observed, now),
			domain.Fact(id, "file.capability", "false", p, "filesystem", domain.Observed, now),
		)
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
	statBinding := func(p string) (unix.Stat_t, int64, uint64) {
		t.Helper()
		fd, err := unix.Open(p, unix.O_PATH|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
		if err != nil {
			t.Fatalf("open %s: %v", p, err)
		}
		defer func() { _ = unix.Close(fd) }()
		var s unix.Stat_t
		if err := unix.Fstat(fd, &s); err != nil {
			t.Fatalf("fstat %s: %v", p, err)
		}
		var sfs unix.Statfs_t
		if err := unix.Fstatfs(fd, &sfs); err != nil {
			t.Fatalf("fstatfs %s: %v", p, err)
		}
		mid, err := readFDInfoMountID(fd)
		if err != nil {
			t.Fatalf("readFDInfoMountID %s: %v", p, err)
		}
		return s, int64(sfs.Type), mid
	}
	st, targetFSMagic, targetMountID := statBinding(target)

	host := testHostBinding()
	now := time.Now().UTC()
	pol := TrustedOperationPolicy{AllowedRoot: sandbox, AllowTestSandbox: true}

	makePlan := func(actions []Action) Plan {
		p := Plan{
			Schema:              PlanSchemaVersion,
			HostID:              host.HostID,
			BootID:              host.BootID,
			MountNamespace:      host.MountNamespace,
			UserNamespace:       host.UserNamespace,
			PIDNamespace:        host.PIDNamespace,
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
		TargetNamespace:    host.MountNamespace,
		ResourceType:       "file",
		ResourceCategory:   "sensitive_file",
		Operation:          OpChmodFile,
		Executable:         true,
		RecommendationOnly: false,
		RiskTier:           "low",
		Platform:           "linux",
		Reversible:         true,
		HasExpectedInode:   true,
		ExpectedInode:      st.Ino,
		HasExpectedDevice:  true,
		ExpectedDevice:     uint64(st.Dev),
		HasExpectedUID:     true,
		ExpectedUID:        st.Uid,
		HasExpectedGID:     true,
		ExpectedGID:        st.Gid,
		HasExpectedMode:    true,
		ExpectedBeforeMode: 0o666,
		HasExpectedFSType:  true,
		ExpectedFSType:     targetFSMagic,
		HasExpectedMountID: true,
		ExpectedMountID:    targetMountID,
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
		aclSt, aclFS, aclMid := statBinding(aclFile)
		aclAct := validAct
		aclAct.ID = "REM-ACL-1"
		aclAct.TargetResource = aclFile
		aclAct.ExpectedInode = aclSt.Ino
		aclAct.ExpectedDevice = uint64(aclSt.Dev)
		aclAct.ExpectedFSType = aclFS
		aclAct.ExpectedMountID = aclMid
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
		PlanDigest: plan.PlanDigest, HostID: host.HostID, BootID: host.BootID,
		MountNamespace: host.MountNamespace, UserNamespace: host.UserNamespace, PIDNamespace: host.PIDNamespace,
		ActionID: "FAKE-1", ControlID: "LASA-FS-003", Operation: OpChmodFile, TargetPath: target,
		Inode: st.Ino, Device: uint64(st.Dev), FSMagic: targetFSMagic, MountID: targetMountID, UID: st.Uid, GID: st.Gid,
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
	cst, cFS, cMid := statBinding(crashTarget)
	stCrash, err := storage.OpenState(recoveryDir)
	if err != nil {
		t.Fatal(err)
	}
	crashJournalName := "journal-crash-after.json"
	crashBundle := RollbackBundle{
		Schema: "lasa.remediation-rollback/v1", JournalFile: crashJournalName,
		PlanDigest: plan.PlanDigest, HostID: host.HostID, BootID: host.BootID,
		MountNamespace: host.MountNamespace, UserNamespace: host.UserNamespace, PIDNamespace: host.PIDNamespace,
		ActionID: "CRASH-1", ControlID: "LASA-FS-002", Operation: OpChmodFile, TargetPath: crashTarget,
		Inode: cst.Ino, Device: uint64(cst.Dev), FSMagic: cFS, MountID: cMid, UID: cst.Uid, GID: cst.Gid,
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

	// 14c. Missing any explicit availability binding MUST be rejected by ValidatePlan!
	for name, mutate := range map[string]func(*Action){
		"missing_device":   func(a *Action) { a.HasExpectedDevice = false },
		"zero_device":      func(a *Action) { a.ExpectedDevice = 0 },
		"missing_inode":    func(a *Action) { a.HasExpectedInode = false },
		"missing_uid":      func(a *Action) { a.HasExpectedUID = false },
		"missing_gid":      func(a *Action) { a.HasExpectedGID = false },
		"missing_mode":     func(a *Action) { a.HasExpectedMode = false },
		"missing_fs_type":  func(a *Action) { a.HasExpectedFSType = false },
		"missing_mount_id": func(a *Action) { a.HasExpectedMountID = false },
		"wrong_target_ns":  func(a *Action) { a.TargetNamespace = "mnt:[999999]" },
	} {
		actCopy := validAct
		mutate(&actCopy)
		if err := ValidatePlan(makePlan([]Action{actCopy}), ApplyOptions{LocalHost: host, DryRun: true, Policy: pol}); err == nil {
			t.Fatalf("expected ValidatePlan to reject %s", name)
		}
	}
	// Wrong FSType or MountID MUST be rejected on live descriptor verification!
	wrongFSAct := validAct
	wrongFSAct.ExpectedFSType = 0x58465342 // XFS mismatch unless sandbox is XFS
	if wrongFSAct.ExpectedFSType == targetFSMagic {
		wrongFSAct.ExpectedFSType = 0xef53
	}
	if _, err := ApplyPlan(makePlan([]Action{wrongFSAct}), ApplyOptions{LocalHost: host, DryRun: true, Policy: pol}); err == nil {
		t.Fatal("mismatched ExpectedFSType must be rejected")
	}
	wrongMountAct := validAct
	wrongMountAct.ExpectedMountID = targetMountID + 9999
	if _, err := ApplyPlan(makePlan([]Action{wrongMountAct}), ApplyOptions{LocalHost: host, DryRun: true, Policy: pol}); err == nil {
		t.Fatal("mismatched ExpectedMountID must be rejected")
	}

	// 15. Executable plan missing BootID, MountNamespace, UserNamespace, or PIDNamespace MUST be rejected!
	for name, mutate := range map[string]func(*Plan){
		"missing_boot_id": func(p *Plan) { p.BootID = "" },
		"missing_mnt_ns":  func(p *Plan) { p.MountNamespace = "" },
		"missing_user_ns": func(p *Plan) { p.UserNamespace = "" },
		"missing_pid_ns":  func(p *Plan) { p.PIDNamespace = "" },
		"wrong_user_ns":   func(p *Plan) { p.UserNamespace = "user:[111]" },
		"wrong_pid_ns":    func(p *Plan) { p.PIDNamespace = "pid:[222]" },
	} {
		pCopy := plan
		mutate(&pCopy)
		pCopy.PlanDigest, _ = pCopy.ComputeDigest()
		if err := ValidatePlan(pCopy, ApplyOptions{LocalHost: host, DryRun: true, Policy: pol}); err == nil {
			t.Fatalf("executable plan %s must be rejected", name)
		}
	}

	// 15b. Simulate() MUST keep action recommendation_only when collector lacks FSType/MountID/namespaces (never fabricate)!
	incompleteSnap := &domain.Snapshot{
		Host: domain.Host{ID: host.HostID, BootID: host.BootID, MountNamespace: host.MountNamespace}, // missing UserNamespace/PIDNamespace
		Files: []domain.File{{
			ID: "f-inc", Path: "/usr/local/bin", Kind: "directory",
			Inode: 10, Device: 1, Mode: 0o040777, UID: 0, GID: 0,
			MountNamespace: host.MountNamespace, ACL: domain.NotObserved,
			// FSType and MountID omitted!
		}},
		Observations: []domain.Observation{
			domain.Fact("f-inc", "file.metadata", "mode=040777 uid=0 gid=0 inode=10 device=1", "/usr/local/bin", "filesystem", domain.Observed, now),
			domain.Fact("f-inc", "file.acl_present", "false", "/usr/local/bin", "filesystem", domain.Observed, now),
			domain.Fact("f-inc", "file.capability", "false", "/usr/local/bin", "filesystem", domain.Observed, now),
		},
		Coverage: []domain.Coverage{{Collector: "filesystem", Complete: true}},
	}
	incPlan := Simulate(incompleteSnap)
	for _, a := range incPlan.Actions {
		if a.Executable {
			t.Fatalf("Simulate must NEVER fabricate missing namespace/fs_type/mount_id binding to mark action executable: %+v", a)
		}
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
	cstC, cFSC, cMidC := statBinding(crashTargetC)
	crashJournalCName := "journal-crash-admin.json"
	crashBundleC := RollbackBundle{
		Schema: "lasa.remediation-rollback/v1", JournalFile: crashJournalCName,
		PlanDigest: plan.PlanDigest, HostID: host.HostID, BootID: host.BootID,
		MountNamespace: host.MountNamespace, UserNamespace: host.UserNamespace, PIDNamespace: host.PIDNamespace,
		ActionID: "CRASH-ADMIN", ControlID: "LASA-FS-002", ResourceCategory: "sensitive_file", Operation: OpChmodFile, TargetPath: crashTargetC,
		Inode: cstC.Ino, Device: uint64(cstC.Dev), FSMagic: cFSC, MountID: cMidC, UID: cstC.Uid, GID: cstC.Gid,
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
	rbcSt, rbcFS, rbcMid := statBinding(rbCrashTarget)
	rbCrashJournalName := "journal-rb-crash.json"
	rbCrashBundle := RollbackBundle{
		Schema: "lasa.remediation-rollback/v1", JournalFile: rbCrashJournalName,
		PlanDigest: plan.PlanDigest, HostID: host.HostID, BootID: host.BootID,
		MountNamespace: host.MountNamespace, UserNamespace: host.UserNamespace, PIDNamespace: host.PIDNamespace,
		ActionID: "CRASH-RB", ControlID: "LASA-FS-002", ResourceCategory: "sensitive_file", Operation: OpChmodFile, TargetPath: rbCrashTarget,
		Inode: rbcSt.Ino, Device: uint64(rbcSt.Dev), FSMagic: rbcFS, MountID: rbcMid, UID: rbcSt.Uid, GID: rbcSt.Gid,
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

	// 23. Deterministic failure-injection tests for interruptions between EVERY rollback finalization write!
	// 23a. Interrupt AFTER fchmod restored 0666, BEFORE bundle persistence write -> retry reconciles & blocks replay.
	fiTargetA := filepath.Join(sandbox, "fi-a.conf")
	_ = os.WriteFile(fiTargetA, []byte("a"), 0o666)
	_ = unix.Chmod(fiTargetA, 0o666)
	fiStA, fiFSA, fiMidA := statBinding(fiTargetA)
	fiActA := validAct
	fiActA.ID = "REM-FI-A"
	fiActA.TargetResource = fiTargetA
	fiActA.ExpectedInode = fiStA.Ino
	fiActA.ExpectedDevice = uint64(fiStA.Dev)
	fiActA.ExpectedFSType = fiFSA
	fiActA.ExpectedMountID = fiMidA
	fiPlanA := makePlan([]Action{fiActA})
	fiRecsA, err := ApplyPlan(fiPlanA, ApplyOptions{
		LocalHost: host, ApprovedDigest: fiPlanA.PlanDigest, DryRun: false, RecoveryDir: recoveryDir, Policy: pol,
	})
	if err != nil || len(fiRecsA) != 1 {
		t.Fatalf("apply fi-a failed: %v %+v", err, fiRecsA)
	}
	testHookBeforePersistBundle = func() error { return fmt.Errorf("injected crash before bundle persist") }
	_, err = RollbackWithOptions(fiRecsA[0].RollbackBundle, RollbackOptions{LocalHost: host, RecoveryDir: recoveryDir, Policy: pol})
	testHookBeforePersistBundle = nil
	if err == nil || !strings.Contains(err.Error(), "injected crash before bundle persist") {
		t.Fatalf("expected injected bundle persist failure, got %v", err)
	}
	// Retry reconciles cleanly without failing!
	recFIA, err := RollbackWithOptions(fiRecsA[0].RollbackBundle, RollbackOptions{LocalHost: host, RecoveryDir: recoveryDir, Policy: pol})
	if err != nil || recFIA.State != "rollback_verified" || recFIA.Status != "rolled_back" {
		t.Fatalf("expected retry after pre-bundle crash to reconcile cleanly, got err=%v rec=%+v", err, recFIA)
	}
	// Replay MUST now be strictly rejected!
	if _, err := RollbackWithOptions(fiRecsA[0].RollbackBundle, RollbackOptions{LocalHost: host, RecoveryDir: recoveryDir, Policy: pol}); err == nil || !strings.Contains(err.Error(), "replay rejected") {
		t.Fatalf("expected replay rejection after reconciled fi-a rollback, got %v", err)
	}

	// 23b. Interrupt AFTER bundle persisted as `rolled_back`, BEFORE final journal persistence (`rollback_verified`)!
	fiTargetB := filepath.Join(sandbox, "fi-b.conf")
	_ = os.WriteFile(fiTargetB, []byte("b"), 0o666)
	_ = unix.Chmod(fiTargetB, 0o666)
	fiStB, fiFSB, fiMidB := statBinding(fiTargetB)
	fiActB := validAct
	fiActB.ID = "REM-FI-B"
	fiActB.TargetResource = fiTargetB
	fiActB.ExpectedInode = fiStB.Ino
	fiActB.ExpectedDevice = uint64(fiStB.Dev)
	fiActB.ExpectedFSType = fiFSB
	fiActB.ExpectedMountID = fiMidB
	fiPlanB := makePlan([]Action{fiActB})
	fiRecsB, err := ApplyPlan(fiPlanB, ApplyOptions{
		LocalHost: host, ApprovedDigest: fiPlanB.PlanDigest, DryRun: false, RecoveryDir: recoveryDir, Policy: pol,
	})
	if err != nil || len(fiRecsB) != 1 {
		t.Fatalf("apply fi-b failed: %v %+v", err, fiRecsB)
	}
	testHookBeforePersistJournalFinal = func() error { return fmt.Errorf("injected crash before journal final persist") }
	_, err = RollbackWithOptions(fiRecsB[0].RollbackBundle, RollbackOptions{LocalHost: host, RecoveryDir: recoveryDir, Policy: pol})
	testHookBeforePersistJournalFinal = nil
	if err == nil || !strings.Contains(err.Error(), "injected crash before journal final persist") {
		t.Fatalf("expected injected journal final persist failure, got %v", err)
	}
	// At this point bundle is ALREADY `rolled_back` on disk while journal is STILL `rollback_attempted`!
	// Retry MUST reconcile idempotently without falsely rejecting as replay and without repeating mutation!
	recFIB, err := RollbackWithOptions(fiRecsB[0].RollbackBundle, RollbackOptions{LocalHost: host, RecoveryDir: recoveryDir, Policy: pol})
	if err != nil || recFIB.State != "rollback_verified" || recFIB.Status != "rolled_back" {
		t.Fatalf("expected retry after bundle-before-journal crash to reconcile journal cleanly, got err=%v rec=%+v", err, recFIB)
	}
	// Subsequent replay MUST now be strictly rejected!
	if _, err := RollbackWithOptions(fiRecsB[0].RollbackBundle, RollbackOptions{LocalHost: host, RecoveryDir: recoveryDir, Policy: pol}); err == nil || !strings.Contains(err.Error(), "replay rejected") {
		t.Fatalf("expected replay rejection after reconciled fi-b rollback, got %v", err)
	}

	// 23c. Same interrupted finalization (bundle=rolled_back, journal=rollback_attempted), EXCEPT admin changed mode to 0600 -> MUST refuse without touching disk!
	fiTargetC := filepath.Join(sandbox, "fi-c.conf")
	_ = os.WriteFile(fiTargetC, []byte("c"), 0o666)
	_ = unix.Chmod(fiTargetC, 0o666)
	fiStC, fiFSC, fiMidC := statBinding(fiTargetC)
	fiActC := validAct
	fiActC.ID = "REM-FI-C"
	fiActC.TargetResource = fiTargetC
	fiActC.ExpectedInode = fiStC.Ino
	fiActC.ExpectedDevice = uint64(fiStC.Dev)
	fiActC.ExpectedFSType = fiFSC
	fiActC.ExpectedMountID = fiMidC
	fiPlanC := makePlan([]Action{fiActC})
	fiRecsC, err := ApplyPlan(fiPlanC, ApplyOptions{
		LocalHost: host, ApprovedDigest: fiPlanC.PlanDigest, DryRun: false, RecoveryDir: recoveryDir, Policy: pol,
	})
	if err != nil {
		t.Fatalf("apply fi-c failed: %v", err)
	}
	testHookBeforePersistJournalFinal = func() error { return fmt.Errorf("injected crash before journal final persist") }
	_, _ = RollbackWithOptions(fiRecsC[0].RollbackBundle, RollbackOptions{LocalHost: host, RecoveryDir: recoveryDir, Policy: pol})
	testHookBeforePersistJournalFinal = nil
	_ = unix.Chmod(fiTargetC, 0o600)
	if _, err := RollbackWithOptions(fiRecsC[0].RollbackBundle, RollbackOptions{LocalHost: host, RecoveryDir: recoveryDir, Policy: pol}); err == nil || !strings.Contains(err.Error(), "intervening_admin_change") {
		t.Fatalf("expected intervening_admin_change refusal during interrupted finalization, got %v", err)
	}
	_ = unix.Lstat(fiTargetC, &fiStC)
	if fiStC.Mode&0o7777 != 0o600 {
		t.Fatalf("intervening admin mode 0600 was overwritten during interrupted finalization: %04o", fiStC.Mode&0o7777)
	}

	// 23d. Rollback bundle with wrong UserNamespace or PIDNamespace MUST be rejected!
	badNS := *host
	badNS.UserNamespace = "user:[99999]"
	if _, err := RollbackWithOptions(fiRecsC[0].RollbackBundle, RollbackOptions{LocalHost: &badNS, RecoveryDir: recoveryDir, Policy: pol}); err == nil || !strings.Contains(err.Error(), "user namespace") {
		t.Fatalf("expected rollback to reject user namespace mismatch, got %v", err)
	}
	badPID := *host
	badPID.PIDNamespace = "pid:[99999]"
	if _, err := RollbackWithOptions(fiRecsC[0].RollbackBundle, RollbackOptions{LocalHost: &badPID, RecoveryDir: recoveryDir, Policy: pol}); err == nil || !strings.Contains(err.Error(), "pid namespace") {
		t.Fatalf("expected rollback to reject pid namespace mismatch, got %v", err)
	}
}

func TestVerifyPlanIdentityChronologyScopeAndProvenance(t *testing.T) {
	tBefore := time.Date(2026, 6, 1, 10, 0, 0, 0, time.UTC)
	tPlan := tBefore.Add(1 * time.Minute)
	tExec := tBefore.Add(3 * time.Minute)
	tAfter := tBefore.Add(5 * time.Minute)
	tNow := tBefore.Add(10 * time.Minute)
	hostID := "host-plan-verify"
	rid := domain.Hash(hostID, "file", "mnt:[10]", "7:1234", "/usr/local/bin")
	policyFP := assessment.ComputePolicyFingerprint("server", "server", nil, nil, tBefore)
	altPolicyFP := assessment.ComputePolicyFingerprint("server", "server", &assessment.PolicyFile{
		APIVersion: "lasa.baseline/v1", Name: "server", Extends: "server",
		Require: []string{"LASA-KRN-021"},
	}, nil, tBefore)
	excPolicyFP := assessment.ComputePolicyFingerprint("server", "server", &assessment.PolicyFile{
		APIVersion: "lasa.baseline/v1", Name: "server", Extends: "server",
		Exclude: []assessment.ExcludedEntry{{ID: "LASA-SSH-001", Reason: "approved exception", Expires: "2027-01-01"}},
	}, nil, tBefore)

	fileID := "f-usr-local-bin"
	metaVal := func(mode uint32) string {
		return fmt.Sprintf("mode=%04o uid=0 gid=0 inode=1234 device=7", mode)
	}
	dirFile := func(mode uint32) domain.File {
		return domain.File{
			ID: fileID, Path: "/usr/local/bin", Inode: 1234, Device: 7,
			Mode: 0o040000 | mode, UID: 0, GID: 0, Kind: "directory",
			ACL: domain.NotObserved, MountNamespace: "mnt:[10]", FSType: 0xef53, MountID: 55,
		}
	}
	baseBefore := func() *domain.Snapshot {
		f := dirFile(0o777)
		return &domain.Snapshot{
			ScanID: "scan-orig-01", Profile: "deep", Completed: tBefore,
			Host: domain.Host{
				ID: hostID, BootID: "boot-1", OS: "linux", Scope: "Host Linux scan",
				MountNamespace: "mnt:[10]", UserNamespace: "user:[20]", PIDNamespace: "pid:[30]",
			},
			Platform: &domain.PlatformInfo{Environment: "native", DistroID: "ubuntu"},
			Coverage: []domain.Coverage{{Collector: "filesystem", Complete: true}},
			Files:    []domain.File{f},
			Observations: []domain.Observation{
				domain.Fact(fileID, "file.metadata", metaVal(0o777), "/usr/local/bin", "filesystem", domain.Observed, tBefore),
				domain.Fact(fileID, "file.acl_present", "false", "/usr/local/bin", "filesystem", domain.Observed, tBefore),
				domain.Fact(fileID, "file.capability", "false", "/usr/local/bin", "filesystem", domain.Observed, tBefore),
			},
			Assessment: &domain.BaselineAssessment{
				Baseline: "server", PolicyFingerprint: policyFP, PolicyFingerprintVersion: assessment.PolicyFingerprintVersion,
			},
			ControlResults: []domain.ControlResult{{
				ID: "LASA-FS-004", Status: domain.ControlFail,
				ResourceOutcomes: []domain.ResourceOutcome{
					{ResourceID: rid, ResourceType: "directory", ResourceName: "/usr/local/bin", Status: domain.ControlFail},
				},
			}},
		}
	}
	baseAfter := func() *domain.Snapshot {
		f := dirFile(0o755)
		return &domain.Snapshot{
			ScanID: "scan-after-02", Profile: "deep", Completed: tAfter,
			Host: domain.Host{
				ID: hostID, BootID: "boot-1", OS: "linux", Scope: "Host Linux scan",
				MountNamespace: "mnt:[10]", UserNamespace: "user:[20]", PIDNamespace: "pid:[30]",
			},
			Platform: &domain.PlatformInfo{Environment: "native", DistroID: "ubuntu"},
			Coverage: []domain.Coverage{{Collector: "filesystem", Complete: true}},
			Files:    []domain.File{f},
			Observations: []domain.Observation{
				domain.Fact(fileID, "file.metadata", metaVal(0o755), "/usr/local/bin", "filesystem", domain.Observed, tAfter),
				domain.Fact(fileID, "file.acl_present", "false", "/usr/local/bin", "filesystem", domain.Observed, tAfter),
				domain.Fact(fileID, "file.capability", "false", "/usr/local/bin", "filesystem", domain.Observed, tAfter),
			},
			Assessment: &domain.BaselineAssessment{
				Baseline: "server", PolicyFingerprint: policyFP, PolicyFingerprintVersion: assessment.PolicyFingerprintVersion,
			},
			ControlResults: []domain.ControlResult{{
				ID: "LASA-FS-004", Status: domain.ControlPass,
				ResourceOutcomes: []domain.ResourceOutcome{
					{ResourceID: rid, ResourceType: "directory", ResourceName: "/usr/local/bin", Status: domain.ControlPass},
				},
			}},
		}
	}
	basePlan := func() Plan {
		b := baseBefore()
		dig, _ := ComputeSnapshotEvidenceDigest(b)
		p := Plan{
			Schema: PlanSchemaVersion, HostID: hostID, BootID: "boot-1", Platform: "linux",
			MountNamespace: "mnt:[10]", UserNamespace: "user:[20]", PIDNamespace: "pid:[30]",
			Profile: "deep", CollectionScope: "Host Linux scan",
			Baseline: "server", PolicyFingerprint: policyFP, PolicyFingerprintVersion: assessment.PolicyFingerprintVersion,
			SnapshotScanID: "scan-orig-01", SnapshotEvidenceDigest: dig, SnapshotCompletedAt: tBefore,
			CreatedAt: tPlan, ExpiresAt: tPlan.Add(24 * time.Hour),
			Actions: []Action{{
				ID: "REM-DIR-1", ControlID: "LASA-FS-004", Domain: "filesystem",
				TargetResource: "/usr/local/bin", TargetResourceID: rid, TargetNamespace: "mnt:[10]",
				ResourceType: "directory", Operation: OpChmodDir, ResourceCategory: "search_dir",
				HasExpectedDevice: true, ExpectedDevice: 7,
				HasExpectedInode: true, ExpectedInode: 1234,
				HasExpectedMountID: true, ExpectedMountID: 55,
				HasExpectedFSType: true, ExpectedFSType: 0xef53,
				HasExpectedUID: true, ExpectedUID: 0,
				HasExpectedGID: true, ExpectedGID: 0,
				HasExpectedMode: true, ExpectedBeforeMode: 0o777,
				ProposedMode: 0o755,
				Platform:     "linux",
			}},
		}
		p.PlanDigest, _ = p.ComputeDigest()
		return p
	}
	verifyOpts := VerifyOptions{Now: func() time.Time { return tNow }}

	// 1. Valid plan + actual filesystem records -> exact planned postcondition (NOT status-only VerifyFixed).
	resOK, err := VerifyPlanWithOptions(baseBefore(), baseAfter(), basePlan(), verifyOpts)
	if err != nil || len(resOK) != 1 {
		t.Fatalf("unexpected VerifyPlan error: %v %+v", err, resOK)
	}
	if resOK[0].Status != VerifyExactPostcondition || resOK[0].VerificationMode != ModeExactPlannedPostcondition ||
		!resOK[0].ExactPostconditionMatch || resOK[0].ExecutionProvenance != ProvenanceUnprovenSnapshot ||
		resOK[0].PlanDigest == "" || !strings.Contains(resOK[0].Detail, "does not prove LASA executed") {
		t.Fatalf("unexpected valid VerifyPlan result: %+v", resOK[0])
	}

	// 1a. Aggregate PASS without filesystem records MUST NOT establish exact operation success!
	bNoFiles, aNoFiles := baseBefore(), baseAfter()
	bNoFiles.Files = nil
	bNoFiles.Observations = nil
	aNoFiles.Files = nil
	aNoFiles.Observations = nil
	gotNoFiles, _ := VerifyPlanWithOptions(bNoFiles, aNoFiles, basePlan(), verifyOpts)
	if len(gotNoFiles) != 1 || gotNoFiles[0].ExactPostconditionMatch || gotNoFiles[0].Status == VerifyExactPostcondition || gotNoFiles[0].Status == VerifyFixed {
		t.Fatalf("status-only fixtures without filesystem records must not establish exact success, got %+v", gotNoFiles)
	}

	// 1b. Expired execution plan (ExpiresAt in the past) MUST STILL verify historically!
	expiredPlan := basePlan()
	expiredPlan.ExpiresAt = tPlan.Add(30 * time.Second) // already expired before tNow
	expiredPlan.PlanDigest, _ = expiredPlan.ComputeDigest()
	resExp, err := VerifyPlanWithOptions(baseBefore(), baseAfter(), expiredPlan, verifyOpts)
	if err != nil || len(resExp) != 1 || resExp[0].Status != VerifyExactPostcondition {
		t.Fatalf("expired execution plan must still be valid for historical verification, got err=%v res=%+v", err, resExp)
	}

	// 1c. Expected 0755 but observed 0700 -> posture improved, NOT exact postcondition!
	a0700 := baseAfter()
	a0700.Files[0].Mode = 0o040700
	a0700.Observations[0] = domain.Fact(fileID, "file.metadata", metaVal(0o700), "/usr/local/bin", "filesystem", domain.Observed, tAfter)
	got0700, _ := VerifyPlanWithOptions(baseBefore(), a0700, basePlan(), verifyOpts)
	if len(got0700) != 1 || got0700[0].Status != VerifyPostureImproved || got0700[0].ExactPostconditionMatch {
		t.Fatalf("expected 0755 observed 0700 must be VerifyPostureImproved, got %+v", got0700)
	}

	// 2. Strict chronology, scope, policy fingerprint, and resource-identity negative cases -> VerifyIncomparable!
	incompCases := []struct {
		name   string
		mutate func(b, a *domain.Snapshot, p *Plan)
	}{
		{"missing_before_timestamp", func(b, _ *domain.Snapshot, _ *Plan) { b.Completed = time.Time{} }},
		{"missing_after_timestamp", func(_, a *domain.Snapshot, _ *Plan) { a.Completed = time.Time{} }},
		{"missing_plan_created_at", func(_, _ *domain.Snapshot, p *Plan) { p.CreatedAt = time.Time{} }},
		{"missing_plan_snapshot_completed_at", func(_, _ *domain.Snapshot, p *Plan) { p.SnapshotCompletedAt = time.Time{} }},
		{"identical_before_after_timestamps", func(b, a *domain.Snapshot, _ *Plan) { a.Completed = b.Completed }},
		{"reversed_chronology", func(b, a *domain.Snapshot, _ *Plan) { a.Completed = b.Completed.Add(-1 * time.Minute) }},
		{"future_dated_after_snapshot", func(_, a *domain.Snapshot, _ *Plan) { a.Completed = tNow.Add(30 * time.Minute) }},
		{"wrong_before_scan_id", func(b, _ *domain.Snapshot, _ *Plan) { b.ScanID = "scan-unrelated-99" }},
		{"missing_plan_snapshot_scan_id", func(_, _ *domain.Snapshot, p *Plan) { p.SnapshotScanID = "" }},
		{"same_after_and_before_scan_id", func(b, a *domain.Snapshot, _ *Plan) { a.ScanID = b.ScanID }},
		{"before_time_mismatch", func(b, _ *domain.Snapshot, _ *Plan) { b.Completed = tBefore.Add(-10 * time.Minute) }},
		{"after_predates_plan_creation", func(_, a *domain.Snapshot, _ *Plan) { a.Completed = tBefore.Add(10 * time.Second) }},
		{"missing_baseline_info", func(_, a *domain.Snapshot, _ *Plan) { a.Assessment = nil }},
		{"identical_baseline_different_policy_fp", func(_, a *domain.Snapshot, _ *Plan) { a.Assessment.PolicyFingerprint = altPolicyFP }},
		{"modified_policy_exceptions_fp", func(_, a *domain.Snapshot, _ *Plan) { a.Assessment.PolicyFingerprint = excPolicyFP }},
		{"profile_mismatch", func(_, a *domain.Snapshot, _ *Plan) { a.Profile = "standard" }},
		{"missing_collection_scope", func(b, _ *domain.Snapshot, _ *Plan) { b.Host.Scope = "" }},
		{"missing_mount_namespace", func(_, a *domain.Snapshot, _ *Plan) { a.Host.MountNamespace = "" }},
		{"missing_user_namespace", func(_, a *domain.Snapshot, _ *Plan) { a.Host.UserNamespace = "" }},
		{"missing_pid_namespace", func(_, a *domain.Snapshot, _ *Plan) { a.Host.PIDNamespace = "" }},
		{"before_boot_id_mismatch", func(b, _ *domain.Snapshot, _ *Plan) { b.Host.BootID = "boot-other" }},
		{"missing_after_boot_id", func(_, a *domain.Snapshot, _ *Plan) { a.Host.BootID = "" }},
		{"mount_ns_mismatch_same_boot", func(_, a *domain.Snapshot, _ *Plan) { a.Host.MountNamespace = "mnt:[99]" }},
		{"missing_device_flag", func(_, _ *domain.Snapshot, p *Plan) { p.Actions[0].HasExpectedDevice = false }},
		{"missing_inode_flag", func(_, _ *domain.Snapshot, p *Plan) { p.Actions[0].HasExpectedInode = false }},
		{"missing_mount_id_flag", func(_, _ *domain.Snapshot, p *Plan) { p.Actions[0].HasExpectedMountID = false }},
		{"missing_expected_before_mode", func(_, _ *domain.Snapshot, p *Plan) { p.Actions[0].HasExpectedMode = false }},
		{"missing_proposed_mode", func(_, _ *domain.Snapshot, p *Plan) { p.Actions[0].ProposedMode = 0 }},
		{"non_canonical_path", func(_, _ *domain.Snapshot, p *Plan) { p.Actions[0].TargetResource = "/usr/local/../local/bin" }},
		{"inconsistent_target_resource_id", func(_, _ *domain.Snapshot, p *Plan) { p.Actions[0].ExpectedInode = 999999 }},
	}
	for _, tc := range incompCases {
		b, a, p := baseBefore(), baseAfter(), basePlan()
		tc.mutate(b, a, &p)
		got, verr := VerifyPlanWithOptions(b, a, p, verifyOpts)
		if verr != nil || len(got) != 1 || got[0].Status != VerifyIncomparable {
			t.Fatalf("case %s: expected VerifyIncomparable, got err=%v res=%+v", tc.name, verr, got)
		}
	}

	// 3. Missing collector coverage -> VerifyUnknownLostVisibility!
	bNoCov, aNoCov := baseBefore(), baseAfter()
	aNoCov.Coverage = nil
	gotNoCov, _ := VerifyPlanWithOptions(bNoCov, aNoCov, basePlan(), verifyOpts)
	if len(gotNoCov) != 1 || gotNoCov[0].Status != VerifyUnknownLostVisibility {
		t.Fatalf("missing required collector coverage must yield VerifyUnknownLostVisibility, got %+v", gotNoCov)
	}

	// 4. Duplicate resource outcomes for target -> VerifyUnknownLostVisibility!
	aDup := baseAfter()
	aDup.ControlResults[0].ResourceOutcomes = append(aDup.ControlResults[0].ResourceOutcomes,
		domain.ResourceOutcome{ResourceID: rid, ResourceType: "directory", ResourceName: "/usr/local/bin", Status: domain.ControlPass},
	)
	gotDup, _ := VerifyPlanWithOptions(baseBefore(), aDup, basePlan(), verifyOpts)
	if len(gotDup) != 1 || gotDup[0].Status != VerifyUnknownLostVisibility || !strings.Contains(gotDup[0].Detail, "duplicate") {
		t.Fatalf("duplicate resource_outcomes must yield VerifyUnknownLostVisibility, got %+v", gotDup)
	}

	// 5. Replaced resource (different inode at same path) -> VerifyResourceReplaced!
	aRep := baseAfter()
	aRep.Files[0].Inode = 9999
	aRep.Observations[0] = domain.Fact(fileID, "file.metadata", "mode=0755 uid=0 gid=0 inode=9999 device=7", "/usr/local/bin", "filesystem", domain.Observed, tAfter)
	aRep.ControlResults[0].ResourceOutcomes = []domain.ResourceOutcome{
		{ResourceID: domain.Hash(hostID, "file", "mnt:[10]", "7:9999", "/usr/local/bin"), ResourceType: "directory", ResourceName: "/usr/local/bin", Status: domain.ControlPass},
	}
	gotRep, _ := VerifyPlanWithOptions(baseBefore(), aRep, basePlan(), verifyOpts)
	if len(gotRep) != 1 || gotRep[0].Status != VerifyResourceReplaced {
		t.Fatalf("replaced resource must yield VerifyResourceReplaced, got %+v", gotRep)
	}

	// 6. Legacy reports (missing PolicyFingerprint) -> ModeLegacyLimitedAssurance with explicit legacy_report_limitation!
	bLeg, aLeg, pLeg := baseBefore(), baseAfter(), basePlan()
	bLeg.Assessment.PolicyFingerprint = ""
	aLeg.Assessment.PolicyFingerprint = ""
	pLeg.PolicyFingerprint = ""
	pLeg.SnapshotEvidenceDigest = ""
	pLeg.PlanDigest, _ = pLeg.ComputeDigest()
	gotLeg, _ := VerifyPlanWithOptions(bLeg, aLeg, pLeg, verifyOpts)
	if len(gotLeg) != 1 || !gotLeg[0].ExactPostconditionMatch || gotLeg[0].VerificationMode != ModeLegacyLimitedAssurance || len(gotLeg[0].Limitations) == 0 {
		t.Fatalf("legacy report missing policy_fingerprint must classify as ModeLegacyLimitedAssurance, got %+v", gotLeg)
	}

	// 7. Post-reboot reassessment (different after BootID + new namespaces) -> ModePostRebootReassessment!
	aReboot := baseAfter()
	aReboot.Host.BootID = "boot-2-after-reboot"
	aReboot.Host.MountNamespace = "mnt:[500]"
	aReboot.Host.UserNamespace = "user:[501]"
	aReboot.Host.PIDNamespace = "pid:[502]"
	gotReboot, _ := VerifyPlanWithOptions(baseBefore(), aReboot, basePlan(), verifyOpts)
	if len(gotReboot) != 1 || !gotReboot[0].ExactPostconditionMatch || gotReboot[0].VerificationMode != ModePostRebootReassessment ||
		!strings.Contains(gotReboot[0].Detail, "post-reboot") {
		t.Fatalf("different after boot_id must classify as ModePostRebootReassessment, got %+v", gotReboot)
	}

	// 8. Execution-journal correlation tests (missing, mismatched, bad chronology, valid)!
	tmpDir := t.TempDir()
	// 8a. Missing execution journal -> VerifyIncomparable!
	gotMissJ, _ := VerifyPlanWithOptions(baseBefore(), baseAfter(), basePlan(), VerifyOptions{
		JournalPath: filepath.Join(tmpDir, "missing-journal.json"),
		Now:         func() time.Time { return tNow },
	})
	if len(gotMissJ) != 1 || gotMissJ[0].Status != VerifyIncomparable {
		t.Fatalf("missing execution journal must yield VerifyIncomparable, got %+v", gotMissJ)
	}

	writeJournal := func(name string, j ExecutionJournal) string {
		raw, err := json.MarshalIndent(j, "", "  ")
		if err != nil {
			t.Fatal(err)
		}
		jp := filepath.Join(tmpDir, name)
		if err := os.WriteFile(jp, raw, 0o600); err != nil {
			t.Fatal(err)
		}
		return jp
	}
	validP := basePlan()
	validRec := ExecutionRecord{
		ActionID: "REM-DIR-1", AttemptID: "attempt-1", ExecutionID: "attempt-1",
		Operation: OpChmodDir, TargetResource: "/usr/local/bin", ResourceType: "directory",
		DryRun: false, State: "mutation_verified", Status: "applied_verified",
		BeforeMode: "0777", AfterMode: "0755", Timestamp: tExec,
		HasDevice: true, Device: 7, HasInode: true, Inode: 1234,
		HasMountID: true, MountID: 55, HasFSMagic: true, FSMagic: 0xef53,
		HasUID: true, UID: 0, HasGID: true, GID: 0,
		MutationAttemptedAt: tExec, MutationVerifiedAt: tExec,
	}
	validJ := ExecutionJournal{
		Schema: "lasa.remediation-journal/v1", PlanDigest: validP.PlanDigest,
		SnapshotEvidenceDigest: validP.SnapshotEvidenceDigest,
		HostID:                 hostID, BootID: "boot-1", DryRun: false, StartedAt: tExec, UpdatedAt: tExec,
		Records: []ExecutionRecord{validRec},
	}
	validJPath := writeJournal("valid-journal.json", validJ)

	// 8b. Successful journal-correlated verification!
	gotCorr, _ := VerifyPlanWithOptions(baseBefore(), baseAfter(), validP, VerifyOptions{
		JournalPath: validJPath,
		Now:         func() time.Time { return tNow },
	})
	if len(gotCorr) != 1 || !gotCorr[0].ExactPostconditionMatch ||
		gotCorr[0].VerificationMode != ModeJournalCorrelated ||
		gotCorr[0].ExecutionProvenance != ProvenanceLocalJournal ||
		gotCorr[0].JournalState != "mutation_verified" {
		t.Fatalf("expected successful ModeJournalCorrelated verification, got %+v", gotCorr)
	}

	// 8c. Mismatched execution journal (wrong digest, wrong mode, bad chronology, dry-run, missing before_mode) -> VerifyIncomparable!
	badDigestJ := validJ
	badDigestJ.PlanDigest = "deadbeef"
	badTimeJ := validJ
	badTimeJ.Records = []ExecutionRecord{validRec}
	badTimeJ.Records[0].Timestamp = tAfter.Add(1 * time.Minute)
	dryRunJ := validJ
	dryRunJ.DryRun = true
	missingBeforeJ := validJ
	missingBeforeJ.Records = []ExecutionRecord{validRec}
	missingBeforeJ.Records[0].BeforeMode = ""
	missingOpJ := validJ
	missingOpJ.Records = []ExecutionRecord{validRec}
	missingOpJ.Records[0].Operation = ""
	for name, j := range map[string]ExecutionJournal{
		"wrong_digest":        badDigestJ,
		"bad_timestamp":       badTimeJ,
		"dry_run":             dryRunJ,
		"missing_before_mode": missingBeforeJ,
		"missing_operation":   missingOpJ,
	} {
		jp := writeJournal("bad-"+name+".json", j)
		gotBadJ, _ := VerifyPlanWithOptions(baseBefore(), baseAfter(), validP, VerifyOptions{
			JournalPath: jp,
			Now:         func() time.Time { return tNow },
		})
		if len(gotBadJ) != 1 || gotBadJ[0].Status != VerifyIncomparable {
			t.Fatalf("mismatched journal %s must yield VerifyIncomparable, got %+v", name, gotBadJ)
		}
	}
}
