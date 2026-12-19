//go:build linux

package remediation

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/jasonachkar/lasa/internal/domain"
	"github.com/jasonachkar/lasa/internal/evidence"
	"github.com/jasonachkar/lasa/internal/storage"
	"golang.org/x/sys/unix"
)

func statTargetForTest(t *testing.T, path string) (unix.Stat_t, int64, uint64) {
	t.Helper()
	var st unix.Stat_t
	if err := unix.Lstat(path, &st); err != nil {
		t.Fatal(err)
	}
	f, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = f.Close() }()
	var sfs unix.Statfs_t
	if err := unix.Fstatfs(int(f.Fd()), &sfs); err != nil {
		t.Fatal(err)
	}
	mid, err := readFDInfoMountID(int(f.Fd()))
	if err != nil {
		t.Fatal(err)
	}
	return st, int64(sfs.Type), mid
}

func makeSyntheticHost() HostBinding {
	return HostBinding{
		HostID:         "host-synth-e2e",
		BootID:         "boot-synth-1",
		MountNamespace: "mnt:[4026531840]",
		UserNamespace:  "user:[1]",
		PIDNamespace:   "pid:[1]",
		EffectiveUID:   os.Geteuid(),
	}
}

func makeExecPlanForPath(t *testing.T, host HostBinding, target string, isDir bool, beforeMode, proposedMode uint32, now time.Time) (Plan, Action, *domain.Snapshot) {
	t.Helper()
	st, fsMagic, mountID := statTargetForTest(t, target)
	kind := "service_config"
	resType := "file"
	resCat := "sensitive_file"
	op := OpChmodFile
	ctrlID := "LASA-FS-002"
	ft := uint32(posixFileTypeReg)
	if isDir {
		kind = "directory"
		resType = "directory"
		resCat = "search_dir"
		op = OpChmodDir
		ctrlID = "LASA-FS-004"
		ft = uint32(posixFileTypeDir)
	}
	f := domain.File{
		Path: filepath.Clean(target), Kind: kind, Mode: ft | beforeMode,
		UID: st.Uid, GID: st.Gid, Device: uint64(st.Dev), Inode: st.Ino,
		MountID: mountID, FSType: fsMagic, MountNamespace: host.MountNamespace,
		ACL: domain.NotObserved,
	}
	before := makeObservedFileSnapshot(host.HostID, host.BootID, "scan-before-"+filepath.Base(target), now.Add(-5*time.Minute), f, domain.ControlFail, domain.ControlFail)
	before.ControlResults[0].ID = ctrlID
	before.ControlResults[0].ResourceOutcomes[0].ResourceType = resType

	resID := domain.Hash(host.HostID, "file", host.MountNamespace, fmt.Sprintf("%d:%d", f.Device, f.Inode), filepath.Clean(target))
	act := Action{
		ID: "REM-" + filepath.Base(target), ControlID: ctrlID, Domain: "filesystem",
		TargetResource: filepath.Clean(target), TargetResourceID: resID, TargetNamespace: host.MountNamespace,
		ResourceType: resType, ResourceCategory: resCat, Operation: op,
		Executable: true, RecommendationOnly: false, RiskTier: "low", Reversible: true, Platform: "linux",
		HasExpectedDevice: true, ExpectedDevice: f.Device,
		HasExpectedInode: true, ExpectedInode: f.Inode,
		HasExpectedMountID: true, ExpectedMountID: f.MountID,
		HasExpectedFSType: true, ExpectedFSType: f.FSType,
		HasExpectedUID: true, ExpectedUID: f.UID,
		HasExpectedGID: true, ExpectedGID: f.GID,
		HasExpectedMode: true, ExpectedBeforeMode: beforeMode, ProposedMode: proposedMode,
	}
	snapDig, err := ComputeSnapshotEvidenceDigest(before)
	if err != nil {
		t.Fatal(err)
	}
	plan := Plan{
		Schema: PlanSchemaVersion, HostID: host.HostID, BootID: host.BootID, Platform: "linux",
		MountNamespace: host.MountNamespace, UserNamespace: host.UserNamespace, PIDNamespace: host.PIDNamespace,
		Profile: before.Profile, CollectionScope: before.Host.Scope,
		Baseline: before.Assessment.Baseline, PolicyFingerprint: before.Assessment.PolicyFingerprint,
		PolicyFingerprintVersion: before.Assessment.PolicyFingerprintVersion,
		SnapshotScanID:           before.ScanID, SnapshotCompletedAt: before.Completed,
		SnapshotEvidenceDigest: snapDig,
		CreatedAt:              now.Add(-3 * time.Minute), ExpiresAt: now.Add(24 * time.Hour),
		Actions: []Action{act},
	}
	dig, err := plan.ComputeDigest()
	if err != nil {
		t.Fatal(err)
	}
	plan.PlanDigest = dig
	return plan, act, before
}

func TestSyntheticAuthenticatedApplyVerifyRollbackE2E(t *testing.T) {
	now := time.Now().UTC()
	host := makeSyntheticHost()
	root := t.TempDir()
	pol := TrustedOperationPolicy{AllowedRoot: root, AllowTestSandbox: true}

	// Create both a regular file (OpChmodFile) and a directory (OpChmodDir)
	targetFile := filepath.Join(root, "app.service")
	if err := os.WriteFile(targetFile, []byte("[Unit]\n"), 0o666); err != nil {
		t.Fatal(err)
	}
	_ = unix.Chmod(targetFile, 0o666)

	targetDir := filepath.Join(root, "bin")
	if err := os.MkdirAll(targetDir, 0o777); err != nil {
		t.Fatal(err)
	}
	_ = unix.Chmod(targetDir, 0o777)

	recDir := filepath.Join(t.TempDir(), "recovery")
	if err := os.MkdirAll(recDir, 0o700); err != nil {
		t.Fatal(err)
	}
	_ = unix.Chmod(recDir, 0o700)

	keyDir := t.TempDir()
	_ = os.Chmod(keyDir, 0o700)
	trustDir := t.TempDir()
	_ = os.Chmod(trustDir, 0o700)
	kp, err := evidence.InitSigningIdentity(keyDir, "synth-k1", false, now)
	if err != nil {
		t.Fatal(err)
	}
	if err := evidence.TrustPublicKey(trustDir, kp.Record); err != nil {
		t.Fatal(err)
	}

	plan, act, beforeSnap := makeExecPlanForPath(t, host, targetFile, false, 0o666, 0o644, now)
	// Also append a recommendation-only action to exercise skip persistence path
	recOnly := Action{
		ID: "REM-REC-1", ControlID: "LASA-SSH-001", Domain: "ssh",
		TargetResource: "/etc/ssh/sshd_config", ResourceType: "ssh",
		Operation: OpRecommendationOnly, RecommendationOnly: true, Platform: "linux",
	}
	plan.Actions = append(plan.Actions, recOnly)
	plan.PlanDigest, _ = plan.ComputeDigest()

	// 1. Dry-run first
	dryRecs, err := ApplyPlan(plan, ApplyOptions{
		LocalHost: &host, DryRun: true, Policy: pol, Now: func() time.Time { return now },
	})
	if err != nil || len(dryRecs) != 2 || dryRecs[0].Status != "dry_run_ok" || dryRecs[1].State != "skipped_recommendation_only" {
		t.Fatalf("dry-run failed: recs=%+v err=%v", dryRecs, err)
	}

	// 2. ApplyPlan validation error paths (missing recoveryDir, missing signingKeyDir, bad signingKeyDir)
	if _, err := ApplyPlan(plan, ApplyOptions{LocalHost: &host, ApprovedDigest: plan.PlanDigest, Policy: pol, Now: func() time.Time { return now }}); err == nil {
		t.Fatal("expected missing recoveryDir error")
	}
	if _, err := ApplyPlan(plan, ApplyOptions{LocalHost: &host, ApprovedDigest: plan.PlanDigest, RecoveryDir: recDir, Policy: pol, RequireAuthenticatedEvidence: true, Now: func() time.Time { return now }}); err == nil {
		t.Fatal("expected missing signingKeyDir error")
	}
	if _, err := ApplyPlan(plan, ApplyOptions{LocalHost: &host, ApprovedDigest: plan.PlanDigest, RecoveryDir: recDir, Policy: pol, SigningKeyDir: filepath.Join(t.TempDir(), "missing"), Now: func() time.Time { return now }}); err == nil {
		t.Fatal("expected unavailable signing identity error")
	}

	// 3. Real authenticated ApplyPlan
	applyTime := now.Add(-2 * time.Minute)
	recs, err := ApplyPlan(plan, ApplyOptions{
		LocalHost:                    &host,
		ApprovedDigest:               plan.PlanDigest,
		DryRun:                       false,
		RecoveryDir:                  recDir,
		Policy:                       pol,
		SigningKeyDir:                keyDir,
		RequireAuthenticatedEvidence: true,
		Now:                          func() time.Time { return applyTime },
	})
	if err != nil || len(recs) != 2 || recs[0].State != "mutation_verified" {
		t.Fatalf("ApplyPlan failed: recs=%+v err=%v", recs, err)
	}

	// Snapshot the pre-rollback journal copy to test stale-journal detection after rollback
	journalPath := recs[0].JournalPath
	staleJournalCopy := filepath.Join(t.TempDir(), "stale-journal.json")
	if rawJ, err := os.ReadFile(journalPath); err != nil {
		t.Fatal(err)
	} else if err := os.WriteFile(staleJournalCopy, rawJ, 0o600); err != nil {
		t.Fatal(err)
	}

	// 4. VerifyPlanWithOptions -> VerifyAuthenticated
	stAfter, fsMagic, mountID := statTargetForTest(t, targetFile)
	fAfter := domain.File{
		Path: targetFile, Kind: "service_config", Mode: posixFileTypeReg | (stAfter.Mode & 0o7777),
		UID: stAfter.Uid, GID: stAfter.Gid, Device: uint64(stAfter.Dev), Inode: stAfter.Ino,
		MountID: mountID, FSType: fsMagic, MountNamespace: host.MountNamespace, ACL: domain.NotObserved,
	}
	afterSnap := makeObservedFileSnapshot(host.HostID, host.BootID, "scan-after", now.Add(-30*time.Second), fAfter, domain.ControlPass, domain.ControlPass)
	vRes, err := VerifyPlanWithOptions(beforeSnap, afterSnap, plan, VerifyOptions{
		ActionFilter:         act.ID,
		JournalPath:          journalPath,
		RequireAuthenticated: true,
		TrustStoreDir:        trustDir,
		RecoveryDir:          recDir,
		MinAssurance:         "authenticated",
		Now:                  func() time.Time { return now },
	})
	if err != nil || len(vRes) != 1 || vRes[0].Status != VerifyAuthenticated {
		t.Fatalf("expected VerifyAuthenticated, got res=%+v err=%v", vRes, err)
	}

	// Also exercise unauthenticated auto-upgrade (TrustStoreDir set without RequireAuthenticated)
	// and unauthenticated envelope-without-trust fallback + unsigned local journal correlation
	vAuto, err := VerifyPlanWithOptions(beforeSnap, afterSnap, plan, VerifyOptions{
		ActionFilter: act.ID, JournalPath: journalPath, TrustStoreDir: trustDir, RecoveryDir: recDir,
		Now: func() time.Time { return now },
	})
	if err != nil || len(vAuto) != 1 || vAuto[0].Decision.SignatureTrusted != DimVerified {
		t.Fatalf("expected auto-upgrade auth verification, got %+v err=%v", vAuto, err)
	}
	vNoTrust, err := VerifyPlanWithOptions(beforeSnap, afterSnap, plan, VerifyOptions{
		ActionFilter: act.ID, JournalPath: journalPath, RecoveryDir: recDir,
		Now: func() time.Time { return now },
	})
	if err != nil || len(vNoTrust) != 1 || vNoTrust[0].VerificationMode != ModeJournalCorrelated {
		t.Fatalf("expected journal_correlated without trust store, got %+v err=%v", vNoTrust, err)
	}

	// 5. RollbackWithOptions using a successor key (exercises trust-store check, missing auth rejection, valid successor auth!)
	keyDir2 := t.TempDir()
	_ = os.Chmod(keyDir2, 0o700)
	kp2, err := evidence.InitSigningIdentity(keyDir2, "synth-k2", false, now)
	if err != nil {
		t.Fatal(err)
	}
	// Untrusted successor key rejected
	if _, err := RollbackWithOptions(recs[0].RollbackBundle, RollbackOptions{
		LocalHost: &host, RecoveryDir: recDir, Policy: pol, SigningKeyDir: keyDir2, TrustStoreDir: trustDir, Now: func() time.Time { return now },
	}); err == nil {
		t.Fatal("expected untrusted successor key rejection")
	}
	// Trust kp2, still rejected without SuccessorAuthorizationPath
	if err := evidence.TrustPublicKey(trustDir, kp2.Record); err != nil {
		t.Fatal(err)
	}
	if _, err := RollbackWithOptions(recs[0].RollbackBundle, RollbackOptions{
		LocalHost: &host, RecoveryDir: recDir, Policy: pol, SigningKeyDir: keyDir2, TrustStoreDir: trustDir, Now: func() time.Time { return now },
	}); err == nil {
		t.Fatal("expected missing successor authorization rejection")
	}
	// Emergency unauthenticated recovery against signed journal must be rejected
	if _, err := RollbackWithOptions(recs[0].RollbackBundle, RollbackOptions{
		LocalHost: &host, RecoveryDir: recDir, Policy: pol, AllowEmergencyUnauthenticatedRecovery: true, Now: func() time.Time { return now },
	}); err == nil {
		t.Fatal("expected emergency recovery rejection against signed journal")
	}
	// Missing signingKeyDir against signed journal must be rejected
	if _, err := RollbackWithOptions(recs[0].RollbackBundle, RollbackOptions{
		LocalHost: &host, RecoveryDir: recDir, Policy: pol, TrustStoreDir: trustDir, Now: func() time.Time { return now },
	}); err == nil {
		t.Fatal("expected missing signingKeyDir rejection against signed journal")
	}

	// Issue valid successor authorization signed by kp (original key)
	var loadedJ ExecutionJournal
	jBytes, _ := os.ReadFile(journalPath)
	_ = StrictDecodeJSON(jBytes, &loadedJ)
	succAuth := SuccessorAuthorization{
		Schema: SuccessorAuthSchemaV1, OriginalKeyID: kp.Record.KeyID, SuccessorKeyID: kp2.Record.KeyID,
		JournalID: loadedJ.JournalID, ExecutionID: recs[0].ExecutionID, AttemptID: recs[0].AttemptID,
		HostID: host.HostID, BootID: host.BootID, IssuedAt: now.Add(-time.Minute), ExpiresAt: now.Add(time.Hour),
	}
	succEnv, err := evidence.SignPayload(kp, evidence.PayloadSuccessorAuth, succAuth, host.HostID, now, 0, "")
	if err != nil {
		t.Fatal(err)
	}
	succAuth.EvidenceEnvelope = &succEnv
	succRaw, _ := json.Marshal(succAuth)
	succPath := filepath.Join(t.TempDir(), "succ.json")
	_ = os.WriteFile(succPath, succRaw, 0o600)

	// Fault injection hook during bundle persist with original key, then clean reconciliation!
	testHookBeforePersistBundle = func() error { return errors.New("injected bundle persist failure") }
	_, err = RollbackWithOptions(recs[0].RollbackBundle, RollbackOptions{
		LocalHost: &host, RecoveryDir: recDir, Policy: pol, SigningKeyDir: keyDir, TrustStoreDir: trustDir,
		Now: func() time.Time { return now },
	})
	testHookBeforePersistBundle = nil
	if err == nil {
		t.Fatal("expected injected bundle persist failure")
	}
	// Disk was already restored to 0666 while bundle is active and journal is rollback_attempted!
	// Calling RollbackWithOptions again reconciles interrupted rollback_attempted cleanly!
	rbRec, err := RollbackWithOptions(recs[0].RollbackBundle, RollbackOptions{
		LocalHost: &host, RecoveryDir: recDir, Policy: pol, SigningKeyDir: keyDir, TrustStoreDir: trustDir,
		Now: func() time.Time { return now.Add(time.Second) },
	})
	if err != nil || rbRec.State != "rollback_verified" {
		t.Fatalf("expected rollback reconciliation to succeed, got rec=%+v err=%v", rbRec, err)
	}
	// Replay of finalized rollback bundle MUST be rejected
	if _, err := RollbackWithOptions(recs[0].RollbackBundle, RollbackOptions{
		LocalHost: &host, RecoveryDir: recDir, Policy: pol, SigningKeyDir: keyDir, TrustStoreDir: trustDir,
		Now: func() time.Time { return now.Add(2 * time.Second) },
	}); err == nil {
		t.Fatal("expected finalized rollback replay rejection")
	}

	// Replaying stale pre-rollback journal against updated checkpoint MUST fail VerifyPlanWithOptions!
	vStale, err := VerifyPlanWithOptions(beforeSnap, afterSnap, plan, VerifyOptions{
		ActionFilter: act.ID, JournalPath: staleJournalCopy, RequireAuthenticated: true,
		TrustStoreDir: trustDir, RecoveryDir: recDir, MinAssurance: "authenticated",
		Now: func() time.Time { return now },
	})
	if err != nil || len(vStale) != 1 || vStale[0].Status != VerifyIncomparable {
		t.Fatalf("expected stale pre-rollback journal to be rejected as incomparable, got %+v err=%v", vStale, err)
	}

	// 5b. Successor-key rollback on a fresh authenticated ApplyPlan fixture
	succTarget := filepath.Join(root, "succ.service")
	if err := os.WriteFile(succTarget, []byte("[Unit]\n"), 0o666); err != nil {
		t.Fatal(err)
	}
	_ = unix.Chmod(succTarget, 0o666)
	succRecDir := filepath.Join(t.TempDir(), "succ-rec")
	_ = os.MkdirAll(succRecDir, 0o700)
	_ = unix.Chmod(succRecDir, 0o700)
	succPlan, _, _ := makeExecPlanForPath(t, host, succTarget, false, 0o666, 0o644, now)
	succRecs, err := ApplyPlan(succPlan, ApplyOptions{
		LocalHost: &host, ApprovedDigest: succPlan.PlanDigest, RecoveryDir: succRecDir, Policy: pol,
		SigningKeyDir: keyDir, RequireAuthenticatedEvidence: true, Now: func() time.Time { return now },
	})
	if err != nil || len(succRecs) != 1 {
		t.Fatalf("succ ApplyPlan failed: %+v %v", succRecs, err)
	}
	var succJ ExecutionJournal
	sjBytes, _ := os.ReadFile(succRecs[0].JournalPath)
	_ = StrictDecodeJSON(sjBytes, &succJ)
	succAuth2 := SuccessorAuthorization{
		Schema: SuccessorAuthSchemaV1, OriginalKeyID: kp.Record.KeyID, SuccessorKeyID: kp2.Record.KeyID,
		JournalID: succJ.JournalID, ExecutionID: succRecs[0].ExecutionID, AttemptID: succRecs[0].AttemptID,
		HostID: host.HostID, BootID: host.BootID, IssuedAt: now.Add(-time.Minute), ExpiresAt: now.Add(time.Hour),
	}
	succEnv2, err := evidence.SignPayload(kp, evidence.PayloadSuccessorAuth, succAuth2, host.HostID, now, 0, "")
	if err != nil {
		t.Fatal(err)
	}
	succAuth2.EvidenceEnvelope = &succEnv2
	succRaw2, _ := json.Marshal(succAuth2)
	succPath2 := filepath.Join(t.TempDir(), "succ2.json")
	_ = os.WriteFile(succPath2, succRaw2, 0o600)
	// Invalid successor authorization path rejected
	if _, err := RollbackWithOptions(succRecs[0].RollbackBundle, RollbackOptions{
		LocalHost: &host, RecoveryDir: succRecDir, Policy: pol, SigningKeyDir: keyDir2, TrustStoreDir: trustDir,
		SuccessorAuthorizationPath: succPath, Now: func() time.Time { return now },
	}); err == nil {
		t.Fatal("expected mismatched successor authorization rejection")
	}
	// Valid successor authorization succeeds
	rbSucc, err := RollbackWithOptions(succRecs[0].RollbackBundle, RollbackOptions{
		LocalHost: &host, RecoveryDir: succRecDir, Policy: pol, SigningKeyDir: keyDir2, TrustStoreDir: trustDir,
		SuccessorAuthorizationPath: succPath2, Now: func() time.Time { return now.Add(time.Second) },
	})
	if err != nil || rbSucc.State != "rollback_verified" {
		t.Fatalf("expected successor rollback to succeed, got %+v err=%v", rbSucc, err)
	}

	// 6. OpChmodDir end-to-end ApplyPlan -> RollbackWithOptions (unsigned + emergency recovery path)
	dirPlan, _, _ := makeExecPlanForPath(t, host, targetDir, true, 0o777, 0o755, now)
	dirRecDir := filepath.Join(t.TempDir(), "dir-rec")
	_ = os.MkdirAll(dirRecDir, 0o700)
	_ = unix.Chmod(dirRecDir, 0o700)
	dirRecs, err := ApplyPlan(dirPlan, ApplyOptions{
		LocalHost: &host, ApprovedDigest: dirPlan.PlanDigest, RecoveryDir: dirRecDir, Policy: pol,
		Now: func() time.Time { return now },
	})
	if err != nil || len(dirRecs) != 1 || dirRecs[0].State != "mutation_verified" {
		t.Fatalf("OpChmodDir ApplyPlan failed: %+v err=%v", dirRecs, err)
	}
	// Unsigned journal with SigningKeyDir set WITHOUT emergency opt-in MUST fail
	if _, err := RollbackWithOptions(dirRecs[0].RollbackBundle, RollbackOptions{
		LocalHost: &host, RecoveryDir: dirRecDir, Policy: pol, SigningKeyDir: keyDir, Now: func() time.Time { return now },
	}); err == nil {
		t.Fatal("expected unsigned journal rejection when SigningKeyDir set")
	}
	// Emergency unauthenticated recovery succeeds and appends marker
	dirRB, err := RollbackWithOptions(dirRecs[0].RollbackBundle, RollbackOptions{
		LocalHost: &host, RecoveryDir: dirRecDir, Policy: pol, AllowEmergencyUnauthenticatedRecovery: true,
		Now: func() time.Time { return now.Add(time.Second) },
	})
	if err != nil || dirRB.State != "rollback_verified" {
		t.Fatalf("OpChmodDir emergency rollback failed: %+v err=%v", dirRB, err)
	}
}

func TestExecutorValidationCrashRecoveryAndEdgeCases(t *testing.T) {
	now := time.Now().UTC()
	host := makeSyntheticHost()
	root := t.TempDir()
	pol := TrustedOperationPolicy{AllowedRoot: root, AllowTestSandbox: true}

	// nowFnSafe all branches
	if nowFnSafe(nil).IsZero() {
		t.Fatal("nowFnSafe(nil) returned zero")
	}
	if nowFnSafe(func() time.Time { return time.Time{} }).IsZero() {
		t.Fatal("nowFnSafe(zero) returned zero")
	}
	if !nowFnSafe(func() time.Time { return now }).Equal(now) {
		t.Fatal("nowFnSafe(now) mismatch")
	}

	// Rollback wrapper (fails on missing machine-id or missing bundle, exercises Rollback() entry point)
	if _, err := Rollback(filepath.Join(t.TempDir(), "nonexistent.json")); err == nil {
		t.Fatal("expected Rollback error for nonexistent bundle")
	}

	// validatePrivilegedTarget negative matrix
	target := filepath.Join(root, "f.conf")
	if err := os.WriteFile(target, []byte("x"), 0o666); err != nil {
		t.Fatal(err)
	}
	_ = unix.Chmod(target, 0o666)
	st, fsMagic, mountID := statTargetForTest(t, target)
	baseAct := Action{
		ID: "A1", Operation: OpChmodFile, ResourceType: "file", ResourceCategory: "sensitive_file",
		TargetResource: target, HasExpectedDevice: true, ExpectedDevice: uint64(st.Dev),
		HasExpectedInode: true, ExpectedInode: st.Ino, HasExpectedMountID: true, ExpectedMountID: mountID,
		HasExpectedFSType: true, ExpectedFSType: fsMagic, HasExpectedUID: true, ExpectedUID: st.Uid,
		HasExpectedGID: true, ExpectedGID: st.Gid, HasExpectedMode: true, ExpectedBeforeMode: 0o666, ProposedMode: 0o644,
	}
	vtFailCases := []struct {
		name string
		mut  func(*Action)
		mode uint32
		enf  bool
	}{
		{"no_dev", func(a *Action) { a.HasExpectedDevice = false }, 0o666, true},
		{"no_uid", func(a *Action) { a.HasExpectedUID = false }, 0o666, true},
		{"no_fstype", func(a *Action) { a.HasExpectedFSType = false }, 0o666, true},
		{"no_mntid", func(a *Action) { a.HasExpectedMountID = false }, 0o666, true},
		{"no_mode", func(a *Action) { a.HasExpectedMode = false }, 0, true},
		{"wrong_fstype", func(a *Action) { a.ExpectedFSType = 0x1234 }, 0o666, true},
		{"wrong_mntid", func(a *Action) { a.ExpectedMountID = mountID + 999 }, 0o666, true},
		{"wrong_inode", func(a *Action) { a.ExpectedInode = st.Ino + 1 }, 0o666, true},
		{"wrong_uid", func(a *Action) { a.ExpectedUID = st.Uid + 1 }, 0o666, true},
		{"mode_drift", func(*Action) {}, 0o644, true},
		{"file_is_dir", func(a *Action) {
			a.Operation = OpChmodDir
			a.ResourceType = "directory"
			a.ResourceCategory = "search_dir"
		}, 0o666, true},
		{"missing_file", func(a *Action) { a.TargetResource = filepath.Join(root, "does-not-exist") }, 0o666, true},
	}
	for _, tc := range vtFailCases {
		a := baseAct
		tc.mut(&a)
		if vt, err := validatePrivilegedTarget(pol, a, tc.mode, tc.enf); err == nil {
			vt.Close()
			t.Fatalf("validatePrivilegedTarget(%s) unexpectedly succeeded", tc.name)
		}
	}
	// OpChmodFile targeting a directory
	subDir := filepath.Join(root, "subdir")
	_ = os.MkdirAll(subDir, 0o777)
	aDirAsFile := baseAct
	aDirAsFile.TargetResource = subDir
	if vt, err := validatePrivilegedTarget(pol, aDirAsFile, 0o666, false); err == nil {
		vt.Close()
		t.Fatal("expected OpChmodFile on directory to fail")
	}

	// openPinnedTarget outside root
	if f, err := openPinnedTarget(TrustedOperationPolicy{AllowedRoot: root}, "/etc/hosts"); err == nil {
		_ = f.Close()
		t.Fatal("expected openPinnedTarget outside root to fail")
	}

	// ApplyPlan failing in applyOpenat2Chmod (mode drift) -> persists mutation_failed
	planDrift, _, _ := makeExecPlanForPath(t, host, target, false, 0o666, 0o644, now)
	_ = unix.Chmod(target, 0o644) // drift before ApplyPlan!
	recDirDrift := filepath.Join(t.TempDir(), "drift")
	_ = os.MkdirAll(recDirDrift, 0o700)
	_ = unix.Chmod(recDirDrift, 0o700)
	if recs, err := ApplyPlan(planDrift, ApplyOptions{
		LocalHost: &host, ApprovedDigest: planDrift.PlanDigest, RecoveryDir: recDirDrift, Policy: pol, Now: func() time.Time { return now },
	}); err == nil || len(recs) != 1 || recs[0].State != "mutation_failed" {
		t.Fatalf("expected mutation_failed on mode drift, got recs=%+v err=%v", recs, err)
	}
	_ = unix.Chmod(target, 0o666)

	// verifyJournalProvenanceState & persistJournalRollbackStateSigned & RollbackWithOptions reconciliation branches
	recDir := filepath.Join(t.TempDir(), "reconcile")
	_ = os.MkdirAll(recDir, 0o700)
	_ = unix.Chmod(recDir, 0o700)
	stDir, err := storage.OpenState(recDir)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = stDir.Close() }()

	if err := persistJournalRollbackStateSigned(stDir, "j.json", nil, 0, "rollback_verified", "rolled_back", "d", now, nil, host); err != nil {
		t.Fatalf("nil journal should return nil: %v", err)
	}
	// Refusal to drop existing envelope when kp == nil
	jHasEnv := ExecutionJournal{
		Schema: "lasa.remediation-journal/v1", HostID: host.HostID, BootID: host.BootID,
		Records: []ExecutionRecord{{ActionID: "A1"}}, EvidenceEnvelope: &evidence.Envelope{KeyID: "k1"},
	}
	if err := persistJournalRollbackStateSigned(stDir, "j.json", &jHasEnv, 0, "rollback_verified", "rolled_back", "d", now, nil, host); err == nil {
		t.Fatal("expected error refusing to drop envelope when kp==nil")
	}
	// Empty JournalID / ExecutionID auto-filled in legacy unsigned journal
	jLeg := ExecutionJournal{
		Schema: "lasa.remediation-journal/v1", HostID: host.HostID, BootID: host.BootID,
		Records: []ExecutionRecord{{ActionID: "A1"}},
	}
	if err := persistJournalRollbackStateSigned(stDir, "j-leg.json", &jLeg, 0, "rollback_verified", "rolled_back", "d", now, nil, host); err != nil || jLeg.JournalID == "" || jLeg.Records[0].ExecutionID == "" {
		t.Fatalf("legacy auto-fill failed: err=%v j=%+v", err, jLeg)
	}

	// verifyJournalProvenanceState negative checks
	if _, _, _, err := verifyJournalProvenanceState(stDir, "rb.json", RollbackBundle{JournalFile: "../bad"}); err == nil {
		t.Fatal("expected invalid journal_file error")
	}
	if _, _, _, err := verifyJournalProvenanceState(stDir, "rb.json", RollbackBundle{JournalFile: "missing.json"}); err == nil {
		t.Fatal("expected missing journal file error")
	}
	_ = stDir.AtomicFile("bad.json", []byte(`{corrupt`))
	if _, _, _, err := verifyJournalProvenanceState(stDir, "rb.json", RollbackBundle{JournalFile: "bad.json"}); err == nil {
		t.Fatal("expected decode error")
	}
	_ = stDir.AtomicFile("dry.json", []byte(`{"schema":"lasa.remediation-journal/v1","dry_run":true}`))
	if _, _, _, err := verifyJournalProvenanceState(stDir, "rb.json", RollbackBundle{JournalFile: "dry.json"}); err == nil {
		t.Fatal("expected dry-run error")
	}

	// Build reusable reconciliation fixture helper
	makeReconcile := func(name, bState, jState string, diskMode uint32) string {
		_ = unix.Chmod(target, diskMode)
		bName := "rb-" + name + ".json"
		jName := "j-" + name + ".json"
		b := RollbackBundle{
			Schema: RollbackBundleSchemaV2, JournalFile: jName, JournalID: "jid-" + name,
			PlanDigest: "pd1", ActionID: "A1", ExecutionID: "e1", AttemptID: "e1",
			ControlID: "LASA-FS-002", ResourceCategory: "sensitive_file", Operation: OpChmodFile,
			HostID: host.HostID, BootID: host.BootID, MountNamespace: host.MountNamespace,
			UserNamespace: host.UserNamespace, PIDNamespace: host.PIDNamespace,
			TargetPath: target, Inode: st.Ino, Device: uint64(st.Dev), FSMagic: fsMagic, MountID: mountID,
			UID: st.Uid, GID: st.Gid, OriginalMode: 0o666, AppliedMode: 0o644,
			State: bState, CreatedAt: now,
		}
		dig, _ := b.ComputeBundleDigest()
		b.BundleDigest = dig
		bRaw, _ := json.Marshal(b)
		_ = stDir.AtomicFile(bName, bRaw)

		j := ExecutionJournal{
			Schema: "lasa.remediation-journal/v1", JournalID: b.JournalID, PlanDigest: "pd1",
			HostID: host.HostID, BootID: host.BootID, StartedAt: now, UpdatedAt: now,
			Records: []ExecutionRecord{{
				ActionID: "A1", ExecutionID: "e1", AttemptID: "e1", Operation: OpChmodFile,
				TargetResource: target, State: jState, Status: jState,
				RollbackBundle: bName, BundleDigest: dig, Timestamp: now,
			}},
		}
		jRaw, _ := json.Marshal(j)
		_ = stDir.AtomicFile(jName, jRaw)
		return filepath.Join(recDir, bName)
	}

	// RollbackWithOptions validation errors
	if _, err := RollbackWithOptions(filepath.Join(recDir, "x.json"), RollbackOptions{LocalHost: &host}); err == nil {
		t.Fatal("expected empty RecoveryDir error")
	}
	if _, err := RollbackWithOptions(filepath.Join(t.TempDir(), "outside.json"), RollbackOptions{LocalHost: &host, RecoveryDir: recDir}); err == nil {
		t.Fatal("expected bundle outside recoveryDir error")
	}

	// 1. Reconcile closed_not_mutated + mutation_attempted (disk still 0666) -> mutation_never_occurred
	p1 := makeReconcile("c1", "closed_not_mutated", "mutation_attempted", 0o666)
	if r, err := RollbackWithOptions(p1, RollbackOptions{LocalHost: &host, RecoveryDir: recDir, Policy: pol, Now: func() time.Time { return now }}); err != nil || r.State != "mutation_never_occurred" {
		t.Fatalf("reconcile c1 failed: r=%+v err=%v", r, err)
	}
	// Replay of closed_not_mutated + mutation_never_occurred rejected
	if _, err := RollbackWithOptions(p1, RollbackOptions{LocalHost: &host, RecoveryDir: recDir, Policy: pol, Now: func() time.Time { return now }}); err == nil {
		t.Fatal("expected replay rejection for closed_not_mutated")
	}

	// 2. Reconcile rolled_back + rollback_failed (disk 0666) -> rollback_verified
	p2 := makeReconcile("c2", "rolled_back", "rollback_failed", 0o666)
	if r, err := RollbackWithOptions(p2, RollbackOptions{LocalHost: &host, RecoveryDir: recDir, Policy: pol, Now: func() time.Time { return now }}); err != nil || r.State != "rollback_verified" {
		t.Fatalf("reconcile c2 failed: r=%+v err=%v", r, err)
	}

	// 3. Reconcile active + rollback_verified (disk 0666) -> updates bundle to rolled_back
	p3 := makeReconcile("c3", "active", "rollback_verified", 0o666)
	if r, err := RollbackWithOptions(p3, RollbackOptions{LocalHost: &host, RecoveryDir: recDir, Policy: pol, Now: func() time.Time { return now }}); err != nil || r.State != "rollback_verified" {
		t.Fatalf("reconcile c3 failed: r=%+v err=%v", r, err)
	}

	// 4. Reconcile rolled_back + rollback_attempted when disk drifted to 0644 -> refused!
	p4 := makeReconcile("c4", "rolled_back", "rollback_attempted", 0o644)
	if _, err := RollbackWithOptions(p4, RollbackOptions{LocalHost: &host, RecoveryDir: recDir, Policy: pol, Now: func() time.Time { return now }}); err == nil {
		t.Fatal("expected intervening_admin_change refusal")
	}

	// 5. Active + mutation_intent with disk at AppliedMode (0644) -> recovery_required -> rollback_attempted -> rollback_verified!
	p5 := makeReconcile("c5", "active", "mutation_intent", 0o644)
	testHookBeforePersistJournalFinal = func() error { return errors.New("injected final journal err") }
	_, err = RollbackWithOptions(p5, RollbackOptions{LocalHost: &host, RecoveryDir: recDir, Policy: pol, Now: func() time.Time { return now }})
	testHookBeforePersistJournalFinal = nil
	if err == nil {
		t.Fatal("expected injected final journal error")
	}
	// Now bundle is rolled_back while journal is rollback_attempted; retry reconciles cleanly!
	if r, err := RollbackWithOptions(p5, RollbackOptions{LocalHost: &host, RecoveryDir: recDir, Policy: pol, Now: func() time.Time { return now.Add(time.Second) }}); err != nil || r.State != "rollback_verified" {
		t.Fatalf("retry c5 failed: r=%+v err=%v", r, err)
	}

	// 6. Active + mutation_intent with disk drifted to 0600 (neither 0666 nor 0644) without Force -> refused!
	p6 := makeReconcile("c6", "active", "mutation_intent", 0o600)
	if _, err := RollbackWithOptions(p6, RollbackOptions{LocalHost: &host, RecoveryDir: recDir, Policy: pol, Now: func() time.Time { return now }}); err == nil {
		t.Fatal("expected intervening_admin_change refusal on 0600")
	}

	// 7. Inconsistent bundle/journal state -> rejected
	p7 := makeReconcile("c7", "bogus_state", "mutation_verified", 0o644)
	if _, err := RollbackWithOptions(p7, RollbackOptions{LocalHost: &host, RecoveryDir: recDir, Policy: pol, Now: func() time.Time { return now }}); err == nil {
		t.Fatal("expected inconsistent state error")
	}
}

func TestVerifyPlanAndVerifyRemainingBranches(t *testing.T) {
	now := time.Now().UTC()
	host := makeSyntheticHost()
	fBefore := domain.File{
		Path: "/opt/svc/demo.conf", Kind: "service_config", Mode: posixFileTypeReg | 0o666,
		UID: 0, GID: 0, Device: 7, Inode: 700, MountID: 9, FSType: 0xef53,
		MountNamespace: host.MountNamespace, ACL: domain.NotObserved,
	}
	fAfter := fBefore
	fAfter.Mode = posixFileTypeReg | 0o644

	before := makeObservedFileSnapshot(host.HostID, host.BootID, "sb-1", now.Add(-10*time.Minute), fBefore, domain.ControlFail, domain.ControlFail)
	after := makeObservedFileSnapshot(host.HostID, host.BootID, "sa-1", now.Add(-1*time.Minute), fAfter, domain.ControlPass, domain.ControlPass)
	plan, act := makeBoundPlanAndAction(before, fBefore, 0o644, now.Add(-8*time.Minute))

	// 1. Legacy policy + missing SnapshotEvidenceDigest vs non-legacy missing vs mismatched
	pNoDig := plan
	pNoDig.SnapshotEvidenceDigest = ""
	if res, err := VerifyPlanWithOptions(before, after, pNoDig, VerifyOptions{Now: func() time.Time { return now }}); err != nil || res[0].Status != VerifyIncomparable {
		t.Fatalf("expected incomparable on missing digest, got %+v %v", res, err)
	}
	pBadDig := plan
	pBadDig.SnapshotEvidenceDigest = "deadbeef"
	if res, err := VerifyPlanWithOptions(before, after, pBadDig, VerifyOptions{Now: func() time.Time { return now }}); err != nil || res[0].Status != VerifyIncomparable {
		t.Fatalf("expected incomparable on bad digest, got %+v %v", res, err)
	}
	bLeg := cloneSnapshot(before)
	bLeg.Assessment = &domain.BaselineAssessment{Baseline: "server"}
	aLeg := cloneSnapshot(after)
	aLeg.Assessment = &domain.BaselineAssessment{Baseline: "server"}
	pLeg := plan
	pLeg.PolicyFingerprint = ""
	pLeg.SnapshotEvidenceDigest = ""
	if res, err := VerifyPlanWithOptions(&bLeg, &aLeg, pLeg, VerifyOptions{Now: func() time.Time { return now }}); err != nil || res[0].VerificationMode != ModeLegacyLimitedAssurance {
		t.Fatalf("expected legacy limited assurance, got %+v %v", res, err)
	}

	// 2. Signed manifest branches: before-only, after-only, tampered before, tampered after, no trust store
	kp, _ := evidence.GenerateKeyPair("m1", now)
	trustDir := t.TempDir()
	_ = os.Chmod(trustDir, 0o700)
	_ = evidence.TrustPublicKey(trustDir, kp.Record)

	bOnly := makeObservedFileSnapshot(host.HostID, host.BootID, "sb-1", now.Add(-10*time.Minute), fBefore, domain.ControlFail, domain.ControlFail)
	aOnly := makeObservedFileSnapshot(host.HostID, host.BootID, "sa-1", now.Add(-1*time.Minute), fAfter, domain.ControlPass, domain.ControlPass)
	pM, _ := makeBoundPlanAndAction(bOnly, fBefore, 0o644, now.Add(-8*time.Minute))
	signSnapshotManifestForTest(t, bOnly, kp, now)
	if res, err := VerifyPlanWithOptions(bOnly, aOnly, pM, VerifyOptions{TrustStoreDir: trustDir, Now: func() time.Time { return now }}); err != nil || res[0].Decision.SnapshotSignatureTrusted != DimLimited || res[0].Decision.BeforeSnapshotSignatureTrusted != DimVerified {
		t.Fatalf("expected before-only signed limited (before=verified), got %+v %v", res, err)
	}
	// Missing trust store with signed before manifest -> DimFailed
	if res, err := VerifyPlanWithOptions(bOnly, aOnly, pM, VerifyOptions{Now: func() time.Time { return now }}); err != nil || res[0].Decision.SnapshotSignatureTrusted != DimFailed {
		t.Fatalf("expected DimFailed when trust store missing for signed manifest, got %+v %v", res, err)
	}
	// After-only signed manifest -> partial (DimLimited) with after=verified
	bUn := makeObservedFileSnapshot(host.HostID, host.BootID, "sb-1", now.Add(-10*time.Minute), fBefore, domain.ControlFail, domain.ControlFail)
	signSnapshotManifestForTest(t, aOnly, kp, now)
	if res, err := VerifyPlanWithOptions(bUn, aOnly, pM, VerifyOptions{TrustStoreDir: trustDir, Now: func() time.Time { return now }}); err != nil || res[0].Decision.SnapshotSignatureTrusted != DimLimited || res[0].Decision.AfterSnapshotSignatureTrusted != DimVerified {
		t.Fatalf("expected after-only signed limited (after=verified), got %+v %v", res, err)
	}
	// Both before and after signed -> DimVerified
	if res, err := VerifyPlanWithOptions(bOnly, aOnly, pM, VerifyOptions{TrustStoreDir: trustDir, Now: func() time.Time { return now }}); err != nil || res[0].Decision.SnapshotSignatureTrusted != DimVerified {
		t.Fatalf("expected both before+after signed verified, got %+v %v", res, err)
	}
	// Tampered after manifest -> DimFailed
	aOnly.ScanID = "sa-tampered"
	if res, err := VerifyPlanWithOptions(bUn, aOnly, pM, VerifyOptions{TrustStoreDir: trustDir, Now: func() time.Time { return now }}); err != nil || res[0].Decision.SnapshotSignatureTrusted != DimFailed {
		t.Fatalf("expected DimFailed for tampered after manifest, got %+v %v", res, err)
	}

	// 3. VerifyPlanWithOptions postcondition switch branches
	// 3a. ExactMatch + VerifyStillFailing (peer fails) -> SecurityAssessmentPassed=DimFailed
	aStillFail := makeObservedFileSnapshot(host.HostID, host.BootID, "sa-2", now.Add(-1*time.Minute), fAfter, domain.ControlFail, domain.ControlFail)
	if res, err := VerifyPlanWithOptions(before, aStillFail, plan, VerifyOptions{Now: func() time.Time { return now }}); err != nil || res[0].Decision.SecurityAssessmentPassed != DimFailed {
		t.Fatalf("expected SecurityAssessmentPassed=failed, got %+v %v", res, err)
	}
	// 3b. ExactMatch + VerifyAlreadyPassing
	bAlready := makeObservedFileSnapshot(host.HostID, host.BootID, "sb-1", now.Add(-10*time.Minute), fBefore, domain.ControlPass, domain.ControlPass)
	pAlr, _ := makeBoundPlanAndAction(bAlready, fBefore, 0o644, now.Add(-8*time.Minute))
	if res, err := VerifyPlanWithOptions(bAlready, after, pAlr, VerifyOptions{Now: func() time.Time { return now }}); err != nil || res[0].Status != VerifyAlreadyPassing || !res[0].ExactPostconditionMatch {
		t.Fatalf("expected VerifyAlreadyPassing + ExactPostconditionMatch, got %+v %v", res, err)
	}
	// 3c. PostconditionImprovedDifferent -> VerifyPostureImproved
	f600 := fBefore
	f600.Mode = posixFileTypeReg | 0o600
	a600 := makeObservedFileSnapshot(host.HostID, host.BootID, "sa-3", now.Add(-1*time.Minute), f600, domain.ControlPass, domain.ControlPass)
	if res, err := VerifyPlanWithOptions(before, a600, plan, VerifyOptions{Now: func() time.Time { return now }}); err != nil || res[0].Status != VerifyPostureImproved {
		t.Fatalf("expected VerifyPostureImproved, got %+v %v", res, err)
	}
	// 3d. PostconditionResourceReplaced -> VerifyResourceReplaced
	fRep := fAfter
	fRep.Inode = 9999
	aRep := makeObservedFileSnapshot(host.HostID, host.BootID, "sa-4", now.Add(-1*time.Minute), fRep, domain.ControlPass, domain.ControlPass)
	if res, err := VerifyPlanWithOptions(before, aRep, plan, VerifyOptions{Now: func() time.Time { return now }}); err != nil || res[0].Status != VerifyResourceReplaced {
		t.Fatalf("expected VerifyResourceReplaced, got %+v %v", res, err)
	}
	// 3e. PostconditionResourceMissing -> VerifyUnknownLostVisibility
	aMiss := cloneSnapshot(after)
	aMiss.Files = nil
	if res, err := VerifyPlanWithOptions(before, &aMiss, plan, VerifyOptions{Now: func() time.Time { return now }}); err != nil || res[0].Status != VerifyUnknownLostVisibility {
		t.Fatalf("expected VerifyUnknownLostVisibility on missing file, got %+v %v", res, err)
	}
	// 3f. PostconditionUnchanged + VerifyFixed -> VerifyIncomparable
	aUnch := makeObservedFileSnapshot(host.HostID, host.BootID, "sa-5", now.Add(-1*time.Minute), fBefore, domain.ControlPass, domain.ControlPass)
	if res, err := VerifyPlanWithOptions(before, aUnch, plan, VerifyOptions{Now: func() time.Time { return now }}); err != nil || res[0].Status != VerifyIncomparable {
		t.Fatalf("expected VerifyIncomparable for unchanged mode claiming PASS, got %+v %v", res, err)
	}

	// 4. Direct Verify() resource-outcome edge cases
	aNoCtrl := cloneSnapshot(after)
	aNoCtrl.ControlResults = nil
	if Verify(aNoCtrlPtr(aNoCtrl), after, act).Status != VerifyUnknownLostVisibility {
		t.Fatal("expected unknown when before control missing")
	}
	if Verify(before, aNoCtrlPtr(aNoCtrl), act).Status != VerifyUnknownLostVisibility {
		t.Fatal("expected unknown when after control missing")
	}
	actNoRID := act
	actNoRID.TargetResourceID = ""
	if Verify(before, after, actNoRID).Status != VerifyUnknownLostVisibility {
		t.Fatal("expected unknown when resource-targeted action lacks TargetResourceID")
	}
	aDupRO := cloneSnapshot(after)
	aDupRO.ControlResults = append([]domain.ControlResult(nil), after.ControlResults...)
	aDupRO.ControlResults[0].ResourceOutcomes = append(aDupRO.ControlResults[0].ResourceOutcomes, aDupRO.ControlResults[0].ResourceOutcomes[0])
	if Verify(before, &aDupRO, act).Status != VerifyUnknownLostVisibility {
		t.Fatal("expected unknown on duplicate resource outcomes")
	}
	aRepRO := cloneSnapshot(after)
	aRepRO.ControlResults = []domain.ControlResult{{
		ID: act.ControlID, Status: domain.ControlPass,
		ResourceOutcomes: []domain.ResourceOutcome{{ResourceID: "different-id", ResourceName: act.TargetResource, Status: domain.ControlPass}},
	}}
	if Verify(before, &aRepRO, act).Status != VerifyResourceReplaced {
		t.Fatal("expected VerifyResourceReplaced via replacement RO")
	}
	aRepDisk := cloneSnapshot(after)
	aRepDisk.ControlResults = []domain.ControlResult{{ID: act.ControlID, Status: domain.ControlPass}}
	aRepDisk.Files = []domain.File{fRep}
	if Verify(before, &aRepDisk, act).Status != VerifyResourceReplaced {
		t.Fatal("expected VerifyResourceReplaced via replaced disk file")
	}
	aUnkRO := cloneSnapshot(after)
	aUnkRO.ControlResults = []domain.ControlResult{{
		ID: act.ControlID, Status: domain.ControlPass,
		ResourceOutcomes: []domain.ResourceOutcome{{ResourceID: act.TargetResourceID, Status: domain.ControlUnknown}},
	}}
	if Verify(before, &aUnkRO, act).Status != VerifyUnknownLostVisibility {
		t.Fatal("expected unknown for ControlUnknown RO")
	}
	aRegRO := cloneSnapshot(after)
	aRegRO.ControlResults = []domain.ControlResult{{
		ID: act.ControlID, Status: domain.ControlFail,
		ResourceOutcomes: []domain.ResourceOutcome{{ResourceID: act.TargetResourceID, Status: domain.ControlFail}},
	}}
	if Verify(bAlready, &aRegRO, act).Status != VerifyRegressed {
		t.Fatal("expected VerifyRegressed for RO PASS -> FAIL")
	}
	aPartRO := cloneSnapshot(after)
	aPartRO.ControlResults = []domain.ControlResult{{
		ID: act.ControlID, Status: domain.ControlFail,
		ResourceOutcomes: []domain.ResourceOutcome{{ResourceID: act.TargetResourceID, Status: domain.ControlPass}},
	}}
	if Verify(before, &aPartRO, act).Status != VerifyPartiallyFixed {
		t.Fatal("expected VerifyPartiallyFixed for RO PASS while aggregate FAIL")
	}

	// 5. ResolveTargetResource legacy metadata observation -> ResourceLegacyLimitedIdentity
	bLegacyMeta := cloneSnapshot(before)
	bLegacyMeta.Observations = append([]domain.Observation(nil), before.Observations...)
	bLegacyMeta.Observations[0].Value = "mode=0666 uid=0 gid=0"
	if r := ResolveTargetResource(&bLegacyMeta, act, true); r.Status != ResourceLegacyLimitedIdentity {
		t.Fatalf("expected ResourceLegacyLimitedIdentity, got %+v", r)
	}
	if sc := VerifyPlannedResourceState(&bLegacyMeta, after, act); sc.PostconditionStatus != PostconditionIncomparable {
		t.Fatalf("expected PostconditionIncomparable for legacy before, got %+v", sc)
	}
	if sc := VerifyPlannedResourceState(before, &bLegacyMeta, act); sc.PostconditionStatus != PostconditionUnknown {
		t.Fatalf("expected PostconditionUnknown for legacy after, got %+v", sc)
	}
}

func aNoCtrlPtr(s domain.Snapshot) *domain.Snapshot { return &s }
