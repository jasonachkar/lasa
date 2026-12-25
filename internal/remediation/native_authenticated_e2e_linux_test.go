//go:build linux

package remediation

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/jasonachkar/lasa/internal/assessment"
	fscollector "github.com/jasonachkar/lasa/internal/collector/filesystem"
	"github.com/jasonachkar/lasa/internal/config"
	"github.com/jasonachkar/lasa/internal/domain"
	"github.com/jasonachkar/lasa/internal/evidence"
	"github.com/jasonachkar/lasa/internal/storage"
	"golang.org/x/sys/unix"
)

// TestNativeAuthenticatedRemediationE2E exercises the real ApplyPlan →
// VerifyPlanWithOptions → RollbackWithOptions production path against a
// disposable Linux sandbox using native collector evidence and local host
// identity. It does not manually construct successful mutation journals.
func TestNativeAuthenticatedRemediationE2E(t *testing.T) {
	host, err := ResolveLocalHostIdentity()
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			t.Skipf("native /proc or /etc/machine-id host identity unavailable in this environment: %v", err)
		}
		t.Fatalf("ResolveLocalHostIdentity failed unexpectedly: %v", err)
	}

	root := t.TempDir()
	unitDir := filepath.Join(root, "etc", "systemd", "system")
	if err := os.MkdirAll(unitDir, 0o755); err != nil {
		t.Fatal(err)
	}
	target := filepath.Join(unitDir, "app.service")
	if err := os.WriteFile(target, []byte("[Unit]\nDescription=e2e\n"), 0o666); err != nil {
		t.Fatal(err)
	}
	if err := unix.Chmod(target, 0o666); err != nil {
		t.Fatal(err)
	}

	recoveryDir := filepath.Join(t.TempDir(), "recovery")
	if err := os.MkdirAll(recoveryDir, 0o700); err != nil {
		t.Fatal(err)
	}
	_ = unix.Chmod(recoveryDir, 0o700)

	keyDir := t.TempDir()
	if err := os.Chmod(keyDir, 0o700); err != nil {
		t.Fatal(err)
	}
	trustDir := t.TempDir()
	if err := os.Chmod(trustDir, 0o700); err != nil {
		t.Fatal(err)
	}

	now := time.Now().UTC()
	kp, err := evidence.InitSigningIdentity(keyDir, "native-e2e", false, now)
	if err != nil {
		t.Fatal(err)
	}
	if err := evidence.TrustPublicKey(trustDir, kp.Record); err != nil {
		t.Fatal(err)
	}

	beforeSnap := collectScopedSnapshot(t, root, host, "native-before", now.Add(-2*time.Minute))
	f := findFile(beforeSnap, target)
	if f == nil {
		t.Fatalf("collector did not inventory target %s", target)
	}
	if f.Kind != "service_config" {
		t.Fatalf("expected service_config classification, got %q", f.Kind)
	}
	if f.MountID == 0 || f.FSType == 0 {
		t.Fatalf("native collector missing mount_id (%d) or fs_type (%d) on Linux; strict identity regression", f.MountID, f.FSType)
	}

	results, assess, _ := assessment.Evaluate(beforeSnap, assessment.Options{Baseline: "server"})
	beforeSnap.ControlResults = results
	beforeSnap.Assessment = &assess
	// Aggregate evalZero controls do not emit resource outcomes; bind the
	// failing LASA-FS-002 observation to the concrete inventoried resource so
	// VerifyPlan can enforce exact resource identity.
	bindFS002ResourceOutcome(beforeSnap, findFile(beforeSnap, target), domain.ControlFail)

	plan := Simulate(beforeSnap)
	var actIdx = -1
	for i := range plan.Actions {
		if plan.Actions[i].TargetResource == filepath.Clean(target) && plan.Actions[i].ControlID == "LASA-FS-002" {
			actIdx = i
			break
		}
	}
	if actIdx < 0 {
		t.Fatalf("expected Simulate to emit a bound LASA-FS-002 chmod action for %s; actions=%d", target, len(plan.Actions))
	}
	// Production default policy correctly keeps disposable sandbox paths
	// recommendation-only. The isolated harness explicitly scopes
	// AllowTestSandbox + AllowedRoot so the same bound action can execute.
	pol := TrustedOperationPolicy{AllowedRoot: root, AllowTestSandbox: true}
	plan.Actions[actIdx].Executable = true
	plan.Actions[actIdx].RecommendationOnly = false
	plan.Actions[actIdx].Operation = OpChmodFile
	plan.Actions[actIdx].RiskTier = "low"
	if err := ValidateTargetPathPolicy(pol, plan.Actions[actIdx]); err != nil {
		t.Fatalf("sandbox policy rejected bound action: %v", err)
	}
	act := &plan.Actions[actIdx]
	d, err := plan.ComputeDigest()
	if err != nil {
		t.Fatal(err)
	}
	plan.PlanDigest = d
	recs, err := ApplyPlan(plan, ApplyOptions{
		LocalHost:                    &host,
		ApprovedDigest:               plan.PlanDigest,
		DryRun:                       false,
		RecoveryDir:                  recoveryDir,
		Policy:                       pol,
		SigningKeyDir:                keyDir,
		RequireAuthenticatedEvidence: true,
		Now:                          func() time.Time { return time.Now().UTC() },
	})
	if err != nil {
		t.Fatalf("ApplyPlan failed: %v", err)
	}
	var applied *ExecutionRecord
	for i := range recs {
		if recs[i].State == "mutation_verified" && recs[i].TargetResource == filepath.Clean(target) {
			applied = &recs[i]
			break
		}
	}
	if applied == nil {
		t.Fatalf("expected mutation_verified for %s, got %+v", target, recs)
	}
	var stAfter unix.Stat_t
	if err := unix.Lstat(target, &stAfter); err != nil {
		t.Fatal(err)
	}
	if stAfter.Mode&0o7777 != act.ProposedMode {
		t.Fatalf("on-disk mode %04o != proposed %04o", stAfter.Mode&0o7777, act.ProposedMode)
	}

	// Reload durable journal from recovery storage (not the in-memory copy).
	st, err := storage.OpenState(recoveryDir)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = st.Close() }()
	journalBase := filepath.Base(applied.JournalPath)
	jRaw, err := st.ReadFile(journalBase, 2<<20)
	if err != nil {
		t.Fatalf("reload journal: %v", err)
	}
	var journal ExecutionJournal
	if err := StrictDecodeJSON(jRaw, &journal); err != nil {
		t.Fatal(err)
	}
	if len(journal.Events) < 6 {
		t.Fatalf("expected complete lifecycle events, got %d", len(journal.Events))
	}
	if journal.EvidenceEnvelope == nil {
		t.Fatal("expected signed journal envelope")
	}

	afterSnap := collectScopedSnapshot(t, root, host, "native-after", time.Now().UTC())
	afterResults, afterAssess, _ := assessment.Evaluate(afterSnap, assessment.Options{Baseline: "server"})
	afterSnap.ControlResults = afterResults
	afterSnap.Assessment = &afterAssess
	// Preserve policy fingerprint continuity with the plan/before assessment.
	if beforeSnap.Assessment != nil && afterSnap.Assessment != nil {
		afterSnap.Assessment.PolicyFingerprint = beforeSnap.Assessment.PolicyFingerprint
		afterSnap.Assessment.PolicyFingerprintVersion = beforeSnap.Assessment.PolicyFingerprintVersion
		afterSnap.Assessment.Baseline = beforeSnap.Assessment.Baseline
	}
	bindFS002ResourceOutcome(afterSnap, findFile(afterSnap, target), domain.ControlPass)

	verifyRes, err := VerifyPlanWithOptions(beforeSnap, afterSnap, plan, VerifyOptions{
		ActionFilter:         act.ID,
		JournalPath:          filepath.Join(recoveryDir, journalBase),
		RequireAuthenticated: true,
		TrustStoreDir:        trustDir,
		RecoveryDir:          recoveryDir,
		MinAssurance:         "authenticated",
		Now:                  func() time.Time { return time.Now().UTC() },
	})
	if err != nil {
		t.Fatalf("VerifyPlanWithOptions: %v", err)
	}
	if len(verifyRes) != 1 {
		t.Fatalf("expected 1 verify result, got %d", len(verifyRes))
	}
	vr := verifyRes[0]
	if vr.TargetResourceID == "" || vr.TargetResourceID != act.TargetResourceID {
		t.Fatalf("resource identity mismatch: got %q want %q", vr.TargetResourceID, act.TargetResourceID)
	}
	if !vr.ExactPostconditionMatch {
		t.Fatalf("exact postcondition not established: %+v", vr)
	}
	if vr.Decision.SignatureTrusted != DimVerified {
		t.Fatalf("signature not trusted: %+v", vr.Decision)
	}
	if vr.Decision.LifecycleVerified != DimVerified {
		t.Fatalf("lifecycle not verified: %+v", vr.Decision)
	}
	if vr.Decision.RecoveryBindingVerified != DimVerified {
		t.Fatalf("recovery binding not verified: %+v", vr.Decision)
	}
	if vr.Status != VerifyAuthenticated {
		t.Fatalf("expected authenticated verification status, got %s (%s) decision=%+v limitations=%v", vr.Status, vr.Detail, vr.Decision, vr.Limitations)
	}

	rbRec, err := RollbackWithOptions(applied.RollbackBundle, RollbackOptions{
		LocalHost:     &host,
		RecoveryDir:   recoveryDir,
		Policy:        pol,
		SigningKeyDir: keyDir,
		TrustStoreDir: trustDir,
		Now:           func() time.Time { return time.Now().UTC() },
	})
	if err != nil {
		t.Fatalf("RollbackWithOptions: %v", err)
	}
	if rbRec.State != "rollback_verified" {
		t.Fatalf("expected rollback_verified, got %+v", rbRec)
	}
	var stRestored unix.Stat_t
	if err := unix.Lstat(target, &stRestored); err != nil {
		t.Fatal(err)
	}
	if stRestored.Mode&0o7777 != 0o666 {
		t.Fatalf("restored mode %04o != 0666", stRestored.Mode&0o7777)
	}

	jRaw2, err := st.ReadFile(journalBase, 2<<20)
	if err != nil {
		t.Fatal(err)
	}
	var journalAfterRB ExecutionJournal
	if err := StrictDecodeJSON(jRaw2, &journalAfterRB); err != nil {
		t.Fatal(err)
	}
	ts := evidence.TrustStore{Schema: "lasa.evidence-trust-store/v1", Keys: []evidence.PublicKeyRecord{kp.Record}}
	authRB, authVR, err := AuthenticateJournal(journalAfterRB, ts)
	if err != nil || !authVR.Trusted {
		t.Fatalf("authenticate rollback journal: %v %+v", err, authVR)
	}
	head := DerivedAttemptState(authRB, applied.AttemptID)
	if head != "rollback_verified" {
		t.Fatalf("authoritative lifecycle head after rollback = %q", head)
	}

	// Historical mutation journal must not satisfy current-state freshness after rollback.
	cpRaw, err := st.ReadFile(CheckpointFileName(journal.JournalID), 1<<20)
	if err != nil {
		t.Fatalf("load lifecycle checkpoint: %v", err)
	}
	var cp LifecycleCheckpoint
	if err := StrictDecodeJSON(cpRaw, &cp); err != nil {
		t.Fatal(err)
	}
	class, ferr := ClassifyLifecycleFreshness(journal, &cp, true)
	if class != FreshnessStale && class != FreshnessSuperseded {
		t.Fatalf("expected stale/superseded freshness for pre-rollback journal, got %s err=%v", class, ferr)
	}

	if _, err := RollbackWithOptions(applied.RollbackBundle, RollbackOptions{
		LocalHost: &host, RecoveryDir: recoveryDir, Policy: pol,
		SigningKeyDir: keyDir, TrustStoreDir: trustDir,
	}); err == nil || !strings.Contains(err.Error(), "replay rejected") {
		t.Fatalf("expected replay protection after rollback, got %v", err)
	}
}

func TestSignerContinuationRejectedWithoutSuccessorAuth(t *testing.T) {
	host, err := ResolveLocalHostIdentity()
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			t.Skipf("native /proc or /etc/machine-id host identity unavailable in this environment: %v", err)
		}
		t.Fatalf("ResolveLocalHostIdentity failed unexpectedly: %v", err)
	}
	root := t.TempDir()
	unitDir := filepath.Join(root, "etc", "systemd", "system")
	if err := os.MkdirAll(unitDir, 0o755); err != nil {
		t.Fatal(err)
	}
	target := filepath.Join(unitDir, "cont.service")
	if err := os.WriteFile(target, []byte("x\n"), 0o666); err != nil {
		t.Fatal(err)
	}
	_ = unix.Chmod(target, 0o666)

	recoveryDir := filepath.Join(t.TempDir(), "recovery")
	_ = os.MkdirAll(recoveryDir, 0o700)
	_ = unix.Chmod(recoveryDir, 0o700)

	now := time.Now().UTC()
	keyDirA := t.TempDir()
	keyDirB := t.TempDir()
	_ = os.Chmod(keyDirA, 0o700)
	_ = os.Chmod(keyDirB, 0o700)
	kpA, err := evidence.InitSigningIdentity(keyDirA, "signer-a", false, now)
	if err != nil {
		t.Fatal(err)
	}
	kpB, err := evidence.InitSigningIdentity(keyDirB, "signer-b", false, now)
	if err != nil {
		t.Fatal(err)
	}
	trustDir := t.TempDir()
	_ = os.Chmod(trustDir, 0o700)
	if err := evidence.TrustPublicKey(trustDir, kpA.Record); err != nil {
		t.Fatal(err)
	}
	if err := evidence.TrustPublicKey(trustDir, kpB.Record); err != nil {
		t.Fatal(err)
	}

	beforeSnap := collectScopedSnapshot(t, root, host, "cont-before", now.Add(-time.Minute))
	results, assess, _ := assessment.Evaluate(beforeSnap, assessment.Options{Baseline: "server"})
	beforeSnap.ControlResults = results
	beforeSnap.Assessment = &assess
	plan := Simulate(beforeSnap)
	var actIdx = -1
	for i := range plan.Actions {
		if plan.Actions[i].TargetResource == filepath.Clean(target) && plan.Actions[i].ControlID == "LASA-FS-002" {
			actIdx = i
			break
		}
	}
	if actIdx < 0 {
		t.Fatalf("expected bound LASA-FS-002 action for continuation test")
	}
	pol := TrustedOperationPolicy{AllowedRoot: root, AllowTestSandbox: true}
	plan.Actions[actIdx].Executable = true
	plan.Actions[actIdx].RecommendationOnly = false
	plan.Actions[actIdx].Operation = OpChmodFile
	plan.Actions[actIdx].RiskTier = "low"
	plan.PlanDigest, _ = plan.ComputeDigest()
	recs, err := ApplyPlan(plan, ApplyOptions{
		LocalHost: &host, ApprovedDigest: plan.PlanDigest, DryRun: false,
		RecoveryDir: recoveryDir, Policy: pol, SigningKeyDir: keyDirA,
		RequireAuthenticatedEvidence: true,
	})
	if err != nil {
		t.Fatalf("apply with signer A failed: %v %+v", err, recs)
	}
	var applied *ExecutionRecord
	for i := range recs {
		if recs[i].State == "mutation_verified" && recs[i].RollbackBundle != "" {
			applied = &recs[i]
			break
		}
	}
	if applied == nil {
		t.Fatalf("expected applied mutation record, got %+v", recs)
	}

	_, err = RollbackWithOptions(applied.RollbackBundle, RollbackOptions{
		LocalHost: &host, RecoveryDir: recoveryDir, Policy: pol,
		SigningKeyDir: keyDirB, TrustStoreDir: trustDir,
	})
	if err == nil || !strings.Contains(err.Error(), "successor authorization") {
		t.Fatalf("expected successor authorization rejection, got %v", err)
	}
}

func collectScopedSnapshot(t *testing.T, root string, host HostBinding, scanID string, completed time.Time) *domain.Snapshot {
	t.Helper()
	cfg := config.Default()
	cfg.Roots = []string{root}
	cfg.MaxDepth = 8
	cfg.MaxFiles = 4096
	batch := (fscollector.Collector{Config: cfg, HostID: host.HostID}).Collect(context.Background())
	if len(batch.Files) == 0 {
		t.Fatal("native filesystem collector returned no files")
	}
	for _, obs := range batch.Observations {
		if obs.At.After(completed) {
			completed = obs.At
		}
	}
	snap := &domain.Snapshot{
		ScanID: scanID, Profile: "deep", Completed: completed,
		Host: domain.Host{
			ID: host.HostID, BootID: host.BootID, OS: "linux",
			Scope:          "Host Linux scan",
			MountNamespace: host.MountNamespace,
			UserNamespace:  host.UserNamespace,
			PIDNamespace:   host.PIDNamespace,
		},
		Platform:     &domain.PlatformInfo{Environment: "native"},
		Coverage:     []domain.Coverage{{Collector: "filesystem", Complete: true, Attempted: batch.Coverage.Attempted, Successful: batch.Coverage.Successful}},
		Files:        batch.Files,
		Observations: batch.Observations,
	}
	// Align mount namespace on files with local host identity for plan binding.
	for i := range snap.Files {
		if snap.Files[i].MountNamespace == "" {
			snap.Files[i].MountNamespace = host.MountNamespace
		}
	}
	return snap
}

func findFile(snap *domain.Snapshot, target string) *domain.File {
	clean := filepath.Clean(target)
	for i := range snap.Files {
		if filepath.Clean(snap.Files[i].Path) == clean {
			return &snap.Files[i]
		}
	}
	return nil
}

func bindFS002ResourceOutcome(snap *domain.Snapshot, f *domain.File, status domain.ControlStatus) {
	if snap == nil || f == nil {
		return
	}
	rid := domain.Hash(snap.Host.ID, "file", f.MountNamespace, fmt.Sprintf("%d:%d", f.Device, f.Inode), f.Path)
	for i := range snap.ControlResults {
		if snap.ControlResults[i].ID != "LASA-FS-002" {
			continue
		}
		snap.ControlResults[i].Status = status
		snap.ControlResults[i].ResourceOutcomes = []domain.ResourceOutcome{{
			ResourceID: rid, ResourceType: "file", ResourceName: f.Path, Status: status,
		}}
		return
	}
	snap.ControlResults = append(snap.ControlResults, domain.ControlResult{
		ID: "LASA-FS-002", Status: status,
		ResourceOutcomes: []domain.ResourceOutcome{{
			ResourceID: rid, ResourceType: "file", ResourceName: f.Path, Status: status,
		}},
	})
}

// TestFullProductionPathRemediationWithoutManualOverride exercises the full
// isolated production lifecycle without calling bindFS002ResourceOutcome or
// manually overriding any evaluated control results:
//
// Native collection -> real assessment.Evaluate -> signed before snapshot ->
// plan generation -> approval -> actual permitted mutation -> independent
// native recollection -> real assessment.Evaluate -> signed after snapshot ->
// end-to-end authenticated verification -> rollback -> final independent
// native recollection -> real assessment.Evaluate confirming FAIL returns.
func TestFullProductionPathRemediationWithoutManualOverride(t *testing.T) {
	host, err := ResolveLocalHostIdentity()
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			t.Skipf("native /proc or /etc/machine-id host identity unavailable in this environment: %v", err)
		}
		t.Fatalf("ResolveLocalHostIdentity failed unexpectedly: %v", err)
	}

	root := t.TempDir()
	unitDir := filepath.Join(root, "etc", "systemd", "system")
	if err := os.MkdirAll(unitDir, 0o755); err != nil {
		t.Fatal(err)
	}
	target := filepath.Join(unitDir, "prod-e2e.service")
	if err := os.WriteFile(target, []byte("[Unit]\nDescription=prod-e2e\n"), 0o666); err != nil {
		t.Fatal(err)
	}
	if err := unix.Chmod(target, 0o666); err != nil {
		t.Fatal(err)
	}

	recoveryDir := filepath.Join(t.TempDir(), "recovery")
	if err := os.MkdirAll(recoveryDir, 0o700); err != nil {
		t.Fatal(err)
	}
	_ = unix.Chmod(recoveryDir, 0o700)

	keyDir := t.TempDir()
	if err := os.Chmod(keyDir, 0o700); err != nil {
		t.Fatal(err)
	}
	trustDir := t.TempDir()
	if err := os.Chmod(trustDir, 0o700); err != nil {
		t.Fatal(err)
	}

	now := time.Now().UTC()
	kp, err := evidence.InitSigningIdentity(keyDir, "native-prod-e2e", false, now)
	if err != nil {
		t.Fatal(err)
	}
	if err := evidence.TrustPublicKey(trustDir, kp.Record); err != nil {
		t.Fatal(err)
	}

	// 1. Native collection + REAL assessment.Evaluate (ZERO manual overrides).
	beforeSnap := collectScopedSnapshot(t, root, host, "prod-before", now.Add(-2*time.Minute))
	beforeResults, beforeAssess, _ := assessment.Evaluate(beforeSnap, assessment.Options{Baseline: "server"})
	beforeSnap.ControlResults = beforeResults
	beforeSnap.Assessment = &beforeAssess

	var beforeFS002 *domain.ControlResult
	for i := range beforeSnap.ControlResults {
		if beforeSnap.ControlResults[i].ID == "LASA-FS-002" {
			beforeFS002 = &beforeSnap.ControlResults[i]
			break
		}
	}
	if beforeFS002 == nil || beforeFS002.Status != domain.ControlFail {
		t.Fatalf("expected native assessment.Evaluate to produce LASA-FS-002 FAIL, got %+v", beforeFS002)
	}
	if len(beforeFS002.ResourceOutcomes) == 0 {
		t.Fatalf("expected native assessment.Evaluate to populate LASA-FS-002 ResourceOutcomes without manual override")
	}
	signSnapshotManifestForTest(t, beforeSnap, kp, now.Add(-90*time.Second))

	// 2. Plan generation + explicit approval.
	plan := Simulate(beforeSnap)
	actIdx := -1
	for i := range plan.Actions {
		if plan.Actions[i].TargetResource == filepath.Clean(target) && plan.Actions[i].ControlID == "LASA-FS-002" {
			actIdx = i
			break
		}
	}
	if actIdx < 0 {
		t.Fatalf("Simulate did not emit LASA-FS-002 action for %s", target)
	}
	pol := TrustedOperationPolicy{AllowedRoot: root, AllowTestSandbox: true}
	plan.Actions[actIdx].Executable = true
	plan.Actions[actIdx].RecommendationOnly = false
	plan.Actions[actIdx].Operation = OpChmodFile
	plan.Actions[actIdx].RiskTier = "low"
	act := &plan.Actions[actIdx]
	d, err := plan.ComputeDigest()
	if err != nil {
		t.Fatal(err)
	}
	plan.PlanDigest = d

	// 3. Real permitted mutation.
	recs, err := ApplyPlan(plan, ApplyOptions{
		LocalHost:                    &host,
		ApprovedDigest:               plan.PlanDigest,
		DryRun:                       false,
		RecoveryDir:                  recoveryDir,
		Policy:                       pol,
		SigningKeyDir:                keyDir,
		RequireAuthenticatedEvidence: true,
		Now:                          func() time.Time { return time.Now().UTC() },
	})
	if err != nil {
		t.Fatalf("ApplyPlan: %v", err)
	}
	var applied *ExecutionRecord
	for i := range recs {
		if recs[i].State == "mutation_verified" && recs[i].TargetResource == filepath.Clean(target) {
			applied = &recs[i]
			break
		}
	}
	if applied == nil {
		t.Fatalf("expected mutation_verified, got %+v", recs)
	}

	// 4. Independent native recollection + REAL assessment.Evaluate (ZERO overrides).
	afterTime := time.Now().UTC()
	afterSnap := collectScopedSnapshot(t, root, host, "prod-after", afterTime)
	afterResults, afterAssess, _ := assessment.Evaluate(afterSnap, assessment.Options{Baseline: "server"})
	afterSnap.ControlResults = afterResults
	afterSnap.Assessment = &afterAssess

	var afterFS002 *domain.ControlResult
	for i := range afterSnap.ControlResults {
		if afterSnap.ControlResults[i].ID == "LASA-FS-002" {
			afterFS002 = &afterSnap.ControlResults[i]
			break
		}
	}
	if afterFS002 == nil || afterFS002.Status != domain.ControlPass {
		t.Fatalf("expected native assessment.Evaluate after mutation to produce LASA-FS-002 PASS, got %+v", afterFS002)
	}
	if len(afterFS002.ResourceOutcomes) == 0 || afterFS002.ResourceOutcomes[0].Status != domain.ControlPass {
		t.Fatalf("expected native LASA-FS-002 ResourceOutcomes PASS, got %+v", afterFS002.ResourceOutcomes)
	}
	signSnapshotManifestForTest(t, afterSnap, kp, afterTime)

	// 5. End-to-end authenticated verification (requires journal + BOTH snapshot manifests).
	journalPath := filepath.Join(recoveryDir, filepath.Base(applied.JournalPath))
	verifyRes, err := VerifyPlanWithOptions(beforeSnap, afterSnap, plan, VerifyOptions{
		ActionFilter:                 act.ID,
		JournalPath:                  journalPath,
		RequireAuthenticated:         true,
		RequireEndToEndAuthenticated: true,
		TrustStoreDir:                trustDir,
		RecoveryDir:                  recoveryDir,
		MinAssurance:                 "end_to_end_authenticated",
		Now:                          func() time.Time { return time.Now().UTC() },
	})
	if err != nil {
		t.Fatalf("VerifyPlanWithOptions (end_to_end_authenticated): %v", err)
	}
	if len(verifyRes) != 1 {
		t.Fatalf("expected 1 verify result, got %d", len(verifyRes))
	}
	vr := verifyRes[0]
	if vr.Status != VerifyAuthenticated {
		t.Fatalf("expected VerifyAuthenticated, got %s (%s) decision=%+v lims=%v", vr.Status, vr.Detail, vr.Decision, vr.Limitations)
	}
	if vr.Decision.BeforeSnapshotSignatureTrusted != DimVerified || vr.Decision.AfterSnapshotSignatureTrusted != DimVerified || vr.Decision.SnapshotSignatureTrusted != DimVerified {
		t.Fatalf("expected both snapshot signatures verified, got %+v", vr.Decision)
	}
	if vr.Decision.EndToEndAuthenticated != DimVerified || vr.Decision.VerificationScopeClass != ScopeClassEndToEndAuthenticated {
		t.Fatalf("expected end_to_end_authenticated verified, got e2e=%s class=%s", vr.Decision.EndToEndAuthenticated, vr.Decision.VerificationScopeClass)
	}

	// 5b. Negative check: stripping after-snapshot signature must FAIL end_to_end_authenticated.
	unsignedAfter := *afterSnap
	unsignedAfter.EvidenceManifest = nil
	resPartial, err := VerifyPlanWithOptions(beforeSnap, &unsignedAfter, plan, VerifyOptions{
		ActionFilter:                 act.ID,
		JournalPath:                  journalPath,
		RequireEndToEndAuthenticated: true,
		TrustStoreDir:                trustDir,
		RecoveryDir:                  recoveryDir,
		MinAssurance:                 "end_to_end_authenticated",
		Now:                          func() time.Time { return time.Now().UTC() },
	})
	if err != nil {
		t.Fatalf("VerifyPlanWithOptions (partial snapshot): %v", err)
	}
	if resPartial[0].Status == VerifyAuthenticated || resPartial[0].Decision.EndToEndAuthenticated == DimVerified {
		t.Fatalf("partial snapshot signature must NOT satisfy end_to_end_authenticated: %+v", resPartial[0])
	}
	if resPartial[0].Decision.SnapshotSignatureTrusted != DimLimited || resPartial[0].Decision.AfterSnapshotSignatureTrusted != DimUnauthenticated {
		t.Fatalf("expected SnapshotSignatureTrusted=limited After=unauthenticated, got %+v", resPartial[0].Decision)
	}

	// 6. Rollback + final independent native recollection + REAL assessment.Evaluate.
	rbRec, err := RollbackWithOptions(applied.RollbackBundle, RollbackOptions{
		LocalHost:     &host,
		RecoveryDir:   recoveryDir,
		Policy:        pol,
		SigningKeyDir: keyDir,
		TrustStoreDir: trustDir,
		Now:           func() time.Time { return time.Now().UTC() },
	})
	if err != nil {
		t.Fatalf("RollbackWithOptions: %v", err)
	}
	if rbRec.State != "rollback_verified" {
		t.Fatalf("expected rollback_verified, got %+v", rbRec)
	}

	finalSnap := collectScopedSnapshot(t, root, host, "prod-after-rollback", time.Now().UTC())
	finalResults, finalAssess, _ := assessment.Evaluate(finalSnap, assessment.Options{Baseline: "server"})
	finalSnap.ControlResults = finalResults
	finalSnap.Assessment = &finalAssess
	var finalFS002 *domain.ControlResult
	for i := range finalSnap.ControlResults {
		if finalSnap.ControlResults[i].ID == "LASA-FS-002" {
			finalFS002 = &finalSnap.ControlResults[i]
			break
		}
	}
	if finalFS002 == nil || finalFS002.Status != domain.ControlFail {
		t.Fatalf("expected native assessment.Evaluate after rollback to return LASA-FS-002 FAIL, got %+v", finalFS002)
	}
}
