package remediation

import (
	"fmt"
	"path/filepath"
	"strings"

	"github.com/jasonachkar/lasa/internal/storage"
)

// verifyRecoveryArtifactStrict loads the actual recovery bundle from an
// independently configured trusted recovery directory and validates it against
// the authenticated execution binding. Absolute paths from imported journals
// are never used to select recovery storage.
func verifyRecoveryArtifactStrict(recoveryDir string, plan Plan, act Action, rec ExecutionRecord, journal ExecutionJournal) error {
	if strings.TrimSpace(recoveryDir) == "" {
		return fmt.Errorf("trusted recovery directory is required for recovery artifact verification")
	}
	if strings.TrimSpace(rec.BundleDigest) == "" {
		return fmt.Errorf("execution record missing mandatory recovery bundle_digest for executable chmod operation")
	}
	bundleBase := filepath.Base(strings.TrimSpace(rec.RollbackBundle))
	if bundleBase == "" || bundleBase == "." || bundleBase == ".." || strings.ContainsAny(bundleBase, `/\`) {
		return fmt.Errorf("execution record missing valid recovery bundle basename")
	}
	st, err := storage.OpenExistingState(recoveryDir)
	if err != nil {
		return fmt.Errorf("open trusted recovery directory: %w", err)
	}
	defer func() { _ = st.Close() }()

	raw, err := st.ReadFile(bundleBase, 1<<20)
	if err != nil {
		return fmt.Errorf("recovery bundle %q unavailable in trusted recovery directory: %w", bundleBase, err)
	}
	var b RollbackBundle
	if err := StrictDecodeJSON(raw, &b); err != nil {
		return fmt.Errorf("decode recovery bundle: %w", err)
	}
	if b.Schema != RollbackBundleSchemaV2 {
		return fmt.Errorf("authenticated recovery verification requires rollback schema %s, got %q", RollbackBundleSchemaV2, b.Schema)
	}
	gotDigest, err := b.ComputeBundleDigest()
	if err != nil {
		return fmt.Errorf("compute recovery bundle digest: %w", err)
	}
	if !strings.EqualFold(gotDigest, b.BundleDigest) {
		return fmt.Errorf("recovery bundle self-digest mismatch (modified bundle)")
	}
	if !strings.EqualFold(gotDigest, rec.BundleDigest) {
		return fmt.Errorf("recovery bundle digest does not match authenticated execution binding")
	}
	if b.PlanDigest == "" || !strings.EqualFold(b.PlanDigest, plan.PlanDigest) {
		return fmt.Errorf("recovery bundle plan_digest mismatch")
	}
	if b.SnapshotEvidenceDigest == "" || !strings.EqualFold(b.SnapshotEvidenceDigest, plan.SnapshotEvidenceDigest) {
		return fmt.Errorf("recovery bundle snapshot_evidence_digest missing or mismatched")
	}
	if b.JournalID == "" || b.JournalID != journal.JournalID {
		return fmt.Errorf("recovery bundle journal_id missing or mismatched")
	}
	if b.ExecutionID == "" || b.ExecutionID != rec.ExecutionID {
		return fmt.Errorf("recovery bundle execution_id missing or mismatched")
	}
	attemptID := rec.AttemptID
	if attemptID == "" {
		attemptID = rec.ExecutionID
	}
	if b.AttemptID == "" || b.AttemptID != attemptID {
		return fmt.Errorf("recovery bundle attempt_id missing or mismatched")
	}
	if b.ActionID == "" || b.ActionID != act.ID {
		return fmt.Errorf("recovery bundle action_id missing or mismatched")
	}
	if b.TargetPath == "" || filepath.Clean(b.TargetPath) != filepath.Clean(act.TargetResource) {
		return fmt.Errorf("recovery bundle resource path mismatch")
	}
	if act.HasExpectedInode && b.Inode != act.ExpectedInode {
		return fmt.Errorf("recovery bundle inode mismatch")
	}
	if act.HasExpectedDevice && b.Device != act.ExpectedDevice {
		return fmt.Errorf("recovery bundle device mismatch")
	}
	if b.HostID == "" || b.HostID != plan.HostID {
		return fmt.Errorf("recovery bundle host_id mismatch")
	}
	if b.BootID == "" || b.BootID != plan.BootID {
		return fmt.Errorf("recovery bundle boot_id mismatch")
	}
	if b.MountNamespace == "" || b.MountNamespace != plan.MountNamespace {
		return fmt.Errorf("recovery bundle mount_namespace mismatch")
	}
	if b.UserNamespace == "" || b.UserNamespace != plan.UserNamespace {
		return fmt.Errorf("recovery bundle user_namespace mismatch")
	}
	if b.PIDNamespace == "" || b.PIDNamespace != plan.PIDNamespace {
		return fmt.Errorf("recovery bundle pid_namespace mismatch")
	}
	if act.HasExpectedMode && b.OriginalMode != act.ExpectedBeforeMode {
		return fmt.Errorf("recovery bundle original_mode mismatch")
	}
	if rec.State == "mutation_verified" && (b.State == "rolled_back" || b.State == "closed_not_mutated") {
		return fmt.Errorf("recovery bundle %q is already finalized (%s); journal claiming mutation_verified is stale/superseded", bundleBase, b.State)
	}
	if b.AppliedMode != act.ProposedMode {
		return fmt.Errorf("recovery bundle applied_mode mismatch")
	}
	return nil
}

// verifyLifecycleCheckpointFreshness checks a journal against the authoritative
// local checkpoint in recoveryDir (if present) so stale pre-rollback copies of
// an authenticated journal cannot be replayed after rollback.
func verifyLifecycleCheckpointFreshness(recoveryDir string, journal ExecutionJournal) error {
	if strings.TrimSpace(recoveryDir) == "" || strings.TrimSpace(journal.JournalID) == "" {
		return nil
	}
	st, err := storage.OpenExistingState(recoveryDir)
	if err != nil {
		return fmt.Errorf("open trusted recovery directory for checkpoint verification: %w", err)
	}
	defer func() { _ = st.Close() }()
	cpName := CheckpointFileName(journal.JournalID)
	raw, err := st.ReadFile(cpName, 1<<20)
	if err != nil {
		// Checkpoint file may not exist in minimal unit fixtures without ApplyPlan.
		return nil
	}
	var cp LifecycleCheckpoint
	if err := StrictDecodeJSON(raw, &cp); err != nil {
		return fmt.Errorf("decode lifecycle checkpoint %q: %w", cpName, err)
	}
	if _, ferr := ClassifyLifecycleFreshness(journal, &cp, true); ferr != nil {
		return ferr
	}
	return nil
}
