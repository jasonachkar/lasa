package remediation

import (
	"fmt"
	"strings"
	"time"

	"github.com/jasonachkar/lasa/internal/domain"
	"github.com/jasonachkar/lasa/internal/evidence"
)

func loadExecutionJournalReadOnly(path string) (ExecutionJournal, error) {
	raw, err := ReadBoundedFile(path, MaxPlanBytes)
	if err != nil {
		return ExecutionJournal{}, err
	}
	var j ExecutionJournal
	if err := StrictDecodeJSON(raw, &j); err != nil {
		return ExecutionJournal{}, fmt.Errorf("decode execution journal: %w", err)
	}
	if j.Schema != "lasa.remediation-journal/v1" {
		return ExecutionJournal{}, fmt.Errorf("unsupported execution journal schema %q", j.Schema)
	}
	if j.DryRun {
		return ExecutionJournal{}, fmt.Errorf("execution journal was recorded in dry-run mode and does not attest execution")
	}
	return j, nil
}

// correlateExecutionJournalStrict requires all mandatory execution fields and
// rejects first-match ambiguity when multiple verified attempts exist without
// an explicit AttemptID selection.
func correlateExecutionJournalStrict(j ExecutionJournal, plan Plan, act Action, before, after *domain.Snapshot, stateCheck ResourceStateCheck, attemptFilter string) (ExecutionRecord, error) {
	if plan.PlanDigest == "" || !strings.EqualFold(j.PlanDigest, plan.PlanDigest) {
		return ExecutionRecord{}, fmt.Errorf("journal plan_digest %q does not match plan digest %q", j.PlanDigest, plan.PlanDigest)
	}
	if j.HostID == "" || j.HostID != plan.HostID {
		return ExecutionRecord{}, fmt.Errorf("journal host_id %q does not match plan host_id %q", j.HostID, plan.HostID)
	}
	if j.BootID == "" || j.BootID != plan.BootID {
		return ExecutionRecord{}, fmt.Errorf("journal boot_id %q does not match plan boot_id %q", j.BootID, plan.BootID)
	}
	if plan.SnapshotEvidenceDigest != "" && j.SnapshotEvidenceDigest != "" && !strings.EqualFold(j.SnapshotEvidenceDigest, plan.SnapshotEvidenceDigest) {
		return ExecutionRecord{}, fmt.Errorf("journal snapshot_evidence_digest does not match plan")
	}

	var candidates []ExecutionRecord
	attemptIDs := map[string]int{}
	for _, r := range j.Records {
		if r.ActionID != act.ID {
			continue
		}
		if attemptFilter != "" {
			id := r.AttemptID
			if id == "" {
				id = r.ExecutionID
			}
			if id != attemptFilter {
				continue
			}
		}
		candidates = append(candidates, r)
		aid := r.AttemptID
		if aid == "" {
			aid = r.ExecutionID
		}
		if aid != "" {
			attemptIDs[aid]++
		}
	}
	if len(candidates) == 0 {
		return ExecutionRecord{}, fmt.Errorf("no matching execution record for action %s found in journal", act.ID)
	}

	// Prefer terminal mutation_verified records; detect contradictions.
	var verified []ExecutionRecord
	for _, r := range candidates {
		switch r.State {
		case "mutation_verified":
			verified = append(verified, r)
		case "rolled_back", "rollback_verified":
			// Historical apply that was later rolled back cannot establish currently-applied success.
			return ExecutionRecord{}, fmt.Errorf("journal record for %s is in rolled-back state %q; historical apply is not currently applied", act.ID, r.State)
		}
	}
	if len(verified) == 0 {
		// Surface the most informative non-verified state.
		r := candidates[len(candidates)-1]
		return ExecutionRecord{}, fmt.Errorf("journal record for %s has state %q (expected mutation_verified)", act.ID, r.State)
	}
	if len(verified) > 1 && attemptFilter == "" {
		// Multiple verified attempts without selection — ambiguous.
		ids := make([]string, 0, len(verified))
		for _, r := range verified {
			id := r.AttemptID
			if id == "" {
				id = r.ExecutionID
			}
			if id == "" {
				id = r.Timestamp.UTC().Format(time.RFC3339Nano)
			}
			ids = append(ids, id)
		}
		return ExecutionRecord{}, fmt.Errorf("ambiguous journal: %d verified execution attempts for action %s (%v); pass attempt_id to select one", len(verified), act.ID, ids)
	}
	for id, n := range attemptIDs {
		if n > 1 && id != "" {
			// Duplicate records sharing the same attempt identity.
			sameState := true
			var first ExecutionRecord
			count := 0
			for _, r := range verified {
				aid := r.AttemptID
				if aid == "" {
					aid = r.ExecutionID
				}
				if aid != id {
					continue
				}
				count++
				if count == 1 {
					first = r
				} else if r.State != first.State || r.AfterMode != first.AfterMode || r.BeforeMode != first.BeforeMode {
					sameState = false
				}
			}
			if count > 1 && !sameState {
				return ExecutionRecord{}, fmt.Errorf("conflicting verified journal records for attempt %q", id)
			}
			if count > 1 && sameState {
				return ExecutionRecord{}, fmt.Errorf("duplicate journal records for attempt %q", id)
			}
		}
	}

	r := verified[0]
	if r.DryRun {
		return ExecutionRecord{}, fmt.Errorf("journal record for %s is marked dry_run", act.ID)
	}
	if strings.TrimSpace(r.Operation) == "" {
		return ExecutionRecord{}, fmt.Errorf("journal record for %s missing mandatory operation type", act.ID)
	}
	if r.Operation != act.Operation {
		return ExecutionRecord{}, fmt.Errorf("journal operation %q does not match action operation %q", r.Operation, act.Operation)
	}
	if strings.TrimSpace(r.TargetResource) == "" || r.TargetResource != act.TargetResource {
		return ExecutionRecord{}, fmt.Errorf("journal target_resource %q does not match action target %q", r.TargetResource, act.TargetResource)
	}
	if strings.TrimSpace(r.BeforeMode) == "" {
		return ExecutionRecord{}, fmt.Errorf("journal record for %s missing mandatory before_mode", act.ID)
	}
	if !act.HasExpectedMode {
		return ExecutionRecord{}, fmt.Errorf("action %s missing expected_before_mode for journal correlation", act.ID)
	}
	if r.BeforeMode != fmt.Sprintf("%04o", act.ExpectedBeforeMode) {
		return ExecutionRecord{}, fmt.Errorf("journal before_mode %q does not match action expected_before_mode %04o", r.BeforeMode, act.ExpectedBeforeMode)
	}
	if strings.TrimSpace(r.AfterMode) == "" {
		return ExecutionRecord{}, fmt.Errorf("journal record for %s missing mandatory after_mode", act.ID)
	}
	if act.ProposedMode == 0 {
		return ExecutionRecord{}, fmt.Errorf("action %s missing proposed_mode for journal correlation", act.ID)
	}
	if r.AfterMode != fmt.Sprintf("%04o", act.ProposedMode) {
		return ExecutionRecord{}, fmt.Errorf("journal after_mode %q does not match action proposed_mode %04o", r.AfterMode, act.ProposedMode)
	}

	// Resource identity fields are mandatory for filesystem actions.
	if act.ResourceType == "file" || act.ResourceType == "directory" {
		if !r.HasDevice || r.Device == 0 || !r.HasInode || r.Inode == 0 {
			return ExecutionRecord{}, fmt.Errorf("journal record for %s missing mandatory device/inode identity", act.ID)
		}
		if r.Device != act.ExpectedDevice || r.Inode != act.ExpectedInode {
			return ExecutionRecord{}, fmt.Errorf("journal resource identity mismatch (journal dev=%d ino=%d, action dev=%d ino=%d)", r.Device, r.Inode, act.ExpectedDevice, act.ExpectedInode)
		}
		if !r.HasMountID || r.MountID == 0 {
			return ExecutionRecord{}, fmt.Errorf("journal record for %s missing mandatory mount_id", act.ID)
		}
		if act.HasExpectedMountID && r.MountID != act.ExpectedMountID {
			return ExecutionRecord{}, fmt.Errorf("journal mount_id %d does not match action expected_mount_id %d", r.MountID, act.ExpectedMountID)
		}
		if !r.HasUID || !r.HasGID {
			return ExecutionRecord{}, fmt.Errorf("journal record for %s missing mandatory ownership fields", act.ID)
		}
		if act.HasExpectedUID && r.UID != act.ExpectedUID {
			return ExecutionRecord{}, fmt.Errorf("journal uid %d does not match action expected_uid %d", r.UID, act.ExpectedUID)
		}
		if act.HasExpectedGID && r.GID != act.ExpectedGID {
			return ExecutionRecord{}, fmt.Errorf("journal gid %d does not match action expected_gid %d", r.GID, act.ExpectedGID)
		}
		if stateCheck.ActualAfterState != "" && stateCheck.AfterResolution.File != nil {
			af := stateCheck.AfterResolution.File
			if (af.Mode & 0o7777) != act.ProposedMode {
				return ExecutionRecord{}, fmt.Errorf("after snapshot mode %04o does not confirm journal after_mode %s", af.Mode&0o7777, r.AfterMode)
			}
		}
	}

	if r.Timestamp.IsZero() {
		return ExecutionRecord{}, fmt.Errorf("journal record for %s missing execution timestamp", act.ID)
	}
	if r.Timestamp.Before(plan.CreatedAt.Add(-MaxClockSkew)) {
		return ExecutionRecord{}, fmt.Errorf("journal execution timestamp %s precedes plan creation %s", r.Timestamp.UTC().Format(time.RFC3339), plan.CreatedAt.UTC().Format(time.RFC3339))
	}
	if !plan.ExpiresAt.IsZero() && r.Timestamp.After(plan.ExpiresAt.Add(MaxClockSkew)) {
		return ExecutionRecord{}, fmt.Errorf("journal execution timestamp %s is after plan expiration %s", r.Timestamp.UTC().Format(time.RFC3339), plan.ExpiresAt.UTC().Format(time.RFC3339))
	}
	if !r.MutationAttemptedAt.IsZero() && !r.MutationVerifiedAt.IsZero() && r.MutationVerifiedAt.Before(r.MutationAttemptedAt) {
		return ExecutionRecord{}, fmt.Errorf("journal mutation_verified_at precedes mutation_attempted_at")
	}
	if r.Timestamp.Before(before.Completed) {
		return ExecutionRecord{}, fmt.Errorf("journal execution timestamp %s precedes before snapshot %s", r.Timestamp.UTC().Format(time.RFC3339), before.Completed.UTC().Format(time.RFC3339))
	}
	if !after.Completed.After(r.Timestamp) {
		return ExecutionRecord{}, fmt.Errorf("after snapshot %s must be strictly after journal execution timestamp %s", after.Completed.UTC().Format(time.RFC3339), r.Timestamp.UTC().Format(time.RFC3339))
	}
	if stateCheck.AfterResolution.Status == ResourceFound {
		if err := observationAfterExecution(stateCheck.AfterResolution, r.Timestamp); err != nil {
			return ExecutionRecord{}, err
		}
	}
	if strings.TrimSpace(r.BundleDigest) == "" && strings.TrimSpace(r.RollbackBundle) != "" {
		return ExecutionRecord{}, fmt.Errorf("journal record for %s references rollback bundle without bundle_digest binding", act.ID)
	}
	return r, nil
}

func verifyAuthenticatedJournal(opts VerifyOptions, loaded *ExecutionJournal, loadErr error, plan Plan) (status, keyID, detail string, err error) {
	if loadErr != nil {
		return evidence.SigUnsigned, "", fmt.Sprintf("cannot authenticate journal: %v", loadErr), loadErr
	}
	if loaded == nil {
		return evidence.SigUnsigned, "", "execution journal required for authenticated verification", fmt.Errorf("journal required")
	}
	if loaded.EvidenceEnvelope == nil {
		return evidence.SigUnsigned, "", "execution journal has no evidence envelope signature", fmt.Errorf("unsigned journal")
	}
	ts := evidence.TrustStore{Schema: "lasa.evidence-trust-store/v1"}
	if strings.TrimSpace(opts.TrustStoreDir) != "" {
		store, serr := evidence.LoadTrustStore(opts.TrustStoreDir)
		if serr != nil {
			return evidence.SigMalformed, "", serr.Error(), serr
		}
		ts = store
	}
	if strings.TrimSpace(opts.TrustedKeyPath) != "" {
		rec, rerr := evidence.LoadPublicKeyRecord(opts.TrustedKeyPath)
		if rerr != nil {
			return evidence.SigMalformed, "", rerr.Error(), rerr
		}
		ts.Keys = append(ts.Keys, rec)
	}
	if len(ts.Keys) == 0 {
		return evidence.SigUnknownKey, loaded.EvidenceEnvelope.KeyID, "no trusted public keys configured for authenticated verification", fmt.Errorf("no trusted keys")
	}
	vr := evidence.VerifyEnvelope(*loaded.EvidenceEnvelope, evidence.PayloadJournal, ts)
	if !vr.Trusted {
		return vr.Status, vr.KeyID, vr.Detail, fmt.Errorf("%s", vr.Detail)
	}
	// Envelope payload must bind the same plan digest.
	if loaded.EvidenceEnvelope.HostID != "" && loaded.EvidenceEnvelope.HostID != plan.HostID {
		return evidence.SigInvalid, vr.KeyID, "signed envelope host_id does not match plan", fmt.Errorf("host mismatch")
	}
	return vr.Status, vr.KeyID, vr.Detail, nil
}
