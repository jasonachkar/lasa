//go:build linux

package remediation

import (
	"encoding/json"
	"fmt"
	"os"
	"time"

	"golang.org/x/sys/unix"
)

// ApplyPlan executes ONLY allowlisted, reversible, descriptor-pinned low-risk
// operations from a validated, host-bound, explicitly approved Plan.
// High-risk or recommendation-only actions are strictly skipped.
func ApplyPlan(p Plan, opts ApplyOptions) ([]ExecutionRecord, error) {
	if err := ValidatePlan(p, opts); err != nil {
		return nil, err
	}
	nowFn := opts.Now
	if nowFn == nil {
		nowFn = time.Now
	}

	var records []ExecutionRecord
	for _, a := range p.Actions {
		now := nowFn().UTC()
		if !a.Executable || a.RecommendationOnly || a.Operation == OpRecommendationOnly {
			records = append(records, ExecutionRecord{
				ActionID:       a.ID,
				Operation:      a.Operation,
				TargetResource: a.TargetResource,
				DryRun:         opts.DryRun,
				Status:         "skipped_recommendation_only",
				Timestamp:      now,
				Detail:         "operation is recommendation-only and never auto-mutated by LASA",
			})
			continue
		}
		rec, err := applyDescriptorChmod(p, a, opts, now)
		records = append(records, rec)
		if err != nil {
			return records, err
		}
	}
	return records, nil
}

func applyDescriptorChmod(p Plan, a Action, opts ApplyOptions, now time.Time) (ExecutionRecord, error) {
	rec := ExecutionRecord{
		ActionID:       a.ID,
		Operation:      a.Operation,
		TargetResource: a.TargetResource,
		DryRun:         opts.DryRun,
		Timestamp:      now,
	}

	// Open with O_NOFOLLOW | O_CLOEXEC (and O_DIRECTORY for dirs) to prevent symlink races!
	flags := unix.O_RDONLY | unix.O_NOFOLLOW | unix.O_CLOEXEC
	if a.Operation == OpChmodDir {
		flags |= unix.O_DIRECTORY
	}
	fd, err := unix.Open(a.TargetResource, flags, 0)
	if err != nil {
		rec.Status = "rejected"
		rec.Detail = fmt.Sprintf("safe descriptor open (O_NOFOLLOW) failed: %v", err)
		return rec, fmt.Errorf("action %s: %s", a.ID, rec.Detail)
	}
	defer func() { _ = unix.Close(fd) }()

	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil {
		rec.Status = "rejected"
		rec.Detail = fmt.Sprintf("fstat failed: %v", err)
		return rec, fmt.Errorf("action %s: %s", a.ID, rec.Detail)
	}
	// Enforce exact inode, device, file kind, and before-mode preconditions (detects resource replacement/drift).
	if a.Operation == OpChmodFile && st.Mode&unix.S_IFMT != unix.S_IFREG {
		rec.Status = "rejected"
		rec.Detail = "target is no longer a regular file"
		return rec, fmt.Errorf("action %s: %s", a.ID, rec.Detail)
	}
	if st.Ino != a.ExpectedInode || (a.ExpectedDevice != 0 && uint64(st.Dev) != a.ExpectedDevice) {
		rec.Status = "rejected"
		rec.Detail = fmt.Sprintf("resource replacement detected (expected ino=%d dev=%d, actual ino=%d dev=%d)", a.ExpectedInode, a.ExpectedDevice, st.Ino, uint64(st.Dev))
		return rec, fmt.Errorf("action %s: %s", a.ID, rec.Detail)
	}
	curMode := st.Mode & 0o7777
	rec.BeforeMode = fmt.Sprintf("%04o", curMode)
	if curMode != a.ExpectedBeforeMode {
		rec.Status = "rejected"
		rec.Detail = fmt.Sprintf("before-state drift detected (expected mode %04o, actual %04o)", a.ExpectedBeforeMode, curMode)
		return rec, fmt.Errorf("action %s: %s", a.ID, rec.Detail)
	}

	if opts.DryRun {
		rec.Status = "dry_run_ok"
		rec.AfterMode = fmt.Sprintf("%04o", a.ProposedMode)
		rec.Detail = fmt.Sprintf("preconditions verified; would fchmod %s from %04o to %04o", a.TargetResource, curMode, a.ProposedMode)
		return rec, nil
	}

	// Create private recovery bundle BEFORE mutating the resource.
	bundle := RollbackBundle{
		Schema:       "lasa.remediation-rollback/v1",
		PlanDigest:   p.PlanDigest,
		HostID:       p.HostID,
		ActionID:     a.ID,
		Operation:    a.Operation,
		TargetPath:   a.TargetResource,
		Inode:        st.Ino,
		Device:       uint64(st.Dev),
		OriginalMode: curMode,
		AppliedMode:  a.ProposedMode,
		CreatedAt:    now,
	}
	bundlePath, err := saveRollbackBundle(opts.RecoveryDir, bundle)
	if err != nil {
		rec.Status = "rejected"
		rec.Detail = fmt.Sprintf("failed to persist private rollback bundle: %v", err)
		return rec, fmt.Errorf("action %s: %s", a.ID, rec.Detail)
	}
	rec.RollbackBundle = bundlePath

	// Apply bounded permission change on the pinned file descriptor (zero TOCTOU).
	if err := unix.Fchmod(fd, a.ProposedMode); err != nil {
		rec.Status = "rejected"
		rec.Detail = fmt.Sprintf("fchmod failed: %v", err)
		return rec, fmt.Errorf("action %s: %s", a.ID, rec.Detail)
	}

	// Post-mutation verification on the pinned descriptor.
	var post unix.Stat_t
	if err := unix.Fstat(fd, &post); err != nil || (post.Mode&0o7777) != a.ProposedMode {
		_ = unix.Fchmod(fd, curMode)
		rec.Status = "rolled_back"
		rec.Detail = "post-mutation verification failed; rolled back to original mode"
		return rec, fmt.Errorf("action %s: %s", a.ID, rec.Detail)
	}
	rec.Status = "applied_verified"
	rec.AfterMode = fmt.Sprintf("%04o", post.Mode&0o7777)
	rec.Detail = fmt.Sprintf("verified fchmod %s (%04o -> %04o); rollback saved at %s", a.TargetResource, curMode, a.ProposedMode, bundlePath)
	return rec, nil
}

// Rollback restores a previously applied low-risk operation using its private
// RollbackBundle after verifying inode and device identity via O_NOFOLLOW.
func Rollback(bundlePath string) (ExecutionRecord, error) {
	raw, err := os.ReadFile(bundlePath) // #nosec G304 -- explicitly operator-supplied rollback bundle
	if err != nil {
		return ExecutionRecord{}, err
	}
	var b RollbackBundle
	if err := json.Unmarshal(raw, &b); err != nil {
		return ExecutionRecord{}, fmt.Errorf("decode rollback bundle: %w", err)
	}
	if b.Schema != "lasa.remediation-rollback/v1" {
		return ExecutionRecord{}, fmt.Errorf("unsupported rollback bundle schema %q", b.Schema)
	}
	flags := unix.O_RDONLY | unix.O_NOFOLLOW | unix.O_CLOEXEC
	if b.Operation == OpChmodDir {
		flags |= unix.O_DIRECTORY
	}
	fd, err := unix.Open(b.TargetPath, flags, 0)
	if err != nil {
		return ExecutionRecord{}, fmt.Errorf("rollback open %s: %w", b.TargetPath, err)
	}
	defer func() { _ = unix.Close(fd) }()
	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil {
		return ExecutionRecord{}, err
	}
	if st.Ino != b.Inode || uint64(st.Dev) != b.Device {
		return ExecutionRecord{}, fmt.Errorf("rollback refused: target %s inode/device changed", b.TargetPath)
	}
	if err := unix.Fchmod(fd, b.OriginalMode); err != nil {
		return ExecutionRecord{}, fmt.Errorf("rollback fchmod %s: %w", b.TargetPath, err)
	}
	return ExecutionRecord{
		ActionID:       b.ActionID,
		Operation:      b.Operation,
		TargetResource: b.TargetPath,
		Status:         "rolled_back",
		BeforeMode:     fmt.Sprintf("%04o", st.Mode&0o7777),
		AfterMode:      fmt.Sprintf("%04o", b.OriginalMode),
		RollbackBundle: bundlePath,
		Timestamp:      time.Now().UTC(),
		Detail:         fmt.Sprintf("restored %s to original mode %04o", b.TargetPath, b.OriginalMode),
	}, nil
}
