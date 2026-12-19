//go:build linux

package remediation

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/jasonachkar/lasa/internal/evidence"
	linux "github.com/jasonachkar/lasa/internal/platform/linux"
	"github.com/jasonachkar/lasa/internal/storage"
	"golang.org/x/sys/unix"
)

// Supported filesystem magic numbers for low-risk permission remediation.
var allowedFSMagic = map[int64]bool{
	0xef53:     true, // EXT2/3/4
	0x58465342: true, // XFS
	0x9123683e: true, // BTRFS
	0x01021994: true, // TMPFS (for disposable sandboxes)
	0x794c7630: true, // OVERLAYFS (container rootfs)
}

// Test-only fault-injection hooks (always nil in production builds/runs).
var (
	testHookBeforePersistBundle       func() error
	testHookBeforePersistJournalFinal func() error
)

type validatedTarget struct {
	pinned  *os.File
	st      unix.Stat_t
	fsMagic int64
	mountID uint64
}

func (v *validatedTarget) Close() {
	if v != nil && v.pinned != nil {
		_ = v.pinned.Close()
	}
}

func readFDInfoMountID(fd int) (uint64, error) {
	proc := linux.FS{Root: "/proc", Limit: 4096}
	raw, err := proc.Read(fmt.Sprintf("%d/fdinfo/%d", os.Getpid(), fd))
	if err != nil {
		return 0, fmt.Errorf("read fdinfo mnt_id: %w", err)
	}
	for _, line := range strings.Split(string(raw), "\n") {
		if v, ok := strings.CutPrefix(line, "mnt_id:"); ok {
			mid, perr := strconv.ParseUint(strings.TrimSpace(v), 10, 64)
			if perr != nil || mid == 0 {
				return 0, fmt.Errorf("invalid fdinfo mnt_id %q", strings.TrimSpace(v))
			}
			return mid, nil
		}
	}
	return 0, fmt.Errorf("fdinfo missing mnt_id")
}

// validatePrivilegedTarget is the SINGLE shared security boundary enforced for
// BOTH ApplyPlan and RollbackWithOptions. Requires explicit availability and
// matching values for Device, Inode, UID, GID, FSType, MountID, Mode (when
// enforceMode is true), openat2 full-path validation, allowed non-RO filesystem
// magic, and absence of extended POSIX ACLs and file caps.
func validatePrivilegedTarget(pol TrustedOperationPolicy, policyAction Action, expectedMode uint32, enforceMode bool) (*validatedTarget, error) {
	if err := ValidateTargetPathPolicy(pol, policyAction); err != nil {
		return nil, err
	}
	if !policyAction.HasExpectedInode || policyAction.ExpectedInode == 0 || !policyAction.HasExpectedDevice || policyAction.ExpectedDevice == 0 {
		return nil, fmt.Errorf("missing mandatory explicit device (%t/%d) or inode (%t/%d) identity binding", policyAction.HasExpectedDevice, policyAction.ExpectedDevice, policyAction.HasExpectedInode, policyAction.ExpectedInode)
	}
	if !policyAction.HasExpectedUID || !policyAction.HasExpectedGID {
		return nil, fmt.Errorf("missing mandatory explicit UID/GID ownership binding (has_uid=%t has_gid=%t)", policyAction.HasExpectedUID, policyAction.HasExpectedGID)
	}
	if !policyAction.HasExpectedFSType || policyAction.ExpectedFSType == 0 {
		return nil, fmt.Errorf("missing mandatory explicit filesystem type binding (has_fs_type=%t fs_type=0x%x)", policyAction.HasExpectedFSType, policyAction.ExpectedFSType)
	}
	if !policyAction.HasExpectedMountID || policyAction.ExpectedMountID == 0 {
		return nil, fmt.Errorf("missing mandatory explicit mount_id binding (has_mount_id=%t mount_id=%d)", policyAction.HasExpectedMountID, policyAction.ExpectedMountID)
	}
	if enforceMode && (!policyAction.HasExpectedMode || expectedMode == 0) {
		return nil, fmt.Errorf("missing mandatory explicit mode binding (has_mode=%t mode=%04o)", policyAction.HasExpectedMode, expectedMode)
	}
	pinned, err := openPinnedTarget(pol, policyAction.TargetResource)
	if err != nil {
		return nil, fmt.Errorf("openat2 full-path resolution failed: %w", err)
	}
	vt := &validatedTarget{pinned: pinned}
	if err := unix.Fstat(int(pinned.Fd()), &vt.st); err != nil {
		vt.Close()
		return nil, fmt.Errorf("fstat on pinned descriptor failed: %w", err)
	}
	fileType := vt.st.Mode & unix.S_IFMT
	if policyAction.Operation == OpChmodFile && fileType != unix.S_IFREG {
		vt.Close()
		return nil, fmt.Errorf("target is not a regular file (special files/devices/sockets/symlinks rejected)")
	}
	if policyAction.Operation == OpChmodDir && fileType != unix.S_IFDIR {
		vt.Close()
		return nil, fmt.Errorf("target is not a directory")
	}

	var sfs unix.Statfs_t
	if err := unix.Fstatfs(int(pinned.Fd()), &sfs); err != nil {
		vt.Close()
		return nil, fmt.Errorf("fstatfs failed: %w", err)
	}
	if sfs.Flags&unix.ST_RDONLY != 0 {
		vt.Close()
		return nil, fmt.Errorf("target resides on a read-only mount")
	}
	vt.fsMagic = int64(sfs.Type)
	if !allowedFSMagic[vt.fsMagic] {
		vt.Close()
		return nil, fmt.Errorf("unsupported filesystem magic 0x%x for automated permission remediation", vt.fsMagic)
	}
	if vt.fsMagic != policyAction.ExpectedFSType {
		vt.Close()
		return nil, fmt.Errorf("resource_replaced: filesystem type mismatch (expected 0x%x, actual 0x%x)", policyAction.ExpectedFSType, vt.fsMagic)
	}
	mountID, merr := readFDInfoMountID(int(pinned.Fd()))
	if merr != nil {
		vt.Close()
		return nil, fmt.Errorf("cannot verify mount identity on pinned descriptor: %w", merr)
	}
	vt.mountID = mountID
	if vt.mountID != policyAction.ExpectedMountID {
		vt.Close()
		return nil, fmt.Errorf("resource_replaced: mount_id mismatch (expected %d, actual %d)", policyAction.ExpectedMountID, vt.mountID)
	}

	if vt.st.Ino != policyAction.ExpectedInode || uint64(vt.st.Dev) != policyAction.ExpectedDevice {
		vt.Close()
		return nil, fmt.Errorf("resource_replaced: expected ino=%d dev=%d, actual ino=%d dev=%d", policyAction.ExpectedInode, policyAction.ExpectedDevice, vt.st.Ino, uint64(vt.st.Dev))
	}
	if vt.st.Uid != policyAction.ExpectedUID || vt.st.Gid != policyAction.ExpectedGID {
		vt.Close()
		return nil, fmt.Errorf("intervening_admin_change: ownership mismatch (expected %d:%d, actual %d:%d)", policyAction.ExpectedUID, policyAction.ExpectedGID, vt.st.Uid, vt.st.Gid)
	}
	curMode := vt.st.Mode & 0o7777
	if enforceMode && curMode != expectedMode {
		vt.Close()
		return nil, fmt.Errorf("intervening_admin_change: mode drift detected (expected %04o, actual %04o)", expectedMode, curMode)
	}

	fdPath := fmt.Sprintf("/proc/self/fd/%d", pinned.Fd())
	xbuf := make([]byte, 4096)
	if n, xe := unix.Getxattr(fdPath, "system.posix_acl_access", xbuf); xe == nil && n > 0 {
		vt.Close()
		return nil, fmt.Errorf("target carries extended POSIX access ACLs; chmod would overwrite ACL_MASK (refusing automated mutation)")
	} else if xe != nil && !errors.Is(xe, unix.ENODATA) && !errors.Is(xe, unix.EOPNOTSUPP) {
		vt.Close()
		return nil, fmt.Errorf("cannot verify POSIX ACL absence before chmod: %w", xe)
	}
	if n, xe := unix.Getxattr(fdPath, "security.capability", xbuf); xe == nil && n > 0 {
		vt.Close()
		return nil, fmt.Errorf("target carries Linux file capabilities (security.capability); refusing automated mutation")
	} else if xe != nil && !errors.Is(xe, unix.ENODATA) && !errors.Is(xe, unix.EOPNOTSUPP) {
		vt.Close()
		return nil, fmt.Errorf("cannot verify security.capability absence before chmod: %w", xe)
	}
	return vt, nil
}

// ApplyPlan executes ONLY allowlisted, reversible, openat2-resolved group/world
// write-bit removals through a pinned 0700 storage.State descriptor using a
// crash-safe pre-mutation intent journal state machine.
func ApplyPlan(p Plan, opts ApplyOptions) ([]ExecutionRecord, error) {
	if opts.LocalHost == nil {
		local, err := ResolveLocalHostIdentity()
		if err != nil {
			return nil, err
		}
		opts.LocalHost = &local
	}
	if err := ValidatePlan(p, opts); err != nil {
		return nil, err
	}
	nowFn := opts.Now
	if nowFn == nil {
		nowFn = time.Now
	}

	var recoveryState *storage.State
	journalName := ""
	if !opts.DryRun {
		if strings.TrimSpace(opts.RecoveryDir) == "" {
			return nil, fmt.Errorf("trusted --recovery-dir (owned by caller, mode 0700) is required for non-dry-run remediation")
		}
		st, err := storage.OpenState(opts.RecoveryDir)
		if err != nil {
			return nil, fmt.Errorf("trusted recovery directory rejected: %w", err)
		}
		defer func() { _ = st.Close() }()
		if err := st.LockExclusive(); err != nil {
			return nil, err
		}
		defer func() { _ = st.Unlock() }()
		recoveryState = st

		tok, err := randomHex(12)
		if err != nil {
			return nil, err
		}
		journalName = "journal-" + tok + ".json"
	}

	jTok, jerr := randomHex(8)
	if jerr != nil {
		return nil, jerr
	}
	journal := ExecutionJournal{
		Schema:                 "lasa.remediation-journal/v1",
		JournalID:              "journal-" + jTok,
		PlanDigest:             p.PlanDigest,
		SnapshotEvidenceDigest: p.SnapshotEvidenceDigest,
		HostID:                 opts.LocalHost.HostID,
		BootID:                 opts.LocalHost.BootID,
		DryRun:                 opts.DryRun,
		StartedAt:              nowFn().UTC(),
	}

	var signingKP *evidence.KeyPair
	needAuth := opts.RequireAuthenticatedEvidence || strings.TrimSpace(opts.SigningKeyDir) != ""
	if !opts.DryRun && needAuth {
		if strings.TrimSpace(opts.SigningKeyDir) == "" {
			return nil, fmt.Errorf("authenticated evidence required but --signing-key-dir was not provided")
		}
		kp, kerr := evidence.LoadSigningIdentity(opts.SigningKeyDir)
		if kerr != nil {
			return nil, fmt.Errorf("authenticated evidence required but signing identity unavailable (refusing mutation): %w", kerr)
		}
		signingKP = kp
	}

	persistJournalDurable := func() (string, error) {
		if recoveryState == nil || journalName == "" {
			return "", nil
		}
		journal.UpdatedAt = nowFn().UTC()
		if signingKP != nil {
			env, serr := signJournalEnvelope(signingKP, journal, opts.LocalHost.HostID, journal.UpdatedAt, journal.LifecycleHeadSequence, journal.LifecycleHeadDigest)
			if serr != nil {
				return "", fmt.Errorf("authenticated journal signing failed (refusing to persist unsigned authenticated journal): %w", serr)
			}
			journal.EvidenceEnvelope = &env
		} else if opts.RequireAuthenticatedEvidence {
			return "", fmt.Errorf("authenticated evidence required but signing identity is unavailable")
		}
		raw, err := json.Marshal(journal)
		if err != nil {
			return "", err
		}
		if err := recoveryState.AtomicFile(journalName, raw); err != nil {
			return "", fmt.Errorf("durable journal persistence failed: %w", err)
		}
		if err := persistLifecycleCheckpoint(recoveryState, journal, journalName, signingKP); err != nil {
			return "", fmt.Errorf("lifecycle checkpoint persistence failed: %w", err)
		}
		return filepath.Join(opts.RecoveryDir, journalName), nil
	}

	persistStage := func(idx int, stageRec ExecutionRecord) error {
		if recoveryState == nil {
			return nil
		}
		records := journal.Records
		if idx >= 0 && idx < len(records) {
			records[idx] = stageRec
			journal.Records = records
		}
		scope := HostBinding{}
		if opts.LocalHost != nil {
			scope = *opts.LocalHost
		}
		at := nowFn().UTC()
		if err := appendSignedLifecycleEvent(&journal, stageRec, signingKP, at, scope); err != nil {
			return fmt.Errorf("lifecycle event append failed: %w", err)
		}
		jp, err := persistJournalDurable()
		if err != nil {
			return err
		}
		if idx >= 0 && idx < len(journal.Records) {
			journal.Records[idx].JournalPath = jp
		}
		return nil
	}

	var records []ExecutionRecord
	var firstErr error
	for _, a := range p.Actions {
		now := nowFn().UTC()
		if !a.Executable || a.RecommendationOnly || a.Operation == OpRecommendationOnly {
			rec := ExecutionRecord{
				ActionID: a.ID, Operation: a.Operation, TargetResource: a.TargetResource,
				DryRun: opts.DryRun, State: "skipped_recommendation_only",
				Status: "skipped_recommendation_only", Timestamp: now,
				Detail: "operation is recommendation-only and never auto-mutated by LASA",
			}
			// Recommendation-only uses action id as stable identity (not a mutation attempt).
			rec.ExecutionID = "rec-" + a.ID
			rec.AttemptID = rec.ExecutionID
			records = append(records, rec)
			journal.Records = records
			if !opts.DryRun {
				if err := persistStage(len(records)-1, rec); err != nil {
					return records, err
				}
				records = journal.Records
			}
			continue
		}

		tok, terr := randomHex(8)
		if terr != nil {
			return records, terr
		}
		execID := "exec-" + tok
		idx := len(records)
		pending := ExecutionRecord{
			ActionID: a.ID, Operation: a.Operation, TargetResource: a.TargetResource,
			DryRun: opts.DryRun, State: "pending", Timestamp: now,
			ExecutionID: execID, AttemptID: execID,
			SnapshotEvidenceDigest: p.SnapshotEvidenceDigest,
		}
		records = append(records, pending)
		journal.Records = records
		if !opts.DryRun {
			if err := persistStage(idx, pending); err != nil {
				return records, err
			}
			records = journal.Records
		}

		persistIntent := func(intentRec ExecutionRecord) error {
			intentRec.ExecutionID = execID
			intentRec.AttemptID = execID
			records[idx] = intentRec
			journal.Records = records
			return persistStage(idx, intentRec)
		}

		rec, err := applyOpenat2Chmod(p, a, opts, recoveryState, journalName, journal.JournalID, execID, persistIntent, now)
		rec.ExecutionID = execID
		rec.AttemptID = execID
		records[idx] = rec
		journal.Records = records
		if err != nil {
			journal.PartialError = err.Error()
			// Persist the failure/rollback terminal state if not already persisted.
			if !opts.DryRun {
				if perr := persistStage(idx, rec); perr != nil {
					records[idx].Detail += "; failure-state journal persist failed: " + perr.Error()
					journal.Records = records
					err = fmt.Errorf("%w (additionally failed to persist journal state: %v)", err, perr)
				} else {
					records = journal.Records
				}
			}
			firstErr = err
			break
		}
		if !opts.DryRun {
			if perr := persistStage(idx, rec); perr != nil {
				// Retain uncertainty: do not fabricate a recovery_required lifecycle
				// event if mutation_verified could not be durably recorded.
				records[idx].Detail += "; post-mutation journal persistence failed: " + perr.Error()
				journal.Records = records
				firstErr = fmt.Errorf("action %s succeeded on disk but durable journal persistence failed: %w", a.ID, perr)
				break
			}
			records = journal.Records
		}
	}
	return records, firstErr
}

func persistLifecycleCheckpoint(st *storage.State, j ExecutionJournal, journalFile string, kp *evidence.KeyPair) error {
	if st == nil || strings.TrimSpace(j.JournalID) == "" || j.LifecycleHeadSequence == 0 {
		return nil
	}
	keyID := ""
	if kp != nil {
		keyID = kp.Record.KeyID
	} else if j.EvidenceEnvelope != nil {
		keyID = j.EvidenceEnvelope.KeyID
	}
	attemptID := ""
	execID := ""
	status := ""
	if len(j.Events) > 0 {
		last := j.Events[len(j.Events)-1]
		attemptID = last.AttemptID
		execID = last.ExecutionID
		status = last.State
	}
	cp := LifecycleCheckpoint{
		Schema:            LifecycleCheckpointSchema,
		JournalID:         j.JournalID,
		JournalFile:       journalFile,
		ExecutionID:       execID,
		AttemptID:         attemptID,
		LatestSequence:    j.LifecycleHeadSequence,
		LatestEventDigest: j.LifecycleHeadDigest,
		LifecycleStatus:   status,
		SigningKeyID:      keyID,
		UpdatedAt:         j.UpdatedAt,
	}
	raw, err := json.Marshal(cp)
	if err != nil {
		return err
	}
	return st.AtomicFile(CheckpointFileName(j.JournalID), raw)
}

func openPinnedTarget(pol TrustedOperationPolicy, target string) (*os.File, error) {
	root := pol.AllowedRoot
	if root == "" {
		root = "/"
	}
	cleanRoot := filepath.Clean(root)
	cleanTarget := filepath.Clean(target)
	rel, err := filepath.Rel(cleanRoot, cleanTarget)
	if err != nil || rel == "." || rel == ".." || strings.HasPrefix(rel, "../") {
		return nil, fmt.Errorf("target %q is not beneath authorized root %q", target, cleanRoot)
	}
	return linux.Open(cleanRoot, rel, unix.O_PATH)
}

func applyOpenat2Chmod(p Plan, a Action, opts ApplyOptions, recoveryState *storage.State, journalName, journalID, execID string, persistIntent func(ExecutionRecord) error, now time.Time) (ExecutionRecord, error) {
	rec := ExecutionRecord{
		ActionID: a.ID, Operation: a.Operation, TargetResource: a.TargetResource,
		DryRun: opts.DryRun, State: "pending", Timestamp: now,
		ExecutionID: execID, AttemptID: execID,
		SnapshotEvidenceDigest: p.SnapshotEvidenceDigest,
	}

	vt, err := validatePrivilegedTarget(opts.Policy, a, a.ExpectedBeforeMode, true)
	if err != nil {
		rec.State = "mutation_failed"
		rec.Status = "rejected"
		rec.Detail = err.Error()
		return rec, fmt.Errorf("action %s: %s", a.ID, rec.Detail)
	}
	defer vt.Close()

	curMode := vt.st.Mode & 0o7777
	rec.BeforeMode = fmt.Sprintf("%04o", curMode)
	rec.ResourceType = a.ResourceType
	rec.HasDevice = true
	rec.Device = uint64(vt.st.Dev)
	rec.HasInode = true
	rec.Inode = vt.st.Ino
	rec.HasMountID = true
	rec.MountID = vt.mountID
	rec.HasFSMagic = true
	rec.FSMagic = vt.fsMagic
	rec.HasUID = true
	rec.UID = vt.st.Uid
	rec.HasGID = true
	rec.GID = vt.st.Gid
	rec.State = "preconditions_verified"
	if !opts.DryRun {
		if err := persistIntent(rec); err != nil {
			rec.State = "mutation_failed"
			rec.Status = "rejected"
			rec.Detail = fmt.Sprintf("preconditions lifecycle persist failed: %v", err)
			return rec, fmt.Errorf("action %s: %s", a.ID, rec.Detail)
		}
	}

	if opts.DryRun {
		rec.Status = "dry_run_ok"
		rec.AfterMode = fmt.Sprintf("%04o", a.ProposedMode)
		rec.Detail = fmt.Sprintf("openat2/ACL/owner/mode preconditions verified; would fchmod %s from %04o to %04o", a.TargetResource, curMode, a.ProposedMode)
		return rec, nil
	}

	fdPath := fmt.Sprintf("/proc/self/fd/%d", vt.pinned.Fd())
	openFlags := unix.O_RDONLY | unix.O_CLOEXEC | unix.O_NONBLOCK
	if a.Operation == OpChmodDir {
		openFlags |= unix.O_DIRECTORY
	}
	targetFD, err := unix.Open(fdPath, openFlags, 0)
	if err != nil {
		rec.State = "mutation_failed"
		rec.Status = "rejected"
		rec.Detail = fmt.Sprintf("reopen pinned descriptor failed: %v", err)
		return rec, fmt.Errorf("action %s: %s", a.ID, rec.Detail)
	}
	defer func() { _ = unix.Close(targetFD) }()
	var st2 unix.Stat_t
	if err := unix.Fstat(targetFD, &st2); err != nil || st2.Ino != vt.st.Ino || st2.Dev != vt.st.Dev {
		rec.State = "mutation_failed"
		rec.Status = "rejected"
		rec.Detail = "descriptor identity changed during reopen"
		return rec, fmt.Errorf("action %s: %s", a.ID, rec.Detail)
	}

	bundle := RollbackBundle{
		Schema:                 RollbackBundleSchemaV2,
		JournalFile:            journalName,
		JournalID:              journalID,
		PlanDigest:             p.PlanDigest,
		SnapshotEvidenceDigest: p.SnapshotEvidenceDigest,
		HostID:                 opts.LocalHost.HostID,
		BootID:                 opts.LocalHost.BootID,
		MountNamespace:         opts.LocalHost.MountNamespace,
		UserNamespace:          opts.LocalHost.UserNamespace,
		PIDNamespace:           opts.LocalHost.PIDNamespace,
		ActionID:               a.ID,
		ExecutionID:            execID,
		AttemptID:              execID,
		ControlID:              a.ControlID,
		ResourceCategory:       a.ResourceCategory,
		Operation:              a.Operation,
		TargetPath:             a.TargetResource,
		Inode:                  vt.st.Ino,
		Device:                 uint64(vt.st.Dev),
		FSMagic:                vt.fsMagic,
		MountID:                vt.mountID,
		UID:                    vt.st.Uid,
		GID:                    vt.st.Gid,
		OriginalMode:           curMode,
		AppliedMode:            a.ProposedMode,
		HasExtendedACL:         false,
		HasFileCaps:            false,
		State:                  "active",
		CreatedAt:              nowFnSafe(opts.Now),
	}
	bd, err := bundle.ComputeBundleDigest()
	if err != nil {
		rec.State = "mutation_failed"
		rec.Status = "rejected"
		rec.Detail = fmt.Sprintf("compute rollback digest failed: %v", err)
		return rec, fmt.Errorf("action %s: %s", a.ID, rec.Detail)
	}
	bundle.BundleDigest = bd
	bundleBase, err := saveSecureRollbackBundleState(recoveryState, bundle)
	if err != nil {
		rec.State = "mutation_failed"
		rec.Status = "rejected"
		rec.Detail = fmt.Sprintf("failed to persist private rollback bundle: %v", err)
		return rec, fmt.Errorf("action %s: %s", a.ID, rec.Detail)
	}
	bundlePath := filepath.Join(opts.RecoveryDir, bundleBase)
	rec.RollbackBundle = bundlePath
	rec.BundleDigest = bd
	rec.State = "recovery_persisted"
	if err := persistIntent(rec); err != nil {
		rec.State = "mutation_failed"
		rec.Status = "rejected"
		rec.Detail = fmt.Sprintf("recovery_persisted lifecycle persist failed: %v", err)
		return rec, fmt.Errorf("action %s: %s", a.ID, rec.Detail)
	}

	// Write-ahead mutation_intent BEFORE fchmod.
	rec.State = "mutation_intent"
	if err := persistIntent(rec); err != nil {
		rec.State = "mutation_failed"
		rec.Status = "rejected"
		rec.Detail = fmt.Sprintf("pre-mutation intent journal failed (mutation aborted safely): %v", err)
		return rec, fmt.Errorf("action %s: %s", a.ID, rec.Detail)
	}

	rec.State = "mutation_attempted"
	rec.MutationAttemptedAt = nowFnSafe(opts.Now)
	if err := persistIntent(rec); err != nil {
		rec.State = "mutation_failed"
		rec.Status = "rejected"
		rec.Detail = fmt.Sprintf("mutation_attempted lifecycle persist failed (mutation aborted safely): %v", err)
		return rec, fmt.Errorf("action %s: %s", a.ID, rec.Detail)
	}

	if err := unix.Fchmod(targetFD, a.ProposedMode); err != nil {
		rec.State = "mutation_failed"
		rec.Status = "rejected"
		rec.Detail = fmt.Sprintf("fchmod failed: %v", err)
		return rec, fmt.Errorf("action %s: %s", a.ID, rec.Detail)
	}

	var post unix.Stat_t
	if err := unix.Fstat(targetFD, &post); err != nil || (post.Mode&0o7777) != a.ProposedMode {
		rec.State = "rollback_attempted"
		if perr := persistIntent(rec); perr != nil {
			rec.Detail = fmt.Sprintf("post-mutation verify failed and rollback_attempted persist failed: %v", perr)
		}
		if rbErr := unix.Fchmod(targetFD, curMode); rbErr != nil {
			rec.State = "rollback_failed"
			rec.Status = "recovery_required"
			rec.Detail = fmt.Sprintf("post-mutation verify failed and automatic rollback failed: %v", rbErr)
			return rec, fmt.Errorf("action %s: %s", a.ID, rec.Detail)
		}
		var rbPost unix.Stat_t
		if err2 := unix.Fstat(targetFD, &rbPost); err2 != nil || (rbPost.Mode&0o7777) != curMode {
			rec.State = "rollback_failed"
			rec.Status = "recovery_required"
			rec.Detail = "automatic rollback verification failed"
			return rec, fmt.Errorf("action %s: %s", a.ID, rec.Detail)
		}
		rec.State = "rollback_verified"
		rec.Status = "rolled_back"
		rec.Detail = "post-mutation verification failed; verified rollback restored original mode"
		return rec, fmt.Errorf("action %s: %s", a.ID, rec.Detail)
	}

	rec.State = "mutation_verified"
	rec.Status = "applied_verified"
	rec.MutationVerifiedAt = nowFnSafe(opts.Now)
	rec.AfterMode = fmt.Sprintf("%04o", post.Mode&0o7777)
	rec.Detail = fmt.Sprintf("verified fchmod %s (%04o -> %04o); private rollback saved at %s", a.TargetResource, curMode, a.ProposedMode, bundlePath)
	return rec, nil
}

func nowFnSafe(fn func() time.Time) time.Time {
	if fn == nil {
		return time.Now().UTC()
	}
	t := fn()
	if t.IsZero() {
		return time.Now().UTC()
	}
	return t.UTC()
}

// RollbackOptions governs explicitly authorized, locally host-bound,
// descriptor-pinned, journal-authenticated rollback and crash recovery.
type RollbackOptions struct {
	LocalHost   *HostBinding
	RecoveryDir string                 // Trusted 0700 recovery directory containing both bundle and journal
	Policy      TrustedOperationPolicy // Independently trusted target policy
	Force       bool                   // Explicit opt-in only if intervening admin drift occurred (default false)
	Now         func() time.Time
	// SigningKeyDir re-signs authenticated journals after lifecycle updates.
	// Required when the loaded journal already carries an EvidenceEnvelope.
	SigningKeyDir string
	// TrustStoreDir / TrustedKeyPath authenticate the prior journal before
	// mutation. When unset, the signing identity's public key is used only if
	// it matches the journal's existing key_id (no silent key substitution).
	TrustStoreDir  string
	TrustedKeyPath string
	// SuccessorAuthorizationPath is an optional authenticated successor
	// authorization artifact bound to the original signing identity, the
	// permitted successor key_id, and the applicable lifecycle scope. General
	// trust-store membership alone does not authorize continuing another
	// signer's history.
	SuccessorAuthorizationPath string
	// AllowEmergencyUnauthenticatedRecovery explicitly opts into recovery when
	// authenticated continuity cannot be established. It records loss of
	// authenticated continuity and never re-authenticates unverified history.
	AllowEmergencyUnauthenticatedRecovery bool
}

func Rollback(bundlePath string) (ExecutionRecord, error) {
	return RollbackWithOptions(bundlePath, RollbackOptions{
		RecoveryDir: filepath.Dir(bundlePath),
	})
}

func verifyJournalProvenanceState(st *storage.State, bundleBase string, b RollbackBundle) (ExecutionJournal, int, string, error) {
	if strings.TrimSpace(b.JournalFile) == "" || strings.ContainsAny(b.JournalFile, `/\`) || b.JournalFile == "." || b.JournalFile == ".." {
		return ExecutionJournal{}, -1, "", fmt.Errorf("recovery_artifact_invalid: rollback bundle missing valid trusted journal_file provenance reference")
	}
	jRaw, err := st.ReadFile(b.JournalFile, 2<<20)
	if err != nil {
		return ExecutionJournal{}, -1, "", fmt.Errorf("recovery_artifact_invalid: trusted execution journal %q unavailable (refusing unverified rollback bundle): %w", b.JournalFile, err)
	}
	var j ExecutionJournal
	if err := StrictDecodeJSON(jRaw, &j); err != nil {
		return ExecutionJournal{}, -1, "", fmt.Errorf("recovery_artifact_invalid: decode execution journal: %w", err)
	}
	if j.Schema != "lasa.remediation-journal/v1" || j.DryRun {
		return ExecutionJournal{}, -1, "", fmt.Errorf("recovery_artifact_invalid: execution journal is invalid or dry-run")
	}
	if j.HostID != b.HostID || j.BootID != b.BootID || j.PlanDigest != b.PlanDigest {
		return ExecutionJournal{}, -1, "", fmt.Errorf("recovery_artifact_invalid: execution journal host/boot/plan binding does not match rollback bundle")
	}
	for i, r := range j.Records {
		if r.ActionID != b.ActionID || r.TargetResource != b.TargetPath || filepath.Base(r.RollbackBundle) != bundleBase {
			continue
		}
		if r.Operation != "" && r.Operation != b.Operation {
			return ExecutionJournal{}, -1, "", fmt.Errorf("recovery_artifact_invalid: execution journal operation mismatch (%q vs %q)", r.Operation, b.Operation)
		}
		if r.BundleDigest == "" || !strings.EqualFold(r.BundleDigest, b.BundleDigest) {
			return ExecutionJournal{}, -1, "", fmt.Errorf("recovery_artifact_invalid: execution journal bundle_digest mismatch for %q", bundleBase)
		}
		switch r.State {
		case "mutation_verified", "mutation_intent", "mutation_attempted", "recovery_required", "rollback_attempted", "rollback_failed", "rollback_verified", "mutation_never_occurred":
			return j, i, r.State, nil
		}
	}
	return ExecutionJournal{}, -1, "", fmt.Errorf("recovery_artifact_invalid: no matching lifecycle journal entry found for rollback bundle %q (fabricated bundle rejected)", bundleBase)
}

func persistJournalRollbackStateSigned(st *storage.State, journalFile string, j *ExecutionJournal, recIdx int, state, status, detail string, now time.Time, kp *evidence.KeyPair, scope HostBinding) error {
	if j == nil || recIdx < 0 || recIdx >= len(j.Records) {
		return nil
	}
	j.Records[recIdx].State = state
	j.Records[recIdx].Status = status
	j.Records[recIdx].Detail = detail
	j.UpdatedAt = now
	if strings.TrimSpace(j.JournalID) == "" {
		tok, err := randomHex(8)
		if err != nil {
			return err
		}
		j.JournalID = "journal-" + tok
	}
	if strings.TrimSpace(j.Records[recIdx].ExecutionID) == "" || strings.TrimSpace(j.Records[recIdx].AttemptID) == "" {
		tok, err := randomHex(8)
		if err != nil {
			return err
		}
		id := "exec-" + tok
		if j.Records[recIdx].ExecutionID == "" {
			j.Records[recIdx].ExecutionID = id
		}
		if j.Records[recIdx].AttemptID == "" {
			j.Records[recIdx].AttemptID = j.Records[recIdx].ExecutionID
		}
	}
	// Legacy journals without lifecycle history remain limited historical evidence.
	// Do not synthesize a reconstructed path after restart; only append when an
	// authoritative event chain already exists (or when starting a signed chain
	// for a brand-new authenticated attempt that already carries identities).
	if len(j.Events) > 0 || (kp != nil && strings.TrimSpace(j.Records[recIdx].AttemptID) != "" && strings.TrimSpace(j.JournalID) != "") {
		if err := appendSignedLifecycleEvent(j, j.Records[recIdx], kp, now, scope); err != nil {
			return fmt.Errorf("rollback lifecycle event append failed: %w", err)
		}
	}
	if kp != nil {
		env, err := signJournalEnvelope(kp, *j, j.HostID, now, j.LifecycleHeadSequence, j.LifecycleHeadDigest)
		if err != nil {
			return fmt.Errorf("re-signing authenticated journal after lifecycle update failed: %w", err)
		}
		j.EvidenceEnvelope = &env
	} else if j.EvidenceEnvelope != nil {
		return fmt.Errorf("authenticated journal lifecycle update requires signing identity (refusing to silently drop or leave a stale signature)")
	}
	raw, err := json.Marshal(j)
	if err != nil {
		return err
	}
	if err := st.AtomicFile(journalFile, raw); err != nil {
		return err
	}
	return persistLifecycleCheckpoint(st, *j, journalFile, kp)
}

// RollbackWithOptions performs descriptor-pinned, journal-authenticated
// rollback AND interrupted-crash recovery.
func RollbackWithOptions(bundlePath string, opts RollbackOptions) (ExecutionRecord, error) {
	if opts.LocalHost == nil {
		local, err := ResolveLocalHostIdentity()
		if err != nil {
			return ExecutionRecord{}, err
		}
		opts.LocalHost = &local
	}
	if strings.TrimSpace(opts.RecoveryDir) == "" {
		return ExecutionRecord{}, fmt.Errorf("trusted recovery directory is required for rollback")
	}
	stDir, err := storage.OpenState(opts.RecoveryDir)
	if err != nil {
		return ExecutionRecord{}, fmt.Errorf("trusted recovery directory check failed: %w", err)
	}
	defer func() { _ = stDir.Close() }()
	if err := stDir.LockExclusive(); err != nil {
		return ExecutionRecord{}, err
	}
	defer func() { _ = stDir.Unlock() }()

	absRecovery, err := filepath.Abs(opts.RecoveryDir)
	if err != nil {
		return ExecutionRecord{}, err
	}
	absBundle, err := filepath.Abs(bundlePath)
	if err != nil {
		return ExecutionRecord{}, err
	}
	if filepath.Dir(absBundle) != absRecovery {
		return ExecutionRecord{}, fmt.Errorf("rollback bundle %q must reside directly inside trusted recovery directory %q", bundlePath, absRecovery)
	}
	bundleBase := filepath.Base(absBundle)

	raw, err := stDir.ReadFile(bundleBase, 1<<20)
	if err != nil {
		return ExecutionRecord{}, err
	}
	var b RollbackBundle
	if err := StrictDecodeJSON(raw, &b); err != nil {
		return ExecutionRecord{}, fmt.Errorf("recovery_artifact_invalid: decode rollback bundle: %w", err)
	}
	switch b.Schema {
	case "lasa.remediation-rollback/v1", RollbackBundleSchemaV2:
		// v1 accepted for rollback mutation; authenticated recovery verification
		// separately requires v2 complete bindings.
	default:
		return ExecutionRecord{}, fmt.Errorf("recovery_artifact_invalid: unsupported rollback bundle schema %q", b.Schema)
	}
	if b.Operation != OpChmodFile && b.Operation != OpChmodDir {
		return ExecutionRecord{}, fmt.Errorf("recovery_artifact_invalid: rollback bundle uses unsupported operation %q", b.Operation)
	}
	if b.HostID == "" || b.HostID != opts.LocalHost.HostID {
		return ExecutionRecord{}, fmt.Errorf("rollback host_id mismatch: bundle=%s local=%s", b.HostID, opts.LocalHost.HostID)
	}
	if b.BootID == "" || opts.LocalHost.BootID == "" || b.BootID != opts.LocalHost.BootID {
		return ExecutionRecord{}, fmt.Errorf("rollback boot_id missing or mismatch: bundle=%q local=%q", b.BootID, opts.LocalHost.BootID)
	}
	if b.MountNamespace == "" || opts.LocalHost.MountNamespace == "" || b.MountNamespace != opts.LocalHost.MountNamespace {
		return ExecutionRecord{}, fmt.Errorf("rollback mount namespace missing or mismatch: bundle=%q local=%q", b.MountNamespace, opts.LocalHost.MountNamespace)
	}
	if b.UserNamespace == "" || opts.LocalHost.UserNamespace == "" || b.UserNamespace != opts.LocalHost.UserNamespace {
		return ExecutionRecord{}, fmt.Errorf("rollback user namespace missing or mismatch: bundle=%q local=%q", b.UserNamespace, opts.LocalHost.UserNamespace)
	}
	if b.PIDNamespace == "" || opts.LocalHost.PIDNamespace == "" || b.PIDNamespace != opts.LocalHost.PIDNamespace {
		return ExecutionRecord{}, fmt.Errorf("rollback pid namespace missing or mismatch: bundle=%q local=%q", b.PIDNamespace, opts.LocalHost.PIDNamespace)
	}
	wantDigest, err := b.ComputeBundleDigest()
	if err != nil || !strings.EqualFold(wantDigest, b.BundleDigest) {
		return ExecutionRecord{}, fmt.Errorf("recovery_artifact_invalid: rollback bundle digest mismatch (tampered recovery artifact)")
	}
	journal, jIdx, jState, err := verifyJournalProvenanceState(stDir, bundleBase, b)
	if err != nil {
		return ExecutionRecord{}, err
	}
	buildRollbackTrustStore := func(ro RollbackOptions) (evidence.TrustStore, error) {
		return mergeTrustSources(ro.TrustStoreDir, ro.TrustedKeyPath, ro.SigningKeyDir)
	}
	var rollbackKP *evidence.KeyPair
	if journal.EvidenceEnvelope != nil {
		if opts.AllowEmergencyUnauthenticatedRecovery {
			return ExecutionRecord{}, fmt.Errorf("emergency unauthenticated recovery cannot proceed against a journal that still carries an evidence envelope (refusing silent authentication downgrade)")
		}
		ts, terr := buildRollbackTrustStore(opts)
		if terr != nil {
			return ExecutionRecord{}, terr
		}
		authJ, vr, aerr := AuthenticateJournal(journal, ts)
		if aerr != nil {
			return ExecutionRecord{}, fmt.Errorf("prior journal authentication failed before rollback (refusing to re-sign unverified history): %w", aerr)
		}
		if !vr.Trusted {
			return ExecutionRecord{}, fmt.Errorf("prior journal signature is not trusted (%s)", vr.Status)
		}
		journal = authJ
		if err := ValidateLifecycleHistory(journal, LifecycleValidationOptions{RequireAuthenticated: true, Trust: ts}); err != nil {
			return ExecutionRecord{}, fmt.Errorf("prior journal lifecycle history invalid: %w", err)
		}
		if strings.TrimSpace(opts.SigningKeyDir) == "" {
			return ExecutionRecord{}, fmt.Errorf("authenticated journal requires signing-key-dir for rollback lifecycle updates (refusing silent signature downgrade)")
		}
		kp, kerr := evidence.LoadSigningIdentity(opts.SigningKeyDir)
		if kerr != nil {
			return ExecutionRecord{}, fmt.Errorf("authenticated journal signing identity unavailable for rollback: %w", kerr)
		}
		// Default: only the original signing identity may continue this lifecycle.
		// A different trusted key requires BOTH active trust-store status AND an
		// explicit authenticated successor authorization bound to the scope.
		priorKeyID := ""
		if journal.EvidenceEnvelope != nil {
			priorKeyID = journal.EvidenceEnvelope.KeyID
		}
		if priorKeyID != "" && kp.Record.KeyID != priorKeyID {
			if _, status := evidence.LookupTrustedKey(ts, kp.Record.KeyID); status != "trusted" {
				return ExecutionRecord{}, fmt.Errorf("successor signing identity %q is not trusted in trust store (status=%s)", kp.Record.KeyID, status)
			}
			if strings.TrimSpace(opts.SuccessorAuthorizationPath) == "" {
				return ExecutionRecord{}, fmt.Errorf("signing identity %q cannot continue lifecycle signed by %q without explicit successor authorization (trust-store membership alone is insufficient)", kp.Record.KeyID, priorKeyID)
			}
			scope := HostBinding{}
			if opts.LocalHost != nil {
				scope = *opts.LocalHost
			}
			authRec, aerr := loadAndValidateSuccessorAuthorization(opts.SuccessorAuthorizationPath, priorKeyID, kp.Record.KeyID, journal, scope, ts)
			if aerr != nil {
				return ExecutionRecord{}, fmt.Errorf("successor authorization rejected: %w", aerr)
			}
			dup := false
			for _, existing := range journal.SuccessorAuthorizations {
				if existing.OriginalKeyID == authRec.OriginalKeyID && existing.SuccessorKeyID == authRec.SuccessorKeyID {
					dup = true
					break
				}
			}
			if !dup {
				journal.SuccessorAuthorizations = append(journal.SuccessorAuthorizations, authRec)
			}
		}
		rollbackKP = kp
	} else {
		authRequested := strings.TrimSpace(opts.SigningKeyDir) != "" || strings.TrimSpace(opts.TrustStoreDir) != "" || strings.TrimSpace(opts.TrustedKeyPath) != ""
		if authRequested && !opts.AllowEmergencyUnauthenticatedRecovery {
			return ExecutionRecord{}, fmt.Errorf("unsigned execution journal rejected when authentication options are configured; pass --emergency-unauthenticated-recovery only for explicitly authorized unauthenticated recovery")
		}
	}
	emergencySuffix := ""
	if opts.AllowEmergencyUnauthenticatedRecovery {
		emergencySuffix = " [emergency_unauthenticated_recovery: authentication continuity broken]"
	}
	persistJournal := func(state, status, detail string, at time.Time) error {
		scope := HostBinding{}
		if opts.LocalHost != nil {
			scope = *opts.LocalHost
		}
		return persistJournalRollbackStateSigned(stDir, b.JournalFile, &journal, jIdx, state, status, detail+emergencySuffix, at, rollbackKP, scope)
	}

	// Reconcile finalized vs interrupted-finalization lifecycle states BEFORE
	// attempting any mutation, preserving strict replay protection once both
	// durable records are finalized.
	switch {
	case b.State == "rolled_back" && jState == "rollback_verified":
		return ExecutionRecord{}, fmt.Errorf("rollback bundle already finalized (%s at %s; replay rejected)", b.State, b.RolledBackAt.UTC().Format(time.RFC3339))
	case b.State == "closed_not_mutated" && jState == "mutation_never_occurred":
		return ExecutionRecord{}, fmt.Errorf("rollback bundle already finalized (%s at %s; replay rejected)", b.State, b.RolledBackAt.UTC().Format(time.RFC3339))
	case b.State == "rolled_back" && (jState == "rollback_attempted" || jState == "rollback_failed"):
		// Interrupted between bundle persistence and final journal persistence.
	case b.State == "closed_not_mutated" && (jState == "mutation_intent" || jState == "mutation_attempted" || jState == "recovery_required"):
		// Interrupted between closed_not_mutated bundle persistence and journal finalization.
	case b.State == "active" && (jState == "rollback_verified" || jState == "mutation_never_occurred"):
		// Interrupted between final journal persistence and bundle state finalization.
	case b.State == "active" && (jState == "mutation_verified" || jState == "mutation_intent" || jState == "mutation_attempted" || jState == "recovery_required" || jState == "rollback_attempted" || jState == "rollback_failed"):
		// Normal active rollback or pre-finalization interrupted crash recovery.
	default:
		return ExecutionRecord{}, fmt.Errorf("recovery_artifact_invalid: inconsistent rollback lifecycle state (bundle=%q journal=%q)", b.State, jState)
	}

	resType := "file"
	resCat := b.ResourceCategory
	if b.Operation == OpChmodDir {
		resType = "directory"
		if resCat == "" {
			resCat = "search_dir"
		}
	} else if resCat == "" {
		resCat = "sensitive_file"
	}
	forwardAction := Action{
		ID:                 b.ActionID,
		ControlID:          b.ControlID,
		TargetResource:     b.TargetPath,
		TargetNamespace:    b.MountNamespace,
		ResourceType:       resType,
		ResourceCategory:   resCat,
		Operation:          b.Operation,
		HasExpectedInode:   b.Inode != 0,
		ExpectedInode:      b.Inode,
		HasExpectedDevice:  b.Device != 0,
		ExpectedDevice:     b.Device,
		HasExpectedUID:     true,
		ExpectedUID:        b.UID,
		HasExpectedGID:     true,
		ExpectedGID:        b.GID,
		HasExpectedMode:    b.OriginalMode != 0,
		ExpectedBeforeMode: b.OriginalMode,
		HasExpectedFSType:  b.FSMagic != 0,
		ExpectedFSType:     b.FSMagic,
		HasExpectedMountID: b.MountID != 0,
		ExpectedMountID:    b.MountID,
		ProposedMode:       b.AppliedMode,
	}
	reconcilingFinalization := (b.State == "rolled_back" || b.State == "closed_not_mutated") || (jState == "rollback_verified" || jState == "mutation_never_occurred")
	enforceAppliedMode := !opts.Force && !reconcilingFinalization && jState == "mutation_verified"
	vt, err := validatePrivilegedTarget(opts.Policy, forwardAction, b.AppliedMode, enforceAppliedMode)
	if err != nil {
		return ExecutionRecord{}, fmt.Errorf("rollback refused: %w", err)
	}
	defer vt.Close()
	curMode := vt.st.Mode & 0o7777

	nowFn := opts.Now
	if nowFn == nil {
		nowFn = time.Now
	}
	now := nowFn().UTC()

	// Idempotent reconciliation for crashes between bundle and journal finalization writes.
	if reconcilingFinalization {
		if curMode != b.OriginalMode {
			return ExecutionRecord{}, fmt.Errorf("intervening_admin_change: cannot finalize interrupted recovery on %s because on-disk mode %04o no longer matches original mode %04o", b.TargetPath, curMode, b.OriginalMode)
		}
		finalBundleState := "rolled_back"
		finalJournalState := "rollback_verified"
		finalStatus := "rolled_back"
		detail := fmt.Sprintf("reconciled interrupted rollback finalization on %s (already at original mode %04o; no mutation repeated)", b.TargetPath, curMode)
		if b.State == "closed_not_mutated" || jState == "mutation_never_occurred" {
			finalBundleState = "closed_not_mutated"
			finalJournalState = "mutation_never_occurred"
			finalStatus = "mutation_never_occurred"
			detail = fmt.Sprintf("reconciled interrupted non-mutation finalization on %s (still at original mode %04o; no mutation repeated)", b.TargetPath, curMode)
		}
		if b.State != finalBundleState {
			b.State = finalBundleState
			if b.RolledBackAt.IsZero() {
				b.RolledBackAt = now
			}
			updated, merr := json.MarshalIndent(b, "", "  ")
			if merr != nil {
				return ExecutionRecord{}, merr
			}
			if testHookBeforePersistBundle != nil {
				if herr := testHookBeforePersistBundle(); herr != nil {
					return ExecutionRecord{}, herr
				}
			}
			if werr := stDir.AtomicFile(bundleBase, updated); werr != nil {
				return ExecutionRecord{}, fmt.Errorf("persist %s state: %w", finalBundleState, werr)
			}
		}
		if jState != finalJournalState {
			if jState == "rollback_failed" && finalJournalState == "rollback_verified" {
				if jerr := persistJournal("rollback_attempted", "rollback_attempted", fmt.Sprintf("reconciling interrupted rollback_failed on %s (already at original mode %04o)", b.TargetPath, curMode), now); jerr != nil {
					return ExecutionRecord{}, fmt.Errorf("persist journal rollback_attempted transition: %w", jerr)
				}
			} else if jState == "mutation_attempted" && finalJournalState == "mutation_never_occurred" {
				if jerr := persistJournal("recovery_required", "recovery_required", fmt.Sprintf("reconciling interrupted mutation_attempted on %s (still at original mode %04o)", b.TargetPath, curMode), now); jerr != nil {
					return ExecutionRecord{}, fmt.Errorf("persist journal recovery_required transition: %w", jerr)
				}
			}
			if testHookBeforePersistJournalFinal != nil {
				if herr := testHookBeforePersistJournalFinal(); herr != nil {
					return ExecutionRecord{}, herr
				}
			}
			if jerr := persistJournal(finalJournalState, finalStatus, detail, now); jerr != nil {
				return ExecutionRecord{}, fmt.Errorf("persist journal %s state: %w", finalJournalState, jerr)
			}
		}
		return ExecutionRecord{
			ActionID: b.ActionID, Operation: b.Operation, TargetResource: b.TargetPath,
			State: finalJournalState, Status: finalStatus,
			BeforeMode: fmt.Sprintf("%04o", curMode), AfterMode: fmt.Sprintf("%04o", curMode),
			RollbackBundle: absBundle, BundleDigest: b.BundleDigest,
			JournalPath: filepath.Join(absRecovery, b.JournalFile), Timestamp: now,
			Detail: detail + emergencySuffix,
		}, nil
	}

	if jState == "mutation_intent" || jState == "mutation_attempted" || jState == "recovery_required" || jState == "rollback_attempted" || jState == "rollback_failed" {
		if curMode == b.OriginalMode {
			finalBundleState := "closed_not_mutated"
			finalJournalState := "mutation_never_occurred"
			finalStatus := "mutation_never_occurred"
			detail := fmt.Sprintf("interrupted %s reconciled: %s still at original mode %04o; no mutation needed", jState, b.TargetPath, curMode)
			if jState == "rollback_attempted" || jState == "rollback_failed" {
				finalBundleState = "rolled_back"
				finalJournalState = "rollback_verified"
				finalStatus = "rolled_back"
				detail = fmt.Sprintf("interrupted %s reconciled: %s already restored to original mode %04o", jState, b.TargetPath, curMode)
			}
			// Advance lifecycle legally BEFORE marking bundle finalized so a
			// disallowed transition can never wedge the bundle on disk.
			if jState == "rollback_failed" && finalJournalState == "rollback_verified" {
				if jerr := persistJournal("rollback_attempted", "rollback_attempted", fmt.Sprintf("reconciling interrupted rollback_failed on %s (already at original mode %04o)", b.TargetPath, curMode), now); jerr != nil {
					return ExecutionRecord{}, fmt.Errorf("persist journal rollback_attempted transition: %w", jerr)
				}
			} else if jState == "mutation_attempted" && finalJournalState == "mutation_never_occurred" {
				if jerr := persistJournal("recovery_required", "recovery_required", fmt.Sprintf("reconciling interrupted mutation_attempted on %s (still at original mode %04o)", b.TargetPath, curMode), now); jerr != nil {
					return ExecutionRecord{}, fmt.Errorf("persist journal recovery_required transition: %w", jerr)
				}
			}
			b.State = finalBundleState
			b.RolledBackAt = now
			updated, err := json.MarshalIndent(b, "", "  ")
			if err != nil {
				return ExecutionRecord{}, err
			}
			if testHookBeforePersistBundle != nil {
				if herr := testHookBeforePersistBundle(); herr != nil {
					return ExecutionRecord{}, herr
				}
			}
			if err := stDir.AtomicFile(bundleBase, updated); err != nil {
				return ExecutionRecord{}, fmt.Errorf("persist %s state: %w", finalBundleState, err)
			}
			if testHookBeforePersistJournalFinal != nil {
				if herr := testHookBeforePersistJournalFinal(); herr != nil {
					return ExecutionRecord{}, herr
				}
			}
			if jerr := persistJournal(finalJournalState, finalStatus, detail, now); jerr != nil {
				return ExecutionRecord{}, fmt.Errorf("persist journal %s state: %w", finalJournalState, jerr)
			}
			return ExecutionRecord{
				ActionID: b.ActionID, Operation: b.Operation, TargetResource: b.TargetPath,
				State: finalJournalState, Status: finalStatus,
				BeforeMode: fmt.Sprintf("%04o", curMode), AfterMode: fmt.Sprintf("%04o", curMode),
				RollbackBundle: absBundle, BundleDigest: b.BundleDigest,
				JournalPath: filepath.Join(absRecovery, b.JournalFile), Timestamp: now,
				Detail: detail + emergencySuffix,
			}, nil
		}
		if curMode != b.AppliedMode && !opts.Force {
			return ExecutionRecord{}, fmt.Errorf("intervening_admin_change: interrupted %s reconciliation refused on %s (mode=%04o is neither original %04o nor applied %04o)", jState, b.TargetPath, curMode, b.OriginalMode, b.AppliedMode)
		}
	}

	fdPath := fmt.Sprintf("/proc/self/fd/%d", vt.pinned.Fd())
	openFlags := unix.O_RDONLY | unix.O_CLOEXEC | unix.O_NONBLOCK
	if b.Operation == OpChmodDir {
		openFlags |= unix.O_DIRECTORY
	}
	targetFD, err := unix.Open(fdPath, openFlags, 0)
	if err != nil {
		return ExecutionRecord{}, fmt.Errorf("rollback reopen %s: %w", b.TargetPath, err)
	}
	defer func() { _ = unix.Close(targetFD) }()

	// Legal path from mutation_intent or mutation_attempted requires recovery_required before rollback.
	if jState == "mutation_intent" || jState == "mutation_attempted" {
		if jerr := persistJournal("recovery_required", "recovery_required", fmt.Sprintf("interrupted %s on %s requires recovery before rollback", jState, b.TargetPath), now); jerr != nil {
			return ExecutionRecord{}, fmt.Errorf("persist journal recovery_required state: %w", jerr)
		}
		jState = "recovery_required"
	}

	// Durably record rollback_attempted in the pinned journal BEFORE fchmod!
	if jerr := persistJournal("rollback_attempted", "rollback_attempted", fmt.Sprintf("attempting restore of %s from %04o to %04o", b.TargetPath, curMode, b.OriginalMode), now); jerr != nil {
		return ExecutionRecord{}, fmt.Errorf("persist journal rollback_attempted state: %w", jerr)
	}

	if err := unix.Fchmod(targetFD, b.OriginalMode); err != nil {
		_ = persistJournal("rollback_failed", "rollback_failed", fmt.Sprintf("rollback fchmod failed: %v", err), now)
		return ExecutionRecord{
			ActionID: b.ActionID, Operation: b.Operation, TargetResource: b.TargetPath,
			State: "rollback_failed", Status: "rollback_failed", RollbackBundle: absBundle,
			Timestamp: now, Detail: fmt.Sprintf("rollback fchmod failed: %v", err),
		}, fmt.Errorf("rollback fchmod %s: %w", b.TargetPath, err)
	}
	var post unix.Stat_t
	if err := unix.Fstat(targetFD, &post); err != nil || (post.Mode&0o7777) != b.OriginalMode {
		_ = persistJournal("rollback_failed", "rollback_failed", "post-rollback verification mismatch", now)
		return ExecutionRecord{
			ActionID: b.ActionID, Operation: b.Operation, TargetResource: b.TargetPath,
			State: "rollback_failed", Status: "rollback_failed", RollbackBundle: absBundle,
			Timestamp: now, Detail: "post-rollback verification mismatch",
		}, fmt.Errorf("rollback verification failed on %s", b.TargetPath)
	}

	b.State = "rolled_back"
	b.RolledBackAt = now
	updated, err := json.MarshalIndent(b, "", "  ")
	if err != nil {
		return ExecutionRecord{
			ActionID: b.ActionID, Operation: b.Operation, TargetResource: b.TargetPath,
			State: "recovery_required", Status: "recovery_required", RollbackBundle: absBundle,
			Timestamp: now, Detail: fmt.Sprintf("mode restored to %04o but rollback state encode failed: %v", b.OriginalMode, err),
		}, fmt.Errorf("encode updated rollback bundle: %w", err)
	}
	if testHookBeforePersistBundle != nil {
		if herr := testHookBeforePersistBundle(); herr != nil {
			return ExecutionRecord{
				ActionID: b.ActionID, Operation: b.Operation, TargetResource: b.TargetPath,
				State: "recovery_required", Status: "recovery_required", RollbackBundle: absBundle,
				JournalPath: filepath.Join(absRecovery, b.JournalFile), Timestamp: now,
				Detail: fmt.Sprintf("mode restored to %04o but replay-protection state persistence failed: %v", b.OriginalMode, herr),
			}, fmt.Errorf("persist rollback lifecycle state: %w", herr)
		}
	}
	if err := stDir.AtomicFile(bundleBase, updated); err != nil {
		return ExecutionRecord{
			ActionID: b.ActionID, Operation: b.Operation, TargetResource: b.TargetPath,
			State: "recovery_required", Status: "recovery_required", RollbackBundle: absBundle,
			JournalPath: filepath.Join(absRecovery, b.JournalFile), Timestamp: now,
			Detail: fmt.Sprintf("mode restored to %04o but replay-protection state persistence failed: %v", b.OriginalMode, err),
		}, fmt.Errorf("persist rollback lifecycle state: %w", err)
	}
	detail := fmt.Sprintf("verified restore of %s to original mode %04o", b.TargetPath, b.OriginalMode)
	if testHookBeforePersistJournalFinal != nil {
		if herr := testHookBeforePersistJournalFinal(); herr != nil {
			return ExecutionRecord{
				ActionID: b.ActionID, Operation: b.Operation, TargetResource: b.TargetPath,
				State: "recovery_required", Status: "recovery_required", RollbackBundle: absBundle,
				JournalPath: filepath.Join(absRecovery, b.JournalFile), Timestamp: now,
				Detail: fmt.Sprintf("mode restored to %04o but journal rollback_verified persistence failed: %v", b.OriginalMode, herr),
			}, fmt.Errorf("persist journal rollback_verified state: %w", herr)
		}
	}
	if jerr := persistJournal("rollback_verified", "rolled_back", detail, now); jerr != nil {
		return ExecutionRecord{
			ActionID: b.ActionID, Operation: b.Operation, TargetResource: b.TargetPath,
			State: "recovery_required", Status: "recovery_required", RollbackBundle: absBundle,
			JournalPath: filepath.Join(absRecovery, b.JournalFile), Timestamp: now,
			Detail: fmt.Sprintf("mode restored to %04o but journal rollback_verified persistence failed: %v", b.OriginalMode, jerr),
		}, fmt.Errorf("persist journal rollback_verified state: %w", jerr)
	}
	return ExecutionRecord{
		ActionID:       b.ActionID,
		Operation:      b.Operation,
		TargetResource: b.TargetPath,
		State:          "rollback_verified",
		Status:         "rolled_back",
		BeforeMode:     fmt.Sprintf("%04o", curMode),
		AfterMode:      fmt.Sprintf("%04o", post.Mode&0o7777),
		RollbackBundle: absBundle,
		BundleDigest:   b.BundleDigest,
		JournalPath:    filepath.Join(absRecovery, b.JournalFile),
		Timestamp:      now,
		Detail:         detail,
	}, nil
}

func saveSecureRollbackBundleState(st *storage.State, bundle RollbackBundle) (string, error) {
	tok, err := randomHex(12)
	if err != nil {
		return "", err
	}
	raw, err := json.MarshalIndent(bundle, "", "  ")
	if err != nil {
		return "", err
	}
	base := "rollback-" + tok + ".json"
	if err := st.AtomicFile(base, raw); err != nil {
		return "", err
	}
	return base, nil
}

func randomHex(nBytes int) (string, error) {
	b := make([]byte, nBytes)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}
