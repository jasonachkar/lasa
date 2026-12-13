//go:build linux

package remediation

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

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

// ComputeBundleDigest computes a deterministic SHA-256 digest over immutable
// RollbackBundle fields. Note: an unkeyed digest detects accidental corruption
// only; provenance authentication is enforced via binding to the trusted
// ExecutionJournal inside the caller-owned 0700 RecoveryDir.
func (b RollbackBundle) ComputeBundleDigest() (string, error) {
	c := b
	c.BundleDigest = ""
	c.State = ""
	c.RolledBackAt = time.Time{}
	raw, err := json.Marshal(c)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:]), nil
}

// acquireRecoveryLock obtains an exclusive non-blocking flock inside the
// already-verified 0700 recovery directory to prevent concurrent apply/rollback races.
func acquireRecoveryLock(recoveryDir string) (*os.File, error) {
	lockPath := filepath.Join(recoveryDir, ".lasa-remediation.lock")
	fd, err := unix.Open(lockPath, unix.O_CREAT|unix.O_RDWR|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0o600)
	if err != nil {
		return nil, fmt.Errorf("open recovery lock: %w", err)
	}
	if err := unix.Flock(fd, unix.LOCK_EX|unix.LOCK_NB); err != nil {
		_ = unix.Close(fd)
		return nil, fmt.Errorf("recovery directory is locked by another remediation or rollback operation: %w", err)
	}
	return os.NewFile(uintptr(fd), lockPath), nil
}

// validatedTarget holds a pinned O_PATH descriptor and verified stat metadata
// produced by the shared privileged resource-validation boundary used by BOTH
// ApplyPlan and RollbackWithOptions.
type validatedTarget struct {
	pinned *os.File
	st     unix.Stat_t
}

func (v *validatedTarget) Close() {
	if v != nil && v.pinned != nil {
		_ = v.pinned.Close()
	}
}

// validatePrivilegedTarget is the SINGLE shared security boundary enforced for
// BOTH apply and rollback operations:
//   1. Independently trusted target path & write-bit-only transition policy
//   2. Full-path openat2(RESOLVE_BENEATH|RESOLVE_NO_SYMLINKS|RESOLVE_NO_MAGICLINKS)
//   3. File type, fstatfs (non-RO + allowed FS magic), inode, device, UID, mode checks
//   4. POSIX access ACL & security.capability absence checks (never silently clobbers ACL_MASK)
func validatePrivilegedTarget(pol TrustedOperationPolicy, policyAction Action, expectedMode uint32, checkUID bool, expectedUID uint32) (*validatedTarget, error) {
	if err := ValidateTargetPathPolicy(pol, policyAction); err != nil {
		return nil, err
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
	if !allowedFSMagic[int64(sfs.Type)] {
		vt.Close()
		return nil, fmt.Errorf("unsupported filesystem magic 0x%x for automated permission remediation", int64(sfs.Type))
	}

	if vt.st.Ino != policyAction.ExpectedInode || (policyAction.ExpectedDevice != 0 && uint64(vt.st.Dev) != policyAction.ExpectedDevice) {
		vt.Close()
		return nil, fmt.Errorf("resource replacement detected (expected ino=%d dev=%d, actual ino=%d dev=%d)", policyAction.ExpectedInode, policyAction.ExpectedDevice, vt.st.Ino, uint64(vt.st.Dev))
	}
	if checkUID && vt.st.Uid != expectedUID {
		vt.Close()
		return nil, fmt.Errorf("resource ownership changed (expected uid=%d, actual uid=%d)", expectedUID, vt.st.Uid)
	}
	curMode := vt.st.Mode & 0o7777
	if expectedMode != 0 && curMode != expectedMode {
		vt.Close()
		return nil, fmt.Errorf("mode drift detected (expected %04o, actual %04o)", expectedMode, curMode)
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

// ApplyPlan executes ONLY allowlisted, reversible, openat2-resolved low-risk
// group/world write-bit removals from a validated, locally host-bound,
// explicitly approved Plan, with durable error-checked journaling and flock
// concurrency protection.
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
	var lockFile *os.File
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
		recoveryState = st

		lf, err := acquireRecoveryLock(opts.RecoveryDir)
		if err != nil {
			return nil, err
		}
		defer func() { _ = unix.Flock(int(lf.Fd()), unix.LOCK_UN); _ = lf.Close() }()
		lockFile = lf
		_ = lockFile

		tok, err := randomHex(12)
		if err != nil {
			return nil, err
		}
		journalName = "journal-" + tok + ".json"
	}

	journal := ExecutionJournal{
		Schema:     "lasa.remediation-journal/v1",
		PlanDigest: p.PlanDigest,
		HostID:     opts.LocalHost.HostID,
		BootID:     opts.LocalHost.BootID,
		DryRun:     opts.DryRun,
		StartedAt:  nowFn().UTC(),
	}

	flushJournal := func() (string, error) {
		if recoveryState == nil || journalName == "" {
			return "", nil
		}
		journal.UpdatedAt = nowFn().UTC()
		raw, err := json.MarshalIndent(journal, "", "  ")
		if err != nil {
			return "", err
		}
		dest := filepath.Join(opts.RecoveryDir, journalName)
		if err := storage.Atomic(dest, raw); err != nil {
			return "", fmt.Errorf("durable journal persistence failed: %w", err)
		}
		return dest, nil
	}

	// Pre-mutation journal write MUST succeed before any host modification!
	if !opts.DryRun {
		if _, err := flushJournal(); err != nil {
			return nil, err
		}
	}

	var records []ExecutionRecord
	var firstErr error
	for _, a := range p.Actions {
		now := nowFn().UTC()
		if !a.Executable || a.RecommendationOnly || a.Operation == OpRecommendationOnly {
			rec := ExecutionRecord{
				ActionID:       a.ID,
				Operation:      a.Operation,
				TargetResource: a.TargetResource,
				DryRun:         opts.DryRun,
				State:          "skipped_recommendation_only",
				Status:         "skipped_recommendation_only",
				Timestamp:      now,
				Detail:         "operation is recommendation-only and never auto-mutated by LASA",
			}
			records = append(records, rec)
			journal.Records = records
			continue
		}
		rec, err := applyOpenat2Chmod(p, a, opts, journalName, now)
		records = append(records, rec)
		journal.Records = records
		if err != nil {
			journal.PartialError = err.Error()
			if jp, jerr := flushJournal(); jerr != nil {
				records[len(records)-1].Detail += "; journal persist error: " + jerr.Error()
			} else if jp != "" {
				records[len(records)-1].JournalPath = jp
			}
			firstErr = err
			break
		}
		jp, jerr := flushJournal()
		if jerr != nil {
			records[len(records)-1].State = "recovery_required"
			records[len(records)-1].Status = "recovery_required"
			records[len(records)-1].Detail += "; post-mutation journal persistence failed: " + jerr.Error()
			firstErr = fmt.Errorf("action %s succeeded on disk but durable journal persistence failed: %w", a.ID, jerr)
			break
		}
		if jp != "" {
			records[len(records)-1].JournalPath = jp
		}
	}
	return records, firstErr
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

func applyOpenat2Chmod(p Plan, a Action, opts ApplyOptions, journalName string, now time.Time) (ExecutionRecord, error) {
	rec := ExecutionRecord{
		ActionID:       a.ID,
		Operation:      a.Operation,
		TargetResource: a.TargetResource,
		DryRun:         opts.DryRun,
		State:          "pending",
		Timestamp:      now,
	}

	vt, err := validatePrivilegedTarget(opts.Policy, a, a.ExpectedBeforeMode, false, 0)
	if err != nil {
		rec.State = "mutation_failed"
		rec.Status = "rejected"
		rec.Detail = err.Error()
		return rec, fmt.Errorf("action %s: %s", a.ID, rec.Detail)
	}
	defer vt.Close()

	curMode := vt.st.Mode & 0o7777
	rec.BeforeMode = fmt.Sprintf("%04o", curMode)
	rec.State = "preconditions_verified"

	if opts.DryRun {
		rec.Status = "dry_run_ok"
		rec.AfterMode = fmt.Sprintf("%04o", a.ProposedMode)
		rec.Detail = fmt.Sprintf("openat2/ACL/mode preconditions verified; would fchmod %s from %04o to %04o", a.TargetResource, curMode, a.ProposedMode)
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
		Schema:         "lasa.remediation-rollback/v1",
		JournalFile:    journalName,
		PlanDigest:     p.PlanDigest,
		HostID:         opts.LocalHost.HostID,
		BootID:         opts.LocalHost.BootID,
		MountNamespace: opts.LocalHost.MountNamespace,
		ActionID:       a.ID,
		ControlID:      a.ControlID,
		Operation:      a.Operation,
		TargetPath:     a.TargetResource,
		Inode:          vt.st.Ino,
		Device:         uint64(vt.st.Dev),
		UID:            vt.st.Uid,
		GID:            vt.st.Gid,
		OriginalMode:   curMode,
		AppliedMode:    a.ProposedMode,
		HasExtendedACL: false,
		HasFileCaps:    false,
		State:          "active",
		CreatedAt:      now,
	}
	bd, err := bundle.ComputeBundleDigest()
	if err != nil {
		rec.State = "mutation_failed"
		rec.Status = "rejected"
		rec.Detail = fmt.Sprintf("compute rollback digest failed: %v", err)
		return rec, fmt.Errorf("action %s: %s", a.ID, rec.Detail)
	}
	bundle.BundleDigest = bd
	bundlePath, err := saveSecureRollbackBundle(opts.RecoveryDir, bundle)
	if err != nil {
		rec.State = "mutation_failed"
		rec.Status = "rejected"
		rec.Detail = fmt.Sprintf("failed to persist private rollback bundle: %v", err)
		return rec, fmt.Errorf("action %s: %s", a.ID, rec.Detail)
	}
	rec.RollbackBundle = bundlePath
	rec.State = "recovery_persisted"

	rec.State = "mutation_attempted"
	if err := unix.Fchmod(targetFD, a.ProposedMode); err != nil {
		rec.State = "mutation_failed"
		rec.Status = "rejected"
		rec.Detail = fmt.Sprintf("fchmod failed: %v", err)
		return rec, fmt.Errorf("action %s: %s", a.ID, rec.Detail)
	}

	var post unix.Stat_t
	if err := unix.Fstat(targetFD, &post); err != nil || (post.Mode&0o7777) != a.ProposedMode {
		rec.State = "rollback_attempted"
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
	rec.AfterMode = fmt.Sprintf("%04o", post.Mode&0o7777)
	rec.Detail = fmt.Sprintf("verified fchmod %s (%04o -> %04o); private rollback saved at %s", a.TargetResource, curMode, a.ProposedMode, bundlePath)
	return rec, nil
}

// RollbackOptions governs explicitly authorized, locally host-bound,
// journal-authenticated rollback execution.
type RollbackOptions struct {
	LocalHost   *HostBinding
	RecoveryDir string                 // Trusted 0700 recovery directory containing both bundle and journal
	Policy      TrustedOperationPolicy // Independently trusted target policy
	Force       bool                   // Explicit opt-in only if intervening admin drift occurred (default false)
	Now         func() time.Time
}

// Rollback executes RollbackWithOptions using the bundle's parent directory as RecoveryDir.
func Rollback(bundlePath string) (ExecutionRecord, error) {
	return RollbackWithOptions(bundlePath, RollbackOptions{
		RecoveryDir: filepath.Dir(bundlePath),
	})
}

// verifyJournalProvenance verifies that bundlePath is backed by a matching
// mutation_verified ExecutionJournal entry inside the same trusted 0700 RecoveryDir
// (preventing arbitrary/copied/fabricated JSON bundles from authorizing rollback).
func verifyJournalProvenance(absRecovery, absBundle string, b RollbackBundle) error {
	if strings.TrimSpace(b.JournalFile) == "" || strings.ContainsAny(b.JournalFile, `/\`) || b.JournalFile == "." || b.JournalFile == ".." {
		return fmt.Errorf("rollback bundle missing valid trusted journal_file provenance reference")
	}
	jPath := filepath.Join(absRecovery, b.JournalFile)
	jRaw, err := ReadBoundedFile(jPath, 2<<20)
	if err != nil {
		return fmt.Errorf("trusted execution journal %q unavailable (refusing unverified rollback bundle): %w", b.JournalFile, err)
	}
	var j ExecutionJournal
	if err := StrictDecodeJSON(jRaw, &j); err != nil {
		return fmt.Errorf("decode execution journal: %w", err)
	}
	if j.Schema != "lasa.remediation-journal/v1" || j.DryRun {
		return fmt.Errorf("execution journal is invalid or dry-run")
	}
	if j.HostID != b.HostID || j.BootID != b.BootID || j.PlanDigest != b.PlanDigest {
		return fmt.Errorf("execution journal host/boot/plan binding does not match rollback bundle")
	}
	for _, r := range j.Records {
		if r.ActionID == b.ActionID && r.TargetResource == b.TargetPath && r.State == "mutation_verified" && filepath.Clean(r.RollbackBundle) == filepath.Clean(absBundle) {
			return nil
		}
	}
	return fmt.Errorf("no matching mutation_verified journal entry found for rollback bundle %q (fabricated or copied bundle rejected)", filepath.Base(absBundle))
}

// RollbackWithOptions enforces the exact same trusted security boundary as
// ApplyPlan plus mandatory execution-journal provenance verification, flock
// concurrency protection, and strict persistence error reporting.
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

	lockFile, err := acquireRecoveryLock(opts.RecoveryDir)
	if err != nil {
		return ExecutionRecord{}, err
	}
	defer func() { _ = unix.Flock(int(lockFile.Fd()), unix.LOCK_UN); _ = lockFile.Close() }()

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

	raw, err := ReadBoundedFile(absBundle, 1<<20)
	if err != nil {
		return ExecutionRecord{}, err
	}
	var b RollbackBundle
	if err := StrictDecodeJSON(raw, &b); err != nil {
		return ExecutionRecord{}, fmt.Errorf("decode rollback bundle: %w", err)
	}
	if b.Schema != "lasa.remediation-rollback/v1" {
		return ExecutionRecord{}, fmt.Errorf("unsupported rollback bundle schema %q", b.Schema)
	}
	if b.State == "rolled_back" {
		return ExecutionRecord{}, fmt.Errorf("rollback bundle already applied at %s (replay rejected)", b.RolledBackAt.UTC().Format(time.RFC3339))
	}
	if b.State != "active" {
		return ExecutionRecord{}, fmt.Errorf("rollback bundle has non-active state %q", b.State)
	}
	if b.Operation != OpChmodFile && b.Operation != OpChmodDir {
		return ExecutionRecord{}, fmt.Errorf("rollback bundle uses unsupported operation %q", b.Operation)
	}
	// Mandatory local HostID, BootID, and MountNamespace verification (cannot be omitted!).
	if b.HostID == "" || b.HostID != opts.LocalHost.HostID {
		return ExecutionRecord{}, fmt.Errorf("rollback host_id mismatch: bundle=%s local=%s", b.HostID, opts.LocalHost.HostID)
	}
	if b.BootID == "" || opts.LocalHost.BootID == "" || b.BootID != opts.LocalHost.BootID {
		return ExecutionRecord{}, fmt.Errorf("rollback boot_id missing or mismatch: bundle=%q local=%q", b.BootID, opts.LocalHost.BootID)
	}
	if b.MountNamespace == "" || opts.LocalHost.MountNamespace == "" || b.MountNamespace != opts.LocalHost.MountNamespace {
		return ExecutionRecord{}, fmt.Errorf("rollback mount namespace missing or mismatch: bundle=%q local=%q", b.MountNamespace, opts.LocalHost.MountNamespace)
	}
	wantDigest, err := b.ComputeBundleDigest()
	if err != nil || !strings.EqualFold(wantDigest, b.BundleDigest) {
		return ExecutionRecord{}, fmt.Errorf("rollback bundle digest mismatch (tampered recovery artifact)")
	}
	// Verify trusted local execution journal provenance!
	if err := verifyJournalProvenance(absRecovery, absBundle, b); err != nil {
		return ExecutionRecord{}, err
	}

	// Enforce the EXACT SAME shared privileged target validation boundary as ApplyPlan!
	// Validates that the original forward transition (OriginalMode -> AppliedMode) was
	// strictly an allowed write-bit-only transition on an allowed path, no ACLs/caps,
	// non-RO allowed FS, matching inode/device/UID, and matching current applied mode!
	forwardAction := Action{
		ID:                 b.ActionID,
		ControlID:          b.ControlID,
		TargetResource:     b.TargetPath,
		Operation:          b.Operation,
		ExpectedInode:      b.Inode,
		ExpectedDevice:     b.Device,
		ExpectedBeforeMode: b.OriginalMode,
		ProposedMode:       b.AppliedMode,
	}
	wantCurrentMode := b.AppliedMode
	if opts.Force {
		wantCurrentMode = 0
	}
	vt, err := validatePrivilegedTarget(opts.Policy, forwardAction, wantCurrentMode, true, b.UID)
	if err != nil {
		return ExecutionRecord{}, fmt.Errorf("rollback refused: %w", err)
	}
	defer vt.Close()
	curMode := vt.st.Mode & 0o7777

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

	if err := unix.Fchmod(targetFD, b.OriginalMode); err != nil {
		return ExecutionRecord{
			ActionID: b.ActionID, Operation: b.Operation, TargetResource: b.TargetPath,
			State: "rollback_failed", Status: "rollback_failed", RollbackBundle: absBundle,
			Timestamp: time.Now().UTC(), Detail: fmt.Sprintf("rollback fchmod failed: %v", err),
		}, fmt.Errorf("rollback fchmod %s: %w", b.TargetPath, err)
	}
	var post unix.Stat_t
	if err := unix.Fstat(targetFD, &post); err != nil || (post.Mode&0o7777) != b.OriginalMode {
		return ExecutionRecord{
			ActionID: b.ActionID, Operation: b.Operation, TargetResource: b.TargetPath,
			State: "rollback_failed", Status: "rollback_failed", RollbackBundle: absBundle,
			Timestamp: time.Now().UTC(), Detail: "post-rollback verification mismatch",
		}, fmt.Errorf("rollback verification failed on %s", b.TargetPath)
	}

	nowFn := opts.Now
	if nowFn == nil {
		nowFn = time.Now
	}
	now := nowFn().UTC()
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
	if err := storage.Atomic(absBundle, updated); err != nil {
		return ExecutionRecord{
			ActionID: b.ActionID, Operation: b.Operation, TargetResource: b.TargetPath,
			State: "recovery_required", Status: "recovery_required", RollbackBundle: absBundle,
			Timestamp: now, Detail: fmt.Sprintf("mode restored to %04o but replay-protection state persistence failed: %v", b.OriginalMode, err),
		}, fmt.Errorf("persist rollback lifecycle state: %w", err)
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
		Timestamp:      now,
		Detail:         fmt.Sprintf("verified restore of %s to original mode %04o", b.TargetPath, b.OriginalMode),
	}, nil
}

func saveSecureRollbackBundle(recoveryDir string, bundle RollbackBundle) (string, error) {
	tok, err := randomHex(12)
	if err != nil {
		return "", err
	}
	raw, err := json.MarshalIndent(bundle, "", "  ")
	if err != nil {
		return "", err
	}
	dest := filepath.Join(recoveryDir, "rollback-"+tok+".json")
	if err := storage.Atomic(dest, raw); err != nil {
		return "", err
	}
	return dest, nil
}

func randomHex(nBytes int) (string, error) {
	b := make([]byte, nBytes)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}
