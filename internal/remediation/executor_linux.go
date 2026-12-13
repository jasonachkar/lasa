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
// Rejects procfs, sysfs, NFS, CIFS, VFAT, FUSE, and unknown pseudo-filesystems.
var allowedFSMagic = map[int64]bool{
	0xef53:     true, // EXT2/3/4
	0x58465342: true, // XFS
	0x9123683e: true, // BTRFS
	0x01021994: true, // TMPFS (for disposable sandboxes)
	0x794c7630: true, // OVERLAYFS (container rootfs)
}

// ComputeBundleDigest computes a deterministic SHA-256 digest over a RollbackBundle
// (excluding BundleDigest, State, and RolledBackAt so immutable identity fields
// remain tamper-evident across the rollback lifecycle).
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

// ApplyPlan executes ONLY allowlisted, reversible, openat2-resolved low-risk
// operations from a validated, locally host-bound, explicitly approved Plan.
// Persists a durable per-action ExecutionJournal so partial execution results
// are preserved even when a subsequent action fails.
//
// NOTE: Uses openat2 (RESOLVE_BENEATH|RESOLVE_NO_SYMLINKS|RESOLVE_NO_MAGICLINKS)
// and descriptor-based fchmod, reducing symlink/ancestor races; a concurrent
// privileged root actor modifying metadata between check and fchmod remains a
// documented kernel race (never advertised as "zero TOCTOU").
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
	}

	journal := ExecutionJournal{
		Schema:     "lasa.remediation-journal/v1",
		PlanDigest: p.PlanDigest,
		HostID:     opts.LocalHost.HostID,
		BootID:     opts.LocalHost.BootID,
		DryRun:     opts.DryRun,
		StartedAt:  nowFn().UTC(),
	}
	journalName := ""
	if recoveryState != nil {
		tok, err := randomHex(12)
		if err != nil {
			return nil, err
		}
		journalName = "journal-" + tok + ".json"
	}
	flushJournal := func() string {
		if recoveryState == nil || journalName == "" {
			return ""
		}
		journal.UpdatedAt = nowFn().UTC()
		raw, err := json.MarshalIndent(journal, "", "  ")
		if err != nil {
			return ""
		}
		dest := filepath.Join(opts.RecoveryDir, journalName)
		if err := storage.Atomic(dest, raw); err != nil {
			return ""
		}
		return dest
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
		rec, err := applyOpenat2Chmod(p, a, opts, now)
		if jp := flushJournal(); jp != "" {
			rec.JournalPath = jp
		}
		records = append(records, rec)
		journal.Records = records
		if err != nil {
			journal.PartialError = err.Error()
			_ = flushJournal()
			firstErr = err
			break
		}
		_ = flushJournal()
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
	// openat2 with RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS | RESOLVE_NO_MAGICLINKS
	// validates every ancestor component, not only the final path component.
	return linux.Open(cleanRoot, rel, unix.O_PATH)
}

func applyOpenat2Chmod(p Plan, a Action, opts ApplyOptions, now time.Time) (ExecutionRecord, error) {
	rec := ExecutionRecord{
		ActionID:       a.ID,
		Operation:      a.Operation,
		TargetResource: a.TargetResource,
		DryRun:         opts.DryRun,
		State:          "pending",
		Timestamp:      now,
	}

	// Step 1: Pin target via openat2(O_PATH) across the full ancestor chain
	// BEFORE opening for I/O (avoids blocking on FIFOs/device nodes).
	pinned, err := openPinnedTarget(opts.Policy, a.TargetResource)
	if err != nil {
		rec.State = "mutation_failed"
		rec.Status = "rejected"
		rec.Detail = fmt.Sprintf("openat2 full-path resolution failed: %v", err)
		return rec, fmt.Errorf("action %s: %s", a.ID, rec.Detail)
	}
	defer func() { _ = pinned.Close() }()

	var st unix.Stat_t
	if err := unix.Fstat(int(pinned.Fd()), &st); err != nil {
		rec.State = "mutation_failed"
		rec.Status = "rejected"
		rec.Detail = fmt.Sprintf("fstat on pinned descriptor failed: %v", err)
		return rec, fmt.Errorf("action %s: %s", a.ID, rec.Detail)
	}

	// Step 2: Validate exact file type, filesystem type, read-only mount, inode, device, and mode.
	fileType := st.Mode & unix.S_IFMT
	if a.Operation == OpChmodFile && fileType != unix.S_IFREG {
		rec.State = "mutation_failed"
		rec.Status = "rejected"
		rec.Detail = "target is not a regular file (special files/devices/sockets/symlinks rejected)"
		return rec, fmt.Errorf("action %s: %s", a.ID, rec.Detail)
	}
	if a.Operation == OpChmodDir && fileType != unix.S_IFDIR {
		rec.State = "mutation_failed"
		rec.Status = "rejected"
		rec.Detail = "target is not a directory"
		return rec, fmt.Errorf("action %s: %s", a.ID, rec.Detail)
	}

	var sfs unix.Statfs_t
	if err := unix.Fstatfs(int(pinned.Fd()), &sfs); err != nil {
		rec.State = "mutation_failed"
		rec.Status = "rejected"
		rec.Detail = fmt.Sprintf("fstatfs failed: %v", err)
		return rec, fmt.Errorf("action %s: %s", a.ID, rec.Detail)
	}
	if sfs.Flags&unix.ST_RDONLY != 0 {
		rec.State = "mutation_failed"
		rec.Status = "rejected"
		rec.Detail = "target resides on a read-only mount"
		return rec, fmt.Errorf("action %s: %s", a.ID, rec.Detail)
	}
	if !allowedFSMagic[int64(sfs.Type)] {
		rec.State = "mutation_failed"
		rec.Status = "rejected"
		rec.Detail = fmt.Sprintf("unsupported filesystem magic 0x%x for automated permission remediation", int64(sfs.Type))
		return rec, fmt.Errorf("action %s: %s", a.ID, rec.Detail)
	}

	if st.Ino != a.ExpectedInode || (a.ExpectedDevice != 0 && uint64(st.Dev) != a.ExpectedDevice) {
		rec.State = "mutation_failed"
		rec.Status = "rejected"
		rec.Detail = fmt.Sprintf("resource replacement detected (expected ino=%d dev=%d, actual ino=%d dev=%d)", a.ExpectedInode, a.ExpectedDevice, st.Ino, uint64(st.Dev))
		return rec, fmt.Errorf("action %s: %s", a.ID, rec.Detail)
	}
	curMode := st.Mode & 0o7777
	rec.BeforeMode = fmt.Sprintf("%04o", curMode)
	if curMode != a.ExpectedBeforeMode {
		rec.State = "mutation_failed"
		rec.Status = "rejected"
		rec.Detail = fmt.Sprintf("before-state drift detected (expected mode %04o, actual %04o)", a.ExpectedBeforeMode, curMode)
		return rec, fmt.Errorf("action %s: %s", a.ID, rec.Detail)
	}

	// Step 3: Inspect extended POSIX ACLs and file capabilities via our pinned
	// proc-fd reference. Because POSIX chmod overwrites ACL_MASK and alters
	// effective ACL permissions in ways numeric mode restoration alone cannot
	// reverse, refuse execution when extended ACLs or file capabilities exist.
	fdPath := fmt.Sprintf("/proc/self/fd/%d", pinned.Fd())
	xbuf := make([]byte, 4096)
	hasACL := false
	if n, xe := unix.Getxattr(fdPath, "system.posix_acl_access", xbuf); xe == nil && n > 0 {
		hasACL = true
	} else if xe != nil && !errors.Is(xe, unix.ENODATA) && !errors.Is(xe, unix.EOPNOTSUPP) {
		rec.State = "mutation_failed"
		rec.Status = "rejected"
		rec.Detail = fmt.Sprintf("cannot verify POSIX ACL absence before chmod: %v", xe)
		return rec, fmt.Errorf("action %s: %s", a.ID, rec.Detail)
	}
	if hasACL {
		rec.State = "mutation_failed"
		rec.Status = "rejected"
		rec.Detail = "target carries extended POSIX access ACLs; chmod would overwrite ACL_MASK (refusing automated mutation)"
		return rec, fmt.Errorf("action %s: %s", a.ID, rec.Detail)
	}
	hasCaps := false
	if n, xe := unix.Getxattr(fdPath, "security.capability", xbuf); xe == nil && n > 0 {
		hasCaps = true
	} else if xe != nil && !errors.Is(xe, unix.ENODATA) && !errors.Is(xe, unix.EOPNOTSUPP) {
		rec.State = "mutation_failed"
		rec.Status = "rejected"
		rec.Detail = fmt.Sprintf("cannot verify security.capability absence before chmod: %v", xe)
		return rec, fmt.Errorf("action %s: %s", a.ID, rec.Detail)
	}
	if hasCaps {
		rec.State = "mutation_failed"
		rec.Status = "rejected"
		rec.Detail = "target carries Linux file capabilities (security.capability); refusing automated mutation"
		return rec, fmt.Errorf("action %s: %s", a.ID, rec.Detail)
	}

	rec.State = "preconditions_verified"
	if opts.DryRun {
		rec.Status = "dry_run_ok"
		rec.AfterMode = fmt.Sprintf("%04o", a.ProposedMode)
		rec.Detail = fmt.Sprintf("openat2/ACL/mode preconditions verified; would fchmod %s from %04o to %04o", a.TargetResource, curMode, a.ProposedMode)
		return rec, nil
	}

	// Step 4: Re-open concrete descriptor from pinned O_PATH via /proc/self/fd
	// for fchmod, and verify inode/device still match.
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
	if err := unix.Fstat(targetFD, &st2); err != nil || st2.Ino != st.Ino || st2.Dev != st.Dev {
		rec.State = "mutation_failed"
		rec.Status = "rejected"
		rec.Detail = "descriptor identity changed during reopen"
		return rec, fmt.Errorf("action %s: %s", a.ID, rec.Detail)
	}

	// Step 5: Persist tamper-evident private rollback bundle using a random
	// filename (never incorporating untrusted Action.ID) inside the verified
	// 0700 recovery directory BEFORE mutating the target.
	bundle := RollbackBundle{
		Schema:         "lasa.remediation-rollback/v1",
		PlanDigest:     p.PlanDigest,
		HostID:         opts.LocalHost.HostID,
		BootID:         opts.LocalHost.BootID,
		MountNamespace: opts.LocalHost.MountNamespace,
		ActionID:       a.ID,
		Operation:      a.Operation,
		TargetPath:     a.TargetResource,
		Inode:          st.Ino,
		Device:         uint64(st.Dev),
		UID:            st.Uid,
		GID:            st.Gid,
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

	// Step 6: Apply bounded permission change on the pinned descriptor.
	rec.State = "mutation_attempted"
	if err := unix.Fchmod(targetFD, a.ProposedMode); err != nil {
		rec.State = "mutation_failed"
		rec.Status = "rejected"
		rec.Detail = fmt.Sprintf("fchmod failed: %v", err)
		return rec, fmt.Errorf("action %s: %s", a.ID, rec.Detail)
	}

	// Step 7: Post-mutation verification on the pinned descriptor; roll back on mismatch.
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

// RollbackOptions governs explicitly authorized, host-bound rollback execution.
type RollbackOptions struct {
	LocalHost   *HostBinding
	RecoveryDir string                 // Trusted 0700 recovery directory that MUST contain the bundle
	Policy      TrustedOperationPolicy // Independently trusted target root
	Force       bool                   // Explicit opt-in only if intervening admin drift occurred (default false)
	Now         func() time.Time
}

// Rollback restores a previously applied low-risk operation from a verified
// RollbackBundle inside a trusted 0700 recovery directory after enforcing local
// host identity, bundle digest integrity, replay protection, openat2 path
// resolution, inode/device/applied-mode checks, and post-rollback verification.
func Rollback(bundlePath string) (ExecutionRecord, error) {
	return RollbackWithOptions(bundlePath, RollbackOptions{
		RecoveryDir: filepath.Dir(bundlePath),
	})
}

// RollbackWithOptions executes hardened rollback with explicit options.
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
	if b.HostID == "" || b.HostID != opts.LocalHost.HostID {
		return ExecutionRecord{}, fmt.Errorf("rollback host_id mismatch: bundle=%s local=%s", b.HostID, opts.LocalHost.HostID)
	}
	if b.MountNamespace != "" && opts.LocalHost.MountNamespace != "" && b.MountNamespace != opts.LocalHost.MountNamespace {
		return ExecutionRecord{}, fmt.Errorf("rollback mount namespace mismatch: bundle=%s local=%s", b.MountNamespace, opts.LocalHost.MountNamespace)
	}
	wantDigest, err := b.ComputeBundleDigest()
	if err != nil || !strings.EqualFold(wantDigest, b.BundleDigest) {
		return ExecutionRecord{}, fmt.Errorf("rollback bundle digest mismatch (tampered recovery artifact)")
	}

	pinned, err := openPinnedTarget(opts.Policy, b.TargetPath)
	if err != nil {
		return ExecutionRecord{}, fmt.Errorf("rollback openat2 %s: %w", b.TargetPath, err)
	}
	defer func() { _ = pinned.Close() }()
	var st unix.Stat_t
	if err := unix.Fstat(int(pinned.Fd()), &st); err != nil {
		return ExecutionRecord{}, err
	}
	if st.Ino != b.Inode || uint64(st.Dev) != b.Device {
		return ExecutionRecord{}, fmt.Errorf("rollback refused: target %s inode/device changed", b.TargetPath)
	}
	curMode := st.Mode & 0o7777
	if curMode != b.AppliedMode && !opts.Force {
		return ExecutionRecord{}, fmt.Errorf("rollback refused: intervening change detected on %s (expected applied mode %04o, actual %04o)", b.TargetPath, b.AppliedMode, curMode)
	}

	fdPath := fmt.Sprintf("/proc/self/fd/%d", pinned.Fd())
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
	if err == nil {
		_ = storage.Atomic(absBundle, updated)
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
	// Cryptographically random filename completely independent of untrusted Action.ID.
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
