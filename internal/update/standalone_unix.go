//go:build unix

package update

import (
	"context"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"golang.org/x/sys/unix"
)

type uidgid struct {
	uid uint32
	gid uint32
}

func (u standaloneUpdater) applyStandalone(ctx context.Context, inst Installation, targetPath string) error {
	// 1. Validate destination directory and target executable BEFORE downloading.
	parentDir, baseName, targetOwner, err := openValidatedTargetDir(targetPath, u.env.EUID)
	if err != nil {
		return err
	}
	defer func() { _ = parentDir.Close() }()

	// 2. Acquire exclusive update lock to prevent concurrent self-updates.
	lockFile, err := acquireUpdateLock(parentDir, u.env.EUID)
	if err != nil {
		return err
	}
	defer releaseUpdateLock(parentDir, lockFile)

	// 3-6. Re-fetch, verify manifest, download archive, verify SHA-256, extract binary.
	manifest, binaryBytes, err := u.fetchAndExtractVerifiedBinary(ctx, inst)
	if err != nil {
		return err
	}
	if binaryBytes == nil {
		return nil // Already up to date or newer; never downgrade.
	}

	// 7. Verify sufficient free disk space on the destination filesystem.
	needed := uint64(len(binaryBytes))*2 + diskSpaceMarginBytes
	if err := checkFreeSpace(parentDir, needed); err != nil {
		return err
	}

	// 8. Stage new executable on the SAME filesystem with safe 0755 permissions (no SUID/SGID).
	token, err := randomHex(8)
	if err != nil {
		return err
	}
	stagedName := ".lasa-update-" + token + ".tmp"
	backupName := ".lasa-backup-" + token + ".prev"

	stagedFD, err := unix.Openat(int(parentDir.Fd()), stagedName, unix.O_WRONLY|unix.O_CREAT|unix.O_EXCL|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0o700)
	if err != nil {
		return fmt.Errorf("create staged executable: %w", err)
	}
	stagedFile := os.NewFile(uintptr(stagedFD), filepath.Join(filepath.Dir(targetPath), stagedName))
	stagedUnlinked := false
	cleanupStaged := func() {
		_ = stagedFile.Close()
		if !stagedUnlinked {
			_ = unix.Unlinkat(int(parentDir.Fd()), stagedName, 0)
			stagedUnlinked = true
		}
	}
	defer cleanupStaged()

	if _, err := stagedFile.Write(binaryBytes); err != nil {
		return fmt.Errorf("write staged executable: %w", err)
	}
	if err := unix.Fchmod(stagedFD, 0o755); err != nil {
		return fmt.Errorf("set staged permissions: %w", err)
	}
	if u.env.EUID == 0 {
		_ = unix.Fchown(stagedFD, int(targetOwner.uid), int(targetOwner.gid))
	}
	if err := stagedFile.Sync(); err != nil {
		return fmt.Errorf("sync staged executable: %w", err)
	}
	if err := stagedFile.Close(); err != nil {
		return fmt.Errorf("close staged executable: %w", err)
	}

	// 9. Verify the staged executable runs and reports the exact expected version
	// BEFORE replacing the existing binary.
	stagedPath := filepath.Join(filepath.Dir(targetPath), stagedName)
	if err := verifyBinaryVersion(ctx, u.env.Runner, stagedPath, manifest.Version); err != nil {
		return fmt.Errorf("staged executable verification failed (existing installation preserved): %w", err)
	}

	// 10. Copy current known-good executable to backup on the same filesystem.
	hasBackup := false
	if err := copyExistingBackup(parentDir, baseName, backupName, targetOwner, u.env.EUID); err == nil {
		hasBackup = true
		defer func() {
			if hasBackup {
				_ = unix.Unlinkat(int(parentDir.Fd()), backupName, 0)
			}
		}()
	}

	// 11. Re-validate target is still a regular file with no SUID/SGID just before swap.
	if err := validateTargetRegular(parentDir, baseName, u.env.EUID); err != nil {
		return fmt.Errorf("target changed before replacement (existing installation preserved): %w", err)
	}

	// 12. Atomically replace the executable on the same filesystem.
	if err := unix.Renameat(int(parentDir.Fd()), stagedName, int(parentDir.Fd()), baseName); err != nil {
		return fmt.Errorf("atomic executable replacement failed (existing installation preserved): %w", err)
	}
	stagedUnlinked = true
	_ = parentDir.Sync()

	// 13. Post-replacement verification of the live executable path.
	if err := verifyBinaryVersion(ctx, u.env.Runner, targetPath, manifest.Version); err != nil {
		if hasBackup {
			if restoreErr := unix.Renameat(int(parentDir.Fd()), backupName, int(parentDir.Fd()), baseName); restoreErr == nil {
				hasBackup = false
				_ = parentDir.Sync()
				return fmt.Errorf("post-update verification failed; restored previous known-good executable: %w", err)
			}
		}
		return fmt.Errorf("post-update verification failed: %w", err)
	}

	updateStandaloneReceipt(u.env, targetPath, manifest.Version, inst.Arch, u.clock())
	return nil
}

func openValidatedTargetDir(targetPath string, euid int) (*os.File, string, uidgid, error) {
	clean := filepath.Clean(targetPath)
	dirPath := filepath.Dir(clean)
	baseName := filepath.Base(clean)
	if baseName == "" || baseName == "." || baseName == ".." || strings.ContainsRune(baseName, '/') {
		return nil, "", uidgid{}, fmt.Errorf("unsafe executable basename %q", baseName)
	}

	fd, err := unix.Open("/", unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, "", uidgid{}, fmt.Errorf("open root directory: %w", err)
	}
	for _, part := range strings.Split(strings.TrimPrefix(dirPath, "/"), "/") {
		if part == "" {
			continue
		}
		next, err := unix.Openat(fd, part, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
		if err != nil {
			_ = unix.Close(fd)
			return nil, "", uidgid{}, fmt.Errorf("unsafe or inaccessible parent directory component %q in %s: %w", part, dirPath, err)
		}
		_ = unix.Close(fd)
		fd = next
	}

	dirFile := os.NewFile(uintptr(fd), dirPath)
	var dirStat unix.Stat_t
	if err := unix.Fstat(fd, &dirStat); err != nil {
		_ = dirFile.Close()
		return nil, "", uidgid{}, err
	}
	if uint32(dirStat.Mode)&0o022 != 0 && uint32(dirStat.Mode)&unix.S_ISVTX == 0 {
		_ = dirFile.Close()
		return nil, "", uidgid{}, fmt.Errorf("refusing to update in group- or world-writable directory %s (mode %04o)", dirPath, uint32(dirStat.Mode)&0o7777)
	}
	if euid != 0 && int(dirStat.Uid) != euid {
		_ = dirFile.Close()
		return nil, "", uidgid{}, fmt.Errorf("directory %s is owned by uid %d (current uid %d); run with appropriate privileges", dirPath, dirStat.Uid, euid)
	}
	if err := validateTargetRegular(dirFile, baseName, euid); err != nil {
		_ = dirFile.Close()
		return nil, "", uidgid{}, err
	}
	var st unix.Stat_t
	if err := unix.Fstatat(fd, baseName, &st, unix.AT_SYMLINK_NOFOLLOW); err != nil {
		_ = dirFile.Close()
		return nil, "", uidgid{}, err
	}
	return dirFile, baseName, uidgid{uid: st.Uid, gid: st.Gid}, nil
}

func validateTargetRegular(dir *os.File, baseName string, euid int) error {
	var st unix.Stat_t
	if err := unix.Fstatat(int(dir.Fd()), baseName, &st, unix.AT_SYMLINK_NOFOLLOW); err != nil {
		return fmt.Errorf("stat target executable %s: %w", baseName, err)
	}
	if uint32(st.Mode)&unix.S_IFMT != unix.S_IFREG {
		return fmt.Errorf("target %s is not a regular file", baseName)
	}
	if st.Nlink > 1 {
		return fmt.Errorf("refusing to replace hard-linked executable %s (links=%d)", baseName, st.Nlink)
	}
	if uint32(st.Mode)&(unix.S_ISUID|unix.S_ISGID) != 0 {
		return fmt.Errorf("refusing to replace executable %s with SUID/SGID bits set", baseName)
	}
	if euid != 0 && int(st.Uid) != euid {
		return fmt.Errorf("executable %s is owned by uid %d (current uid %d)", baseName, st.Uid, euid)
	}
	return nil
}

func targetRequiresRoot(targetPath string, euid int) (bool, error) {
	var st unix.Stat_t
	if err := unix.Lstat(targetPath, &st); err != nil {
		return false, fmt.Errorf("inspect target executable %s: %w", targetPath, err)
	}
	if uint32(st.Mode)&unix.S_IFMT != unix.S_IFREG {
		return false, fmt.Errorf("target %s is not a regular file", targetPath)
	}
	if uint32(st.Mode)&(unix.S_ISUID|unix.S_ISGID) != 0 {
		return false, fmt.Errorf("target %s has SUID/SGID bits set; refusing to update", targetPath)
	}
	if euid == 0 {
		return false, nil
	}
	if st.Uid == 0 {
		return true, nil
	}
	if int(st.Uid) != euid {
		return false, fmt.Errorf("target %s is owned by uid %d (current uid %d)", targetPath, st.Uid, euid)
	}
	return false, nil
}

const updateLockName = ".lasa-update.lock"

func acquireUpdateLock(dir *os.File, euid int) (*os.File, error) {
	fd, err := unix.Openat(int(dir.Fd()), updateLockName, unix.O_RDWR|unix.O_CREAT|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0o600)
	if err != nil {
		return nil, fmt.Errorf("open update lock: %w", err)
	}
	f := os.NewFile(uintptr(fd), updateLockName)
	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil {
		_ = f.Close()
		return nil, err
	}
	if uint32(st.Mode)&unix.S_IFMT != unix.S_IFREG || int(st.Uid) != euid || uint32(st.Mode)&0o077 != 0 || st.Nlink != 1 {
		_ = f.Close()
		return nil, fmt.Errorf("unsafe update lock file detected")
	}
	if err := unix.Flock(fd, unix.LOCK_EX|unix.LOCK_NB); err != nil {
		_ = f.Close()
		return nil, fmt.Errorf("another lasa update is already in progress: %w", err)
	}
	return f, nil
}

func releaseUpdateLock(dir *os.File, lock *os.File) {
	if lock == nil {
		return
	}
	_ = unix.Unlinkat(int(dir.Fd()), updateLockName, 0)
	_ = unix.Flock(int(lock.Fd()), unix.LOCK_UN)
	_ = lock.Close()
}

func checkFreeSpace(dir *os.File, needed uint64) error {
	var fs unix.Statfs_t
	if err := unix.Fstatfs(int(dir.Fd()), &fs); err != nil {
		return nil
	}
	if fs.Bsize <= 0 {
		return nil
	}
	avail := uint64(fs.Bavail) * uint64(fs.Bsize)
	if avail < needed {
		return fmt.Errorf("insufficient disk space in %s: %d bytes available, %d bytes required", dir.Name(), avail, needed)
	}
	return nil
}

func copyExistingBackup(dir *os.File, baseName, backupName string, owner uidgid, euid int) error {
	srcFD, err := unix.Openat(int(dir.Fd()), baseName, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return err
	}
	src := os.NewFile(uintptr(srcFD), baseName)
	defer func() { _ = src.Close() }()

	dstFD, err := unix.Openat(int(dir.Fd()), backupName, unix.O_WRONLY|unix.O_CREAT|unix.O_EXCL|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0o700)
	if err != nil {
		return err
	}
	dst := os.NewFile(uintptr(dstFD), backupName)
	if _, err := io.Copy(dst, io.LimitReader(src, maxExtractedBinaryBytes+1)); err != nil {
		_ = dst.Close()
		_ = unix.Unlinkat(int(dir.Fd()), backupName, 0)
		return err
	}
	_ = unix.Fchmod(dstFD, 0o755)
	if euid == 0 {
		_ = unix.Fchown(dstFD, int(owner.uid), int(owner.gid))
	}
	if err := dst.Sync(); err != nil {
		_ = dst.Close()
		_ = unix.Unlinkat(int(dir.Fd()), backupName, 0)
		return err
	}
	return dst.Close()
}
