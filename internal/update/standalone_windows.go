//go:build windows

package update

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"golang.org/x/sys/windows"
)

func targetRequiresRoot(targetPath string, _ int) (bool, error) {
	p16, err := windows.UTF16PtrFromString(targetPath)
	if err != nil {
		return false, err
	}
	attrs, err := windows.GetFileAttributes(p16)
	if err != nil {
		return false, fmt.Errorf("inspect target executable %s: %w", targetPath, err)
	}
	if attrs&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0 {
		return false, fmt.Errorf("target %s is a reparse point / symlink; refusing to update", targetPath)
	}
	if attrs&windows.FILE_ATTRIBUTE_DIRECTORY != 0 {
		return false, fmt.Errorf("target %s is a directory, not an executable", targetPath)
	}
	// Check whether target lives in a privileged system location (e.g. Program Files).
	lower := strings.ToLower(filepath.Clean(targetPath))
	if strings.Contains(lower, `\program files\`) || strings.Contains(lower, `\program files (x86)\`) || strings.Contains(lower, `\windows\`) {
		var tok windows.Token
		if err := windows.OpenProcessToken(windows.CurrentProcess(), windows.TOKEN_QUERY, &tok); err == nil {
			defer func() { _ = tok.Close() }()
			if !tok.IsElevated() {
				return true, nil
			}
		}
	}
	return false, nil
}

func (u standaloneUpdater) applyStandalone(ctx context.Context, inst Installation, targetPath string) error {
	clean := filepath.Clean(targetPath)
	dirPath := filepath.Dir(clean)
	if _, err := targetRequiresRoot(clean, u.env.EUID); err != nil {
		return err
	}

	// Acquire exclusive lock file in the destination directory.
	lockPath := filepath.Join(dirPath, ".lasa-update.lock")
	lockP16, err := windows.UTF16PtrFromString(lockPath)
	if err != nil {
		return err
	}
	lockH, err := windows.CreateFile(lockP16, windows.GENERIC_READ|windows.GENERIC_WRITE, 0, nil, windows.OPEN_ALWAYS, windows.FILE_ATTRIBUTE_NORMAL|windows.FILE_FLAG_OPEN_REPARSE_POINT, 0)
	if err != nil {
		return fmt.Errorf("open Windows update lock: %w", err)
	}
	var ol windows.Overlapped
	if err := windows.LockFileEx(lockH, windows.LOCKFILE_EXCLUSIVE_LOCK|windows.LOCKFILE_FAIL_IMMEDIATELY, 0, 1, 0, &ol); err != nil {
		_ = windows.CloseHandle(lockH)
		return fmt.Errorf("another lasa update is already in progress: %w", err)
	}
	defer func() {
		_ = windows.UnlockFileEx(lockH, 0, 1, 0, &ol)
		_ = windows.CloseHandle(lockH)
		_ = os.Remove(lockPath)
	}()

	manifest, binaryBytes, err := u.fetchAndExtractVerifiedBinary(ctx, inst)
	if err != nil {
		return err
	}
	if binaryBytes == nil {
		return nil
	}

	token, err := randomHex(8)
	if err != nil {
		return err
	}
	stagedPath := filepath.Join(dirPath, ".lasa-update-"+token+".exe")
	backupPath := filepath.Join(dirPath, ".lasa-backup-"+token+".prev.exe")

	if err := os.WriteFile(stagedPath, binaryBytes, 0o700); err != nil { // #nosec G306 -- a staged executable needs the owner execute bit
		return fmt.Errorf("stage Windows executable: %w", err)
	}
	defer func() { _ = os.Remove(stagedPath) }()

	if err := verifyBinaryVersion(ctx, u.env.Runner, stagedPath, manifest.Version); err != nil {
		return fmt.Errorf("staged executable verification failed (existing installation preserved): %w", err)
	}

	// On Windows, a running executable cannot be overwritten in-place, but it CAN
	// be renamed out of the way on the same NTFS volume before moving the new binary in.
	clean16, err := windows.UTF16PtrFromString(clean)
	if err != nil {
		return err
	}
	backup16, err := windows.UTF16PtrFromString(backupPath)
	if err != nil {
		return err
	}
	staged16, err := windows.UTF16PtrFromString(stagedPath)
	if err != nil {
		return err
	}
	if err := windows.MoveFileEx(clean16, backup16, windows.MOVEFILE_REPLACE_EXISTING|windows.MOVEFILE_WRITE_THROUGH); err != nil {
		return fmt.Errorf("stage Windows backup rename: %w", err)
	}
	if err := windows.MoveFileEx(staged16, clean16, windows.MOVEFILE_REPLACE_EXISTING|windows.MOVEFILE_WRITE_THROUGH); err != nil {
		_ = windows.MoveFileEx(backup16, clean16, windows.MOVEFILE_REPLACE_EXISTING|windows.MOVEFILE_WRITE_THROUGH)
		return fmt.Errorf("swap Windows executable: %w", err)
	}
	if err := verifyBinaryVersion(ctx, u.env.Runner, clean, manifest.Version); err != nil {
		_ = windows.MoveFileEx(backup16, clean16, windows.MOVEFILE_REPLACE_EXISTING|windows.MOVEFILE_WRITE_THROUGH)
		return fmt.Errorf("post-update verification failed; restored previous executable: %w", err)
	}
	_ = os.Remove(backupPath)
	updateStandaloneReceipt(u.env, clean, manifest.Version, inst.Arch, u.clock())
	return nil
}
