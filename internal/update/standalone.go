package update

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/jasonachkar/lasa/deploy"
	"golang.org/x/sys/unix"
)

const (
	maxExtractedBinaryBytes = 64 << 20 // 64 MiB
	diskSpaceMarginBytes    = 4 << 20  // 4 MiB safety margin
)

type standaloneUpdater struct {
	env                Env
	fetcher            Fetcher
	manifestURL        string
	manifestSigURL     string
	keyringASCII       string
	primaryFingerprint string
	allowedHosts       []string
	now                func() time.Time
}

func (u standaloneUpdater) clock() time.Time {
	if u.now != nil {
		return u.now()
	}
	return time.Now().UTC()
}

func (u standaloneUpdater) keyring() (*Keyring, error) {
	armored := u.keyringASCII
	if armored == "" {
		armored = deploy.SigningKeyringASCII()
	}
	fpr := u.primaryFingerprint
	if fpr == "" {
		fpr = deploy.PrimaryFingerprint()
	}
	return LoadPinnedKeyring(armored, fpr, u.clock())
}

func (u standaloneUpdater) fetchManifest(ctx context.Context) (ReleaseManifest, VerifiedSignature, error) {
	if u.fetcher == nil {
		return ReleaseManifest{}, VerifiedSignature{}, fmt.Errorf("no HTTPS fetcher configured")
	}
	mURL := nonEmpty(u.manifestURL, DefaultManifestURL)
	sURL := nonEmpty(u.manifestSigURL, DefaultManifestSigURL)
	kr, err := u.keyring()
	if err != nil {
		return ReleaseManifest{}, VerifiedSignature{}, fmt.Errorf("load pinned signing keyring: %w", err)
	}
	rawManifest, err := u.fetcher.Fetch(ctx, mURL, MaxManifestBytes)
	if err != nil {
		return ReleaseManifest{}, VerifiedSignature{}, fmt.Errorf("fetch release manifest: %w", err)
	}
	rawSig, err := u.fetcher.Fetch(ctx, sURL, pgpMaxArmorBytes)
	if err != nil {
		return ReleaseManifest{}, VerifiedSignature{}, fmt.Errorf("fetch release manifest signature: %w", err)
	}
	return ParseAndVerifyManifest(rawManifest, string(rawSig), kr, u.clock(), u.allowedHosts)
}

func (u standaloneUpdater) Check(ctx context.Context, inst Installation, _ CheckOptions) (CheckResult, error) {
	res := CheckResult{
		Installation:   inst,
		CurrentVersion: inst.Version,
		Source:         nonEmpty(u.manifestURL, DefaultManifestURL),
		MetadataCached: false,
	}

	if inst.OS != "linux" || (inst.Arch != "amd64" && inst.Arch != "arm64") {
		res.Status = StatusUnsupported
		res.Detail = fmt.Sprintf("standalone updates support linux/amd64 and linux/arm64 (got %s/%s)", inst.OS, inst.Arch)
		return res, nil
	}

	manifest, sig, err := u.fetchManifest(ctx)
	if err != nil {
		res.Status = StatusError
		res.Detail = err.Error()
		if strings.Contains(strings.ToLower(err.Error()), "signature") {
			res.NextStep = "Do not bypass verification. Check https://lasa.secureobs.com/current/troubleshooting/ for key rotation or network interference."
		} else {
			res.NextStep = "Check HTTPS connectivity to lasa.secureobs.com and retry."
		}
		return res, nil
	}

	artifact, ok := manifest.FindArtifact(inst.OS, inst.Arch, "tar.gz")
	if !ok {
		res.Status = StatusUnavailable
		res.Detail = fmt.Sprintf("release %s does not list a verified %s/%s archive", manifest.Version, inst.OS, inst.Arch)
		return res, nil
	}

	res.AvailableVersion = manifest.Version
	res.ReleaseNotesURL = manifest.ReleaseNotesURL
	res.ReleaseSummary = manifest.ReleaseSummary
	res.VerifiedSigner = sig.SignerFingerprint
	res.Artifact = &artifact

	// Enforce minimum_updater_version if set by the authenticated manifest.
	curV, errCur := ParseVersion(inst.Version)
	candV, errCand := ParseStableVersion(manifest.Version)
	if errCur != nil || errCand != nil {
		res.Status = StatusError
		res.Detail = fmt.Sprintf("cannot compare versions %q and %q", inst.Version, manifest.Version)
		return res, nil
	}
	if manifest.MinimumUpdaterVersion != "" {
		minV, errMin := ParseStableVersion(manifest.MinimumUpdaterVersion)
		if errMin == nil && curV.Compare(minV) < 0 {
			res.Status = StatusUnsupported
			res.Detail = fmt.Sprintf("release %s requires updater >= %s (installed %s)", manifest.Version, manifest.MinimumUpdaterVersion, inst.Version)
			res.NextStep = "Upgrade manually using the verified release archive at " + manifest.ReleaseNotesURL
			return res, nil
		}
	}

	// Check destination writability / root requirement without modifying anything.
	needsRoot, err := targetRequiresRoot(inst.ResolvedPath, u.env.EUID)
	if err != nil {
		res.Status = StatusError
		res.Detail = err.Error()
		return res, nil
	}
	res.RequiresRoot = needsRoot

	switch candV.Compare(curV) {
	case 1:
		res.Status = StatusUpdateAvailable
		res.UpdateAvailable = true
		res.Detail = fmt.Sprintf("verified release %s available (signed by %s)", manifest.Version, shortFPR(sig.SignerFingerprint))
		res.PlannedCommands = []string{
			fmt.Sprintf("download and verify %s (sha256:%s...)", artifact.URL, artifact.SHA256[:12]),
			fmt.Sprintf("atomically replace %s after verifying executable version %s", inst.ResolvedPath, manifest.Version),
		}
		if needsRoot {
			res.NextStep = "Target executable is owned by root; run sudo lasa update to perform an authenticated in-place replacement."
		}
	case 0:
		res.Status = StatusUpToDate
		res.Detail = fmt.Sprintf("already up to date (%s verified against signed release manifest)", manifest.Version)
	default:
		res.Status = StatusUpToDate
		res.Detail = fmt.Sprintf("installed version %s is newer than stable release %s (downgrade refused)", inst.Version, manifest.Version)
	}
	return res, nil
}

func (u standaloneUpdater) Apply(ctx context.Context, inst Installation, check CheckResult) error {
	targetPath := inst.ResolvedPath
	if targetPath == "" || !filepath.IsAbs(targetPath) || strings.ContainsRune(targetPath, 0) {
		return fmt.Errorf("invalid standalone executable path %q", targetPath)
	}
	if check.RequiresRoot && u.env.EUID != 0 {
		return fmt.Errorf("executable %s requires root privileges; re-run `sudo lasa update` so signature verification and atomic replacement execute inside a single privileged boundary", targetPath)
	}

	// 1. Validate destination directory and target executable BEFORE downloading.
	parentDir, baseName, targetOwner, err := openValidatedTargetDir(targetPath, u.env.EUID)
	if err != nil {
		return err
	}
	defer parentDir.Close()

	// 2. Acquire exclusive update lock to prevent concurrent self-updates.
	lockFile, err := acquireUpdateLock(parentDir, u.env.EUID)
	if err != nil {
		return err
	}
	defer releaseUpdateLock(parentDir, lockFile)

	// 3. Re-fetch and cryptographically verify the release manifest under lock.
	manifest, _, err := u.fetchManifest(ctx)
	if err != nil {
		return err
	}
	curV, err := ParseVersion(inst.Version)
	if err != nil {
		return fmt.Errorf("parse installed version %q: %w", inst.Version, err)
	}
	candV, err := ParseStableVersion(manifest.Version)
	if err != nil {
		return fmt.Errorf("parse release version %q: %w", manifest.Version, err)
	}
	if candV.Compare(curV) <= 0 {
		return nil // Already up to date or newer; never downgrade.
	}
	if manifest.MinimumUpdaterVersion != "" {
		if minV, err := ParseStableVersion(manifest.MinimumUpdaterVersion); err == nil && curV.Compare(minV) < 0 {
			return fmt.Errorf("release %s requires updater >= %s; upgrade manually from %s", manifest.Version, manifest.MinimumUpdaterVersion, manifest.ReleaseNotesURL)
		}
	}

	artifact, ok := manifest.FindArtifact(inst.OS, inst.Arch, "tar.gz")
	if !ok {
		return fmt.Errorf("verified manifest for %s lacks %s/%s tar.gz artifact", manifest.Version, inst.OS, inst.Arch)
	}

	// 4. Download archive into memory/private temp dir with bounded size & timeout.
	archiveBytes, err := u.fetcher.Fetch(ctx, artifact.URL, min(artifact.Size+1024, MaxArchiveBytes))
	if err != nil {
		return fmt.Errorf("download release archive: %w", err)
	}
	if int64(len(archiveBytes)) != artifact.Size {
		return fmt.Errorf("downloaded archive size %d does not match authenticated manifest size %d", len(archiveBytes), artifact.Size)
	}

	// 5. Verify SHA-256 digest of the downloaded archive.
	gotArchiveSum := sha256Hex(archiveBytes)
	if !strings.EqualFold(gotArchiveSum, artifact.SHA256) {
		return fmt.Errorf("archive SHA-256 mismatch: expected %s, got %s", artifact.SHA256, gotArchiveSum)
	}

	// 6. Safely extract bin/lasa from tar.gz (no path traversal, no links, bounded size).
	binaryBytes, err := extractBinaryFromTarGz(archiveBytes)
	if err != nil {
		return fmt.Errorf("extract verified archive: %w", err)
	}
	if artifact.BinarySHA256 != "" {
		gotBinSum := sha256Hex(binaryBytes)
		if !strings.EqualFold(gotBinSum, artifact.BinarySHA256) {
			return fmt.Errorf("extracted binary SHA-256 mismatch: expected %s, got %s", artifact.BinarySHA256, gotBinSum)
		}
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

	stagedFD, err := unix.Openat(int(parentDir.Fd()), stagedName, unix.O_WRONLY|unix.O_CREAT|unix.O_EXCL|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0700)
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
	// Strip any special bits and enforce 0755 (never SUID/SGID).
	if err := unix.Fchmod(stagedFD, 0755); err != nil {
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

	// 10. Copy current known-good executable to backup on the same filesystem
	// so we can recover cleanly if post-replacement verification fails.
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
		// Attempt to restore the previous known-good binary (never an arbitrary older version).
		if hasBackup {
			if restoreErr := unix.Renameat(int(parentDir.Fd()), backupName, int(parentDir.Fd()), baseName); restoreErr == nil {
				hasBackup = false
				_ = parentDir.Sync()
				return fmt.Errorf("post-update verification failed; restored previous known-good executable: %w", err)
			}
		}
		return fmt.Errorf("post-update verification failed: %w", err)
	}

	// Best-effort update of standalone metadata receipt if one exists.
	updateStandaloneReceipt(u.env, targetPath, manifest.Version, inst.Arch, u.clock())
	return nil
}

type uidgid struct {
	uid uint32
	gid uint32
}

func openValidatedTargetDir(targetPath string, euid int) (*os.File, string, uidgid, error) {
	clean := filepath.Clean(targetPath)
	dirPath := filepath.Dir(clean)
	baseName := filepath.Base(clean)
	if baseName == "" || baseName == "." || baseName == ".." || strings.ContainsRune(baseName, '/') {
		return nil, "", uidgid{}, fmt.Errorf("unsafe executable basename %q", baseName)
	}

	// Walk from "/" using O_NOFOLLOW at every component to defeat symlink races.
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
	// Refuse group/world-writable parent directories without sticky bit.
	if dirStat.Mode&0022 != 0 && dirStat.Mode&unix.S_ISVTX == 0 {
		_ = dirFile.Close()
		return nil, "", uidgid{}, fmt.Errorf("refusing to update in group- or world-writable directory %s (mode %04o)", dirPath, dirStat.Mode&07777)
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
	if st.Mode&unix.S_IFMT != unix.S_IFREG {
		return fmt.Errorf("target %s is not a regular file", baseName)
	}
	if st.Nlink > 1 {
		return fmt.Errorf("refusing to replace hard-linked executable %s (links=%d)", baseName, st.Nlink)
	}
	if st.Mode&(unix.S_ISUID|unix.S_ISGID) != 0 {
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
	if st.Mode&unix.S_IFMT != unix.S_IFREG {
		return false, fmt.Errorf("target %s is not a regular file", targetPath)
	}
	if st.Mode&(unix.S_ISUID|unix.S_ISGID) != 0 {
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
	fd, err := unix.Openat(int(dir.Fd()), updateLockName, unix.O_RDWR|unix.O_CREAT|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0600)
	if err != nil {
		return nil, fmt.Errorf("open update lock: %w", err)
	}
	f := os.NewFile(uintptr(fd), updateLockName)
	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil {
		_ = f.Close()
		return nil, err
	}
	if st.Mode&unix.S_IFMT != unix.S_IFREG || int(st.Uid) != euid || st.Mode&0077 != 0 || st.Nlink != 1 {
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
		return nil // Best-effort on filesystems where fstatfs is unsupported.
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
	defer src.Close()

	dstFD, err := unix.Openat(int(dir.Fd()), backupName, unix.O_WRONLY|unix.O_CREAT|unix.O_EXCL|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0700)
	if err != nil {
		return err
	}
	dst := os.NewFile(uintptr(dstFD), backupName)
	if _, err := io.Copy(dst, io.LimitReader(src, maxExtractedBinaryBytes+1)); err != nil {
		_ = dst.Close()
		_ = unix.Unlinkat(int(dir.Fd()), backupName, 0)
		return err
	}
	_ = unix.Fchmod(dstFD, 0755)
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

// extractBinaryFromTarGz safely locates and extracts bin/lasa from a verified
// LASA release tar.gz archive, rejecting traversal, links, duplicate binaries,
// and oversized entries.
func extractBinaryFromTarGz(archive []byte) ([]byte, error) {
	gz, err := gzip.NewReader(bytes.NewReader(archive))
	if err != nil {
		return nil, fmt.Errorf("open gzip stream: %w", err)
	}
	defer gz.Close()

	tr := tar.NewReader(gz)
	var binary []byte
	entries := 0
	for {
		hdr, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil, fmt.Errorf("read tar entry: %w", err)
		}
		entries++
		if entries > 256 {
			return nil, fmt.Errorf("archive contains too many entries")
		}
		if strings.ContainsRune(hdr.Name, 0) || filepath.IsAbs(hdr.Name) {
			return nil, fmt.Errorf("unsafe archive entry path %q", hdr.Name)
		}
		clean := filepath.Clean(strings.TrimPrefix(hdr.Name, "./"))
		if clean == ".." || strings.HasPrefix(clean, "../") || strings.Contains(clean, "/../") {
			return nil, fmt.Errorf("path traversal detected in archive entry %q", hdr.Name)
		}
		if hdr.Typeflag == tar.TypeSymlink || hdr.Typeflag == tar.TypeLink {
			return nil, fmt.Errorf("unexpected link entry %q in release archive", hdr.Name)
		}
		if clean != "bin/lasa" {
			continue
		}
		if hdr.Typeflag != tar.TypeReg {
			return nil, fmt.Errorf("archive entry bin/lasa is not a regular file")
		}
		if binary != nil {
			return nil, fmt.Errorf("archive contains duplicate bin/lasa entries")
		}
		if hdr.Size <= 0 || hdr.Size > maxExtractedBinaryBytes {
			return nil, fmt.Errorf("archive bin/lasa size %d is out of bounds", hdr.Size)
		}
		data, err := io.ReadAll(io.LimitReader(tr, maxExtractedBinaryBytes+1))
		if err != nil {
			return nil, fmt.Errorf("read bin/lasa from archive: %w", err)
		}
		if int64(len(data)) != hdr.Size {
			return nil, fmt.Errorf("truncated bin/lasa entry in archive")
		}
		binary = data
	}
	if len(binary) == 0 {
		return nil, fmt.Errorf("release archive does not contain bin/lasa")
	}
	return binary, nil
}

func verifyBinaryVersion(ctx context.Context, runner CommandRunner, binaryPath, expectedVersion string) error {
	if runner == nil {
		return fmt.Errorf("no command runner available for post-update verification")
	}
	res, err := runner.Run(ctx, binaryPath, []string{"version"}, RunOptions{})
	if err != nil || res.ExitCode != 0 {
		return fmt.Errorf("running %s version failed: %v (%s)", binaryPath, err, strings.TrimSpace(res.Stderr))
	}
	got := strings.TrimSpace(res.Stdout)
	if got != expectedVersion {
		return fmt.Errorf("executable %s reported version %q, expected %q", binaryPath, got, expectedVersion)
	}
	return nil
}

func updateStandaloneReceipt(env Env, targetPath, version, arch string, now time.Time) {
	var receiptPath string
	if env.EUID == 0 && strings.HasPrefix(targetPath, "/usr/local/") {
		receiptPath = "/usr/local/share/lasa/install.json"
	} else if env.HomeDir != "" && strings.HasPrefix(targetPath, filepath.Clean(env.HomeDir)+string(os.PathSeparator)) {
		receiptPath = filepath.Join(env.HomeDir, ".local", "share", "lasa", "install.json")
	}
	if receiptPath == "" {
		return
	}
	if _, err := os.Stat(receiptPath); err != nil {
		return // Only update an existing receipt; never create unexpected files.
	}
	r := StandaloneReceipt{
		Schema:      "lasa.install/v1",
		Method:      "standalone",
		BinaryPath:  targetPath,
		Version:     version,
		Arch:        arch,
		InstalledAt: now.UTC().Format(time.RFC3339),
	}
	data, err := json.MarshalIndent(r, "", "  ")
	if err != nil {
		return
	}
	_ = os.WriteFile(receiptPath, append(data, '\n'), 0600)
}

func sha256Hex(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

func randomHex(nBytes int) (string, error) {
	b := make([]byte, nBytes)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}

func shortFPR(fpr string) string {
	if len(fpr) <= 16 {
		return fpr
	}
	return fpr[len(fpr)-16:]
}
