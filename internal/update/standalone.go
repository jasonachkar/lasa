package update

import (
	"archive/tar"
	"archive/zip"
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
		return fmt.Errorf("executable %s requires elevated privileges; re-run with administrator/root privileges so signature verification and atomic replacement execute inside a single privileged boundary", targetPath)
	}
	return u.applyStandalone(ctx, inst, targetPath)
}

func (u standaloneUpdater) fetchAndExtractVerifiedBinary(ctx context.Context, inst Installation) (ReleaseManifest, []byte, error) {
	manifest, _, err := u.fetchManifest(ctx)
	if err != nil {
		return ReleaseManifest{}, nil, err
	}
	curV, err := ParseVersion(inst.Version)
	if err != nil {
		return ReleaseManifest{}, nil, fmt.Errorf("parse installed version %q: %w", inst.Version, err)
	}
	candV, err := ParseStableVersion(manifest.Version)
	if err != nil {
		return ReleaseManifest{}, nil, fmt.Errorf("parse release version %q: %w", manifest.Version, err)
	}
	if candV.Compare(curV) <= 0 {
		return manifest, nil, nil
	}
	if manifest.MinimumUpdaterVersion != "" {
		if minV, err := ParseStableVersion(manifest.MinimumUpdaterVersion); err == nil && curV.Compare(minV) < 0 {
			return ReleaseManifest{}, nil, fmt.Errorf("release %s requires updater >= %s; upgrade manually from %s", manifest.Version, manifest.MinimumUpdaterVersion, manifest.ReleaseNotesURL)
		}
	}

	archiveFmt := "tar.gz"
	if inst.OS == "windows" {
		archiveFmt = "zip"
	}
	artifact, ok := manifest.FindArtifact(inst.OS, inst.Arch, archiveFmt)
	if !ok {
		return ReleaseManifest{}, nil, fmt.Errorf("verified manifest for %s lacks %s/%s %s artifact", manifest.Version, inst.OS, inst.Arch, archiveFmt)
	}

	archiveBytes, err := u.fetcher.Fetch(ctx, artifact.URL, min(artifact.Size+1024, MaxArchiveBytes))
	if err != nil {
		return ReleaseManifest{}, nil, fmt.Errorf("download release archive: %w", err)
	}
	if int64(len(archiveBytes)) != artifact.Size {
		return ReleaseManifest{}, nil, fmt.Errorf("downloaded archive size %d does not match authenticated manifest size %d", len(archiveBytes), artifact.Size)
	}
	gotArchiveSum := sha256Hex(archiveBytes)
	if !strings.EqualFold(gotArchiveSum, artifact.SHA256) {
		return ReleaseManifest{}, nil, fmt.Errorf("archive SHA-256 mismatch: expected %s, got %s", artifact.SHA256, gotArchiveSum)
	}

	var binaryBytes []byte
	if archiveFmt == "zip" {
		binaryBytes, err = extractBinaryFromZip(archiveBytes)
	} else {
		binaryBytes, err = extractBinaryFromTarGz(archiveBytes)
	}
	if err != nil {
		return ReleaseManifest{}, nil, fmt.Errorf("extract verified archive: %w", err)
	}
	if artifact.BinarySHA256 != "" {
		gotBinSum := sha256Hex(binaryBytes)
		if !strings.EqualFold(gotBinSum, artifact.BinarySHA256) {
			return ReleaseManifest{}, nil, fmt.Errorf("extracted binary SHA-256 mismatch: expected %s, got %s", artifact.BinarySHA256, gotBinSum)
		}
	}
	return manifest, binaryBytes, nil
}

func extractBinaryFromZip(archive []byte) ([]byte, error) {
	zr, err := zip.NewReader(bytes.NewReader(archive), int64(len(archive)))
	if err != nil {
		return nil, fmt.Errorf("open zip stream: %w", err)
	}
	if len(zr.File) > 256 {
		return nil, fmt.Errorf("archive contains too many entries")
	}
	var binary []byte
	for _, f := range zr.File {
		if strings.ContainsRune(f.Name, 0) || strings.HasPrefix(f.Name, "/") || strings.HasPrefix(f.Name, `\`) || strings.ContainsRune(f.Name, ':') {
			return nil, fmt.Errorf("unsafe archive entry path %q", f.Name)
		}
		clean := filepath.ToSlash(filepath.Clean(strings.TrimPrefix(strings.ReplaceAll(f.Name, `\`, "/"), "./")))
		if clean == ".." || strings.HasPrefix(clean, "../") || strings.Contains(clean, "/../") {
			return nil, fmt.Errorf("path traversal detected in archive entry %q", f.Name)
		}
		if f.Mode()&os.ModeSymlink != 0 {
			return nil, fmt.Errorf("unexpected symlink entry %q in release archive", f.Name)
		}
		if f.FileInfo().IsDir() {
			continue
		}
		if clean != "bin/lasa.exe" && clean != "lasa.exe" {
			continue
		}
		if !f.FileInfo().Mode().IsRegular() {
			return nil, fmt.Errorf("archive entry %q is not a regular file", f.Name)
		}
		if binary != nil {
			return nil, fmt.Errorf("archive contains duplicate lasa.exe entries")
		}
		if f.UncompressedSize64 == 0 || f.UncompressedSize64 > maxExtractedBinaryBytes {
			return nil, fmt.Errorf("archive lasa.exe size %d is out of bounds", f.UncompressedSize64)
		}
		rc, err := f.Open()
		if err != nil {
			return nil, err
		}
		data, rerr := io.ReadAll(io.LimitReader(rc, maxExtractedBinaryBytes+1))
		_ = rc.Close()
		if rerr != nil {
			return nil, fmt.Errorf("read lasa.exe from archive: %w", rerr)
		}
		if uint64(len(data)) != f.UncompressedSize64 {
			return nil, fmt.Errorf("truncated lasa.exe entry in archive")
		}
		binary = data
	}
	if len(binary) == 0 {
		return nil, fmt.Errorf("release archive does not contain lasa.exe")
	}
	return binary, nil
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
