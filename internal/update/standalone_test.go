//go:build unix

package update

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

type mapFetcher struct {
	files map[string][]byte
}

func (m mapFetcher) Fetch(_ context.Context, rawURL string, maxBytes int64) ([]byte, error) {
	data, ok := m.files[rawURL]
	if !ok {
		return nil, fmt.Errorf("HTTP 404 for %s", rawURL)
	}
	if int64(len(data)) > maxBytes {
		return nil, fmt.Errorf("oversized response %d > %d", len(data), maxBytes)
	}
	return append([]byte(nil), data...), nil
}

func makeTarGz(t *testing.T, entries []struct {
	name     string
	typeflag byte
	linkname string
	body     []byte
}) []byte {
	t.Helper()
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	for _, e := range entries {
		hdr := &tar.Header{
			Name:     e.name,
			Typeflag: e.typeflag,
			Linkname: e.linkname,
			Mode:     0755,
			Size:     int64(len(e.body)),
		}
		if hdr.Typeflag == 0 {
			hdr.Typeflag = tar.TypeReg
		}
		if err := tw.WriteHeader(hdr); err != nil {
			t.Fatal(err)
		}
		if len(e.body) > 0 {
			if _, err := tw.Write(e.body); err != nil {
				t.Fatal(err)
			}
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := gz.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func TestExtractBinaryFromTarGzSafety(t *testing.T) {
	good := makeTarGz(t, []struct {
		name     string
		typeflag byte
		linkname string
		body     []byte
	}{
		{name: "./bin/lasa", body: []byte("#!/bin/sh\necho 0.3.0\n")},
		{name: "./share/doc/lasa/README.md", body: []byte("doc")},
	})
	bin, err := extractBinaryFromTarGz(good)
	if err != nil || !strings.Contains(string(bin), "0.3.0") {
		t.Fatalf("valid archive extraction failed: %q, %v", string(bin), err)
	}

	// Path traversal rejected.
	traversal := makeTarGz(t, []struct {
		name     string
		typeflag byte
		linkname string
		body     []byte
	}{{name: "../evil", body: []byte("x")}})
	if _, err := extractBinaryFromTarGz(traversal); err == nil {
		t.Fatal("path traversal was accepted")
	}

	// Symlink entry rejected.
	symlink := makeTarGz(t, []struct {
		name     string
		typeflag byte
		linkname string
		body     []byte
	}{{name: "bin/lasa", typeflag: tar.TypeSymlink, linkname: "/etc/passwd"}})
	if _, err := extractBinaryFromTarGz(symlink); err == nil {
		t.Fatal("symlink entry was accepted")
	}

	// Hardlink entry rejected.
	hardlink := makeTarGz(t, []struct {
		name     string
		typeflag byte
		linkname string
		body     []byte
	}{{name: "bin/lasa", typeflag: tar.TypeLink, linkname: "/bin/sh"}})
	if _, err := extractBinaryFromTarGz(hardlink); err == nil {
		t.Fatal("hardlink entry was accepted")
	}
}

func TestStandaloneEndToEndUpdateAndRollback(t *testing.T) {
	fx := makeGPGFixture(t, "rsa3072")
	now := time.Now().UTC()

	// Create a private install dir and an initial fake executable.
	rootDir := t.TempDir()
	// Resolve symlinks (macOS /var -> /private/var) so openValidatedTargetDir matches real path.
	rootDir, err := filepath.EvalSymlinks(rootDir)
	if err != nil {
		t.Fatal(err)
	}
	binDir := filepath.Join(rootDir, "bin")
	if err := os.Mkdir(binDir, 0755); err != nil {
		t.Fatal(err)
	}
	target := filepath.Join(binDir, "lasa")
	oldScript := []byte("#!/bin/sh\necho 0.2.2\n")
	if err := os.WriteFile(target, oldScript, 0755); err != nil {
		t.Fatal(err)
	}

	newScript := []byte("#!/bin/sh\necho 0.3.0\n")
	archive := makeTarGz(t, []struct {
		name     string
		typeflag byte
		linkname string
		body     []byte
	}{{name: "bin/lasa", body: newScript}})

	archiveURL := "https://github.com/jasonachkar/lasa/releases/download/v0.3.0/lasa-0.3.0-linux-amd64.tar.gz"
	manifest := ReleaseManifest{
		Schema:          ManifestSchema,
		Version:         "0.3.0",
		Channel:         "stable",
		PublishedAt:     now.Add(-time.Minute),
		SourceRevision:  strings.Repeat("c", 40),
		ReleaseNotesURL: "https://github.com/jasonachkar/lasa/releases/tag/v0.3.0",
		ReleaseSummary:  "Cross-distro packaging and secure updater",
		Artifacts: []ManifestArtifact{{
			OS:           "linux",
			Arch:         "amd64",
			Format:       "tar.gz",
			URL:          archiveURL,
			Size:         int64(len(archive)),
			SHA256:       sha256Hex(archive),
			BinarySHA256: sha256Hex(newScript),
		}},
	}
	manifestBytes, _ := json.Marshal(manifest)
	manifestSig := fx.signDetached(t, fx.subkeyFPR, manifestBytes)

	fetcher := mapFetcher{files: map[string][]byte{
		DefaultManifestURL:    manifestBytes,
		DefaultManifestSigURL: []byte(manifestSig),
		archiveURL:            archive,
	}}

	euid := os.Geteuid()
	env := Env{
		GOOS:         "linux",
		GOARCH:       "amd64",
		EUID:         euid,
		Version:      "0.2.2",
		HomeDir:      rootDir,
		Executable:   func() (string, error) { return target, nil },
		EvalSymlinks: filepath.EvalSymlinks,
		ReadFile:     os.ReadFile,
		Stat:         os.Stat,
		Lstat:        os.Lstat,
		Runner:       OSRunner{},
	}

	svc := &Service{
		Env:                env,
		Fetcher:            fetcher,
		KeyringASCII:       fx.keyringASC,
		PrimaryFingerprint: fx.primaryFPR,
		Now:                func() time.Time { return now },
	}

	// 1. Check detects update available.
	inst := Installation{
		ExecutablePath: target,
		ResolvedPath:   target,
		Version:        "0.2.2",
		OS:             "linux",
		Arch:           "amd64",
		Method:         MethodStandalone,
	}
	su := standaloneUpdater{
		env:                env,
		fetcher:            fetcher,
		keyringASCII:       fx.keyringASC,
		primaryFingerprint: fx.primaryFPR,
		now:                func() time.Time { return now },
	}
	check, err := su.Check(context.Background(), inst, CheckOptions{})
	if err != nil {
		t.Fatalf("Check: %v", err)
	}
	if check.Status != StatusUpdateAvailable || check.AvailableVersion != "0.3.0" {
		t.Fatalf("unexpected check: %+v", check)
	}

	// 2. Apply atomically replaces binary and verifies 0.3.0.
	applied, err := svc.Apply(context.Background(), check)
	if err != nil {
		t.Fatalf("Apply: %v", err)
	}
	if !applied.Updated || !applied.Verified || applied.InstalledVersion != "0.3.0" {
		t.Fatalf("unexpected ApplyResult: %+v", applied)
	}
	gotBytes, err := os.ReadFile(target)
	if err != nil || !bytes.Equal(gotBytes, newScript) {
		t.Fatalf("target binary not updated as expected")
	}

	// 3. Tampered archive digest must fail and preserve the existing 0.3.0 binary.
	badScript := []byte("#!/bin/sh\necho 0.4.0\n")
	badArchive := makeTarGz(t, []struct {
		name     string
		typeflag byte
		linkname string
		body     []byte
	}{{name: "bin/lasa", body: badScript}})
	tamperedManifest := manifest
	tamperedManifest.Version = "0.4.0"
	tamperedManifest.Artifacts = []ManifestArtifact{{
		OS:     "linux",
		Arch:   "amd64",
		Format: "tar.gz",
		URL:    archiveURL,
		Size:   int64(len(badArchive)),
		SHA256: strings.Repeat("0", 64), // wrong checksum
	}}
	tmBytes, _ := json.Marshal(tamperedManifest)
	tmSig := fx.signDetached(t, fx.subkeyFPR, tmBytes)
	suBad := su
	suBad.fetcher = mapFetcher{files: map[string][]byte{
		DefaultManifestURL:    tmBytes,
		DefaultManifestSigURL: []byte(tmSig),
		archiveURL:            badArchive,
	}}
	inst.Version = "0.3.0"
	if err := suBad.Apply(context.Background(), inst, check); err == nil || !strings.Contains(err.Error(), "SHA-256 mismatch") {
		t.Fatalf("expected SHA-256 mismatch failure, got: %v", err)
	}
	stillGood, _ := os.ReadFile(target)
	if !bytes.Equal(stillGood, newScript) {
		t.Fatal("failed update corrupted existing installation")
	}

	// 4. Staged binary reporting wrong version must fail before replacing existing binary.
	wrongVerScript := []byte("#!/bin/sh\necho 0.2.9\n")
	wrongVerArchive := makeTarGz(t, []struct {
		name     string
		typeflag byte
		linkname string
		body     []byte
	}{{name: "bin/lasa", body: wrongVerScript}})
	wvManifest := manifest
	wvManifest.Version = "0.4.0"
	wvManifest.Artifacts = []ManifestArtifact{{
		OS:     "linux",
		Arch:   "amd64",
		Format: "tar.gz",
		URL:    archiveURL,
		Size:   int64(len(wrongVerArchive)),
		SHA256: sha256Hex(wrongVerArchive),
	}}
	wvBytes, _ := json.Marshal(wvManifest)
	wvSig := fx.signDetached(t, fx.subkeyFPR, wvBytes)
	suWrongVer := su
	suWrongVer.fetcher = mapFetcher{files: map[string][]byte{
		DefaultManifestURL:    wvBytes,
		DefaultManifestSigURL: []byte(wvSig),
		archiveURL:            wrongVerArchive,
	}}
	if err := suWrongVer.Apply(context.Background(), inst, check); err == nil || !strings.Contains(err.Error(), "staged executable verification failed") {
		t.Fatalf("expected staged version mismatch rejection, got: %v", err)
	}
	stillGood, _ = os.ReadFile(target)
	if !bytes.Equal(stillGood, newScript) {
		t.Fatal("staged verification failure corrupted existing installation")
	}

	// 5. World-writable parent directory must be refused.
	if err := os.Chmod(binDir, 0777); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(binDir, 0755) })
	if _, _, _, err := openValidatedTargetDir(target, euid); err == nil || !strings.Contains(err.Error(), "world-writable") {
		t.Fatalf("expected world-writable parent refusal, got: %v", err)
	}
	_ = os.Chmod(binDir, 0755)

	// 6. Concurrent update lock must refuse second updater.
	dirFile, _, _, err := openValidatedTargetDir(target, euid)
	if err != nil {
		t.Fatal(err)
	}
	lock1, err := acquireUpdateLock(dirFile, euid)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := acquireUpdateLock(dirFile, euid); err == nil || !strings.Contains(err.Error(), "already in progress") {
		t.Fatalf("expected concurrent lock rejection, got: %v", err)
	}
	releaseUpdateLock(dirFile, lock1)
	_ = dirFile.Close()
}
