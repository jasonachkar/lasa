package vuln

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"os"
	"strings"
	"testing"
)

func buildTestOSVZipWithModes(t *testing.T, entries []struct {
	name string
	body string
	mode os.FileMode
}) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	for _, e := range entries {
		fh := &zip.FileHeader{Name: e.name, Method: zip.Deflate}
		if e.mode != 0 {
			fh.SetMode(e.mode)
		}
		w, err := zw.CreateHeader(fh)
		if err != nil {
			t.Fatalf("CreateHeader(%q): %v", e.name, err)
		}
		if _, err := w.Write([]byte(e.body)); err != nil {
			t.Fatalf("Write(%q): %v", e.name, err)
		}
	}
	if err := zw.Close(); err != nil {
		t.Fatalf("Close zip: %v", err)
	}
	return buf.Bytes()
}

func TestParseOSVZipAndSafety(t *testing.T) {
	validAdv := `{
		"id": "GHSA-test-0001",
		"aliases": ["CVE-2026-0001"],
		"summary": "test advisory",
		"affected": [{
			"package": {"ecosystem": "Ubuntu:24.04", "name": "openssl"},
			"ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "3.0.14"}]}]
		}]
	}`
	goodZip := buildTestOSVZipWithModes(t, []struct {
		name string
		body string
		mode os.FileMode
	}{
		{name: "dir/", mode: os.ModeDir | 0o755},
		{name: "README.txt", body: "ignore me"},
		{name: "GHSA-test-0001.json", body: validAdv},
	})

	advs, ecos, err := ParseOSVZip(goodZip, "Ubuntu:24.04")
	if err != nil {
		t.Fatalf("ParseOSVZip(good): %v", err)
	}
	if len(advs) != 1 || advs[0].ID != "GHSA-test-0001" {
		t.Fatalf("unexpected advisories: %+v", advs)
	}
	if len(ecos) == 0 {
		t.Fatalf("expected non-empty ecosystems")
	}

	// Regression: traversal, absolute slash, backslash, and symlink entries must all be rejected.
	badZip := buildTestOSVZipWithModes(t, []struct {
		name string
		body string
		mode os.FileMode
	}{
		{name: "../escape.json", body: validAdv},
		{name: "/abs.json", body: validAdv},
		{name: `\winabs.json`, body: validAdv},
		{name: "symlink.json", body: validAdv, mode: os.ModeSymlink | 0o777},
	})
	advsBad, _, stats, err := ParseOSVZipWithStats(context.Background(), badZip, "Ubuntu:24.04", 0, 0)
	if err != nil {
		t.Fatalf("ParseOSVZipWithStats(bad): %v", err)
	}
	if len(advsBad) != 0 {
		t.Fatalf("expected 0 accepted advisories from malicious zip, got %d", len(advsBad))
	}
	if stats.InvalidRecords != 4 {
		t.Fatalf("stats.InvalidRecords = %d, want 4 (%+v)", stats.InvalidRecords, stats)
	}

	// Aggregate decompression limit enforced.
	if _, _, _, err := ParseOSVZipWithStats(context.Background(), goodZip, "Ubuntu:24.04", 32, 0); err == nil {
		t.Fatal("expected error when aggregate decompressed size exceeds limit")
	}

	// Invalid ZIP rejected.
	if _, _, err := ParseOSVZip([]byte("not-a-zip"), "Ubuntu:24.04"); err == nil {
		t.Fatal("expected error on invalid zip bytes")
	}
}

func TestParseTrustedEd25519KeyHex(t *testing.T) {
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	hexKey := hex.EncodeToString(pub)
	got, err := ParseTrustedEd25519KeyHex(" " + hexKey + " ")
	if err != nil || len(got) != ed25519.PublicKeySize || !bytes.Equal(got, pub) {
		t.Fatalf("ParseTrustedEd25519KeyHex(valid) = (len=%d, %v)", len(got), err)
	}
	for _, bad := range []string{"not-hex!", "abcd", hexKey + "00"} {
		if _, err := ParseTrustedEd25519KeyHex(bad); err == nil {
			t.Errorf("ParseTrustedEd25519KeyHex(%q) unexpectedly succeeded", bad)
		}
	}
}

func TestDistroArchReleaseAndSeverityHelpers(t *testing.T) {
	distros := map[string]string{
		"Ubuntu":      "ubuntu",
		"linuxmint":   "ubuntu",
		"pop":         "ubuntu",
		"Debian":      "debian",
		"kali":        "debian",
		"Alpine":      "alpine",
		"Red Hat":     "rhel",
		"centos":      "rhel",
		"Rocky Linux": "rocky",
		"AlmaLinux":   "almalinux",
		"Fedora":      "fedora",
		"openSUSE":    "opensuse",
		"SLES":        "suse",
		"Manjaro":     "arch",
		"amzn":        "amazon",
		"customos":    "customos",
	}
	for in, want := range distros {
		if got := normalizeDistro(in); got != want {
			t.Errorf("normalizeDistro(%q) = %q, want %q", in, got, want)
		}
	}

	if !archMatches("x86_64", "amd64") || !archMatches("aarch64", "arm64") || !archMatches("noarch", "amd64") || !archMatches("amd64", "all") || !archMatches("any", "arm64") {
		t.Error("expected matching architectures to return true")
	}
	if archMatches("amd64", "arm64") {
		t.Error("expected mismatched architectures to return false")
	}

	releases := []struct {
		distro, rel, want string
	}{
		{"alpine", "v3.20.3", "3.20"},
		{"rhel", "9.4", "9"},
		{"rocky", "9.3", "9"},
		{"almalinux", "8.10", "8"},
		{"debian", "12.5", "12"},
		{"ubuntu", "24.04", "24.04"},
		{"alpine", "   ", ""},
	}
	for _, tc := range releases {
		if got := normalizeRelease(tc.distro, tc.rel); got != tc.want {
			t.Errorf("normalizeRelease(%q, %q) = %q, want %q", tc.distro, tc.rel, got, tc.want)
		}
	}

	sevs := map[string]string{
		"CRITICAL": "critical",
		"High":     "high",
		"moderate": "medium",
		"medium":   "medium",
		"LOW":      "low",
		"weird":    "unknown",
	}
	for in, want := range sevs {
		if got := normalizeSeverity(in); got != want {
			t.Errorf("normalizeSeverity(%q) = %q, want %q", in, got, want)
		}
	}

	for mgr, want := range map[string]string{
		"apt":    "apt-get",
		"dnf":    "dnf upgrade",
		"zypper": "zypper update",
		"apk":    "apk upgrade",
		"pacman": "pacman -Syu",
		"other":  "Upgrade package",
	} {
		if got := packageRemediation(mgr, "openssl", "3.0.14"); !strings.Contains(got, want) || !strings.Contains(got, "3.0.14") {
			t.Errorf("packageRemediation(%q) = %q, want %q", mgr, got, want)
		}
	}

	if DefaultDBPath() == "" || AppleDefaultDBPath() == "" {
		t.Error("expected non-empty default DB paths")
	}
}
