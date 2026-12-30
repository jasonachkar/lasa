//go:build linux

package vuln

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/jasonachkar/lasa/internal/domain"
)

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) {
	return f(r)
}

func httpResp(status int, body []byte) *http.Response {
	return &http.Response{
		StatusCode: status,
		Header:     make(http.Header),
		Body:       io.NopCloser(bytes.NewReader(body)),
	}
}

func makeZipBytes(t *testing.T, entries map[string]string) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	for name, content := range entries {
		w, err := zw.Create(name)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := w.Write([]byte(content)); err != nil {
			t.Fatal(err)
		}
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func TestSecurityDefaultDBPathAndKeyParsing(t *testing.T) {
	t.Setenv("XDG_CACHE_HOME", "/tmp/custom-xdg")
	if got := DefaultDBPath(); got != filepath.Join("/tmp/custom-xdg", "lasa", "vulndb.json") {
		t.Fatalf("DefaultDBPath with XDG = %q", got)
	}
	t.Setenv("XDG_CACHE_HOME", "")
	t.Setenv("HOME", "/tmp/custom-home")
	if got := DefaultDBPath(); got != filepath.Join("/tmp/custom-home", ".cache", "lasa", "vulndb.json") {
		t.Fatalf("DefaultDBPath with HOME = %q", got)
	}
	t.Setenv("HOME", "")
	if got := DefaultDBPath(); got != "/var/cache/lasa/vulndb.json" {
		t.Fatalf("DefaultDBPath fallback = %q", got)
	}

	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := ParseTrustedEd25519KeyHex("  " + hex.EncodeToString(pub) + "\n")
	if err != nil || !bytes.Equal(parsed, pub) {
		t.Fatalf("ParseTrustedEd25519KeyHex valid failed: %v", err)
	}
	if _, err := ParseTrustedEd25519KeyHex("not-hex"); err == nil {
		t.Fatal("expected error for non-hex key")
	}
	if _, err := ParseTrustedEd25519KeyHex("deadbeef"); err == nil {
		t.Fatal("expected error for wrong key length")
	}
}

func TestSecurityLoadSaveDBTrustRollbackAndStatus(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("XDG_CACHE_HOME", dir)
	now := time.Date(2026, 7, 1, 12, 0, 0, 0, time.UTC)

	db1 := &AdvisoryDB{
		Source:     "local-fixture",
		UpdatedAt:  now,
		Ecosystems: []string{"Debian:12"},
		Advisories: []Advisory{{ID: "CVE-2026-0001", Distro: "debian", Release: "12", Package: "openssl", Severity: "high"}},
	}
	// Empty path writes to DefaultDBPath() under XDG_CACHE_HOME and fills default SchemaVersion & TrustModel.
	if err := SaveDBAtomic("", db1); err != nil {
		t.Fatalf("SaveDBAtomic default path failed: %v", err)
	}
	loaded, err := LoadDB("")
	if err != nil {
		t.Fatalf("LoadDB default path failed: %v", err)
	}
	if loaded.TrustModel != "local_integrity" || loaded.SchemaVersion != DBSchemaVersion {
		t.Fatalf("unexpected loaded DB metadata: %+v", loaded)
	}

	// Rollback protection: older UpdatedAt MUST be refused unless allowRollback=true.
	older := &AdvisoryDB{
		SchemaVersion: DBSchemaVersion,
		UpdatedAt:     now.Add(-time.Hour),
		Ecosystems:    []string{"Debian:12"},
	}
	if err := SaveDBAtomic("", older); err == nil {
		t.Fatal("expected rollback refusal for older UpdatedAt")
	}
	// Newer DB overwrites and creates .lkg backup!
	newer := &AdvisoryDB{
		SchemaVersion: DBSchemaVersion,
		UpdatedAt:     now.Add(time.Hour),
		Ecosystems:    []string{"Debian:12"},
	}
	if err := SaveDBAtomic("", newer); err != nil {
		t.Fatalf("SaveDBAtomic newer failed: %v", err)
	}
	defaultPath := DefaultDBPath()
	if _, err := os.Stat(defaultPath + ".lkg"); err != nil {
		t.Fatalf("expected .lkg backup to be created: %v", err)
	}

	// Allow rollback explicitly via internal helper.
	if err := saveDBAtomic(defaultPath, older, true); err != nil {
		t.Fatalf("saveDBAtomic with allowRollback=true failed: %v", err)
	}

	// SaveDBAtomic fails when parent path is a regular file.
	blocker := filepath.Join(dir, "blocker")
	if err := os.WriteFile(blocker, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := SaveDBAtomic(filepath.Join(blocker, "vulndb.json"), newer); err == nil {
		t.Fatal("expected error when parent dir is a regular file")
	}

	// Sidecar checksum tampering / error paths.
	dbPath := filepath.Join(dir, "tamper.json")
	if err := SaveDBAtomic(dbPath, newer); err != nil {
		t.Fatal(err)
	}
	// Empty checksum sidecar rejected.
	if err := os.WriteFile(dbPath+".sha256", []byte("   \n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadDB(dbPath); err == nil {
		t.Fatal("expected error for empty checksum sidecar")
	}
	// Mismatched checksum sidecar rejected.
	if err := os.WriteFile(dbPath+".sha256", []byte(strings.Repeat("0", 64)+"  tamper.json\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadDB(dbPath); err == nil {
		t.Fatal("expected error for checksum mismatch")
	}
	// Unreadable checksum sidecar (directory instead of file) fails closed.
	_ = os.Remove(dbPath + ".sha256")
	if err := os.Mkdir(dbPath+".sha256", 0o700); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadDB(dbPath); err == nil {
		t.Fatal("expected fail-closed error when .sha256 sidecar is a directory")
	}
	_ = os.Remove(dbPath + ".sha256")

	// Corrupt DB JSON and wrong schema rejected.
	badJSONPath := filepath.Join(dir, "bad.json")
	if err := os.WriteFile(badJSONPath, []byte("{bad"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadDB(badJSONPath); err == nil {
		t.Fatal("expected JSON decode error")
	}
	badSchemaPath := filepath.Join(dir, "badschema.json")
	if err := os.WriteFile(badSchemaPath, []byte(`{"schema_version":"lasa.vulndb/v99"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadDB(badSchemaPath); err == nil {
		t.Fatal("expected unsupported schema error")
	}

	// Signed manifest trust verification via LoadDBWithTrust.
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	signedDBPath := filepath.Join(dir, "signed.json")
	if err := SaveDBAtomic(signedDBPath, newer); err != nil {
		t.Fatal(err)
	}
	// Missing manifest rejected when trustedPubKey is configured.
	if _, err := LoadDBWithTrust(signedDBPath, pub); err == nil {
		t.Fatal("expected error when trustedPubKey set but manifest missing")
	}
	// Malformed manifest JSON rejected.
	if err := os.WriteFile(signedDBPath+".manifest.json", []byte("{bad"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadDBWithTrust(signedDBPath, pub); err == nil {
		t.Fatal("expected error for malformed manifest JSON")
	}
	// Valid signed manifest accepted with TrustModel = "signed_manifest".
	rawDB, err := os.ReadFile(signedDBPath)
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(rawDB)
	manifest := SignedAdvisoryManifest{
		Schema:    "lasa.vulndb-manifest/v1",
		SHA256:    hex.EncodeToString(sum[:]),
		UpdatedAt: now,
		Publisher: "lasa-test",
		KeyID:     "k1",
	}
	sig := ed25519.Sign(priv, manifest.CanonicalPayload())
	manifest.SignatureB64 = base64.StdEncoding.EncodeToString(sig)
	mBytes, _ := json.Marshal(manifest)
	if err := os.WriteFile(signedDBPath+".manifest.json", mBytes, 0o600); err != nil {
		t.Fatal(err)
	}
	trustedDB, err := LoadDBWithTrust(signedDBPath, pub)
	if err != nil || trustedDB.TrustModel != "signed_manifest" {
		t.Fatalf("expected signed_manifest trust model, got db=%+v err=%v", trustedDB, err)
	}
	// Wrong publisher key rejected.
	otherPub, _, _ := ed25519.GenerateKey(rand.Reader)
	if _, err := LoadDBWithTrust(signedDBPath, otherPub); err == nil {
		t.Fatal("expected signature verification failure with wrong key")
	}

	// EvaluateStatus edge cases.
	stNilErr := EvaluateStatus(nil, errors.New("checksum mismatch"), "debian", "12", now, 0)
	if stNilErr.Available || !strings.Contains(stNilErr.Reason, "checksum mismatch") {
		t.Fatalf("unexpected nil+err status: %+v", stNilErr)
	}
	stWrappedNotExist := EvaluateStatus(nil, fmt.Errorf("open db: %w", os.ErrNotExist), "debian", "12", now, 0)
	if stWrappedNotExist.Available || !strings.Contains(stWrappedNotExist.Reason, "not found") {
		t.Fatalf("wrapped ErrNotExist should report not found, got: %+v", stWrappedNotExist)
	}
	stFuture := EvaluateStatus(&AdvisoryDB{UpdatedAt: now.Add(time.Hour), Ecosystems: []string{"Debian:12"}}, nil, "debian", "12", now, DefaultMaxAge)
	if !stFuture.FutureTimestamp || !stFuture.Stale || stFuture.AgeHours != 0 {
		t.Fatalf("unexpected future timestamp status: %+v", stFuture)
	}
	stFeedErr := EvaluateStatus(&AdvisoryDB{UpdatedAt: now, FeedErrors: []string{"ubuntu: 503"}, Ecosystems: []string{"Debian:12"}}, nil, "debian", "12", now, DefaultMaxAge)
	if !stFeedErr.Partial || !strings.Contains(stFeedErr.Reason, "feed error") {
		t.Fatalf("unexpected feed error status: %+v", stFeedErr)
	}
	stInvalid := EvaluateStatus(&AdvisoryDB{UpdatedAt: now, InvalidRecords: 3, Ecosystems: []string{"Debian:12"}}, nil, "debian", "12", now, DefaultMaxAge)
	if !stInvalid.Partial || !strings.Contains(stInvalid.Reason, "invalid/unparsed") {
		t.Fatalf("unexpected invalid record status: %+v", stInvalid)
	}
	stUncovered := EvaluateStatus(&AdvisoryDB{UpdatedAt: now, Ecosystems: []string{"Alpine:v3.20"}}, nil, "fedora", "40", now, DefaultMaxAge)
	if stUncovered.DistroCovered || !strings.Contains(stUncovered.Reason, "does not include advisories") {
		t.Fatalf("unexpected uncovered status: %+v", stUncovered)
	}
	stEmptyDistro := EvaluateStatus(&AdvisoryDB{UpdatedAt: now, Ecosystems: []string{"Debian:12"}}, nil, "", "", now, DefaultMaxAge)
	if !stEmptyDistro.DistroCovered {
		t.Fatalf("expected distroCovered=true when distro empty and ecosystems non-empty: %+v", stEmptyDistro)
	}
	// Fallback distro coverage from Advisories when Ecosystems is empty.
	stAdvFallback := EvaluateStatus(&AdvisoryDB{
		UpdatedAt:  now,
		Advisories: []Advisory{{Ecosystem: "Rocky Linux:9.4", Package: "curl"}},
	}, nil, "rocky", "9.5", now, DefaultMaxAge)
	if !stAdvFallback.DistroCovered {
		t.Fatalf("expected distroCovered fallback via Advisories: %+v", stAdvFallback)
	}
}

func TestSecurityMatchRangesDistrosArchAndRemediation(t *testing.T) {
	now := time.Date(2026, 7, 1, 12, 0, 0, 0, time.UTC)

	// Cover normalizeDistro and normalizeRelease for all supported distributions.
	distroCases := map[string]string{
		"linuxmint":     "ubuntu",
		"pop":           "ubuntu",
		"kali":          "debian",
		"alpine":        "alpine",
		"centos":        "rhel",
		"red hat":       "rhel",
		"rocky linux":   "rocky",
		"alma":          "almalinux",
		"fedora":        "fedora",
		"opensuse-leap": "opensuse",
		"sles":          "suse",
		"manjaro":       "arch",
		"amzn":          "amazon",
		"custom-os":     "custom-os",
	}
	for in, want := range distroCases {
		if got := normalizeDistro(in); got != want {
			t.Errorf("normalizeDistro(%q) = %q, want %q", in, got, want)
		}
	}
	if got := normalizeRelease("alpine", "v3.20.3"); got != "3.20" {
		t.Errorf("normalizeRelease alpine = %q, want 3.20", got)
	}
	if got := normalizeRelease("debian", "12.6"); got != "12" {
		t.Errorf("normalizeRelease debian = %q, want 12", got)
	}
	if got := normalizeRelease("ubuntu", ""); got != "" {
		t.Errorf("normalizeRelease empty = %q", got)
	}

	// Cover archMatches.
	if !archMatches("x86_64", "amd64") || !archMatches("aarch64", "arm64") || !archMatches("noarch", "amd64") || !archMatches("s390x", "s390x") {
		t.Fatal("archMatches positive cases failed")
	}
	if archMatches("amd64", "arm64") {
		t.Fatal("archMatches should reject amd64 vs arm64")
	}

	// Cover all packageRemediation managers and normalizeSeverity / primaryVulnID.
	for _, mgr := range []string{"apt", "dnf", "zypper", "apk", "pacman", "other"} {
		rem := packageRemediation(mgr, "openssl", "1.2.3")
		if !strings.Contains(rem, "1.2.3") {
			t.Errorf("packageRemediation(%q) missing fixed version: %q", mgr, rem)
		}
	}
	for in, want := range map[string]string{
		"critical": "critical",
		"HIGH":     "high",
		"moderate": "medium",
		"low":      "low",
		"weird":    "unknown",
	} {
		if got := normalizeSeverity(in); got != want {
			t.Errorf("normalizeSeverity(%q) = %q, want %q", in, got, want)
		}
	}
	if got := primaryVulnID(Advisory{ID: "DSA-5000-1", Aliases: []string{"cve-2026-1111"}}); got != "CVE-2026-1111" {
		t.Errorf("primaryVulnID alias = %q", got)
	}
	if got := primaryVulnID(Advisory{ID: "GHSA-xxxx"}); got != "GHSA-xxxx" {
		t.Errorf("primaryVulnID non-CVE = %q", got)
	}

	// Comprehensive Match test: non-OS managers skipped, unknown versions skipped, withdrawn skipped,
	// source package fallback, arch filter, explicit Versions, FixedVersion-only, SEMVER, GIT skipped,
	// Introduced/Fixed/Limit/LastAffected/open-ended, dedup, and multi-severity sorting.
	db := &AdvisoryDB{
		SchemaVersion: DBSchemaVersion,
		UpdatedAt:     now,
		Ecosystems:    []string{"Debian:12"},
		Advisories: []Advisory{
			{ID: "CVE-2026-0001", Distro: "debian", Release: "12", Package: "pkg-withdrawn", Withdrawn: true, Severity: "critical", FixedVersion: "9.0"},
			{ID: "CVE-2026-0002", Distro: "debian", Release: "12", Package: "pkg-arch", Arch: "arm64", Severity: "high", FixedVersion: "2.0"},
			{ID: "CVE-2026-0003", Distro: "debian", Release: "12", Package: "libsrc", Severity: "critical", Versions: []string{"", "1.0-1"}, FixedVersion: "1.0-2"},
			{ID: "CVE-2026-0004", Distro: "debian", Release: "12", Package: "pkg-fixedonly", Severity: "low", FixedVersion: "2.0-1"},
			{ID: "CVE-2026-0005", Distro: "debian", Release: "12", Package: "pkg-ranges", Severity: "medium", Ranges: []AffectedRange{
				{Type: "GIT", Introduced: "0", Fixed: "deadbeef"},
				{Type: "ECOSYSTEM", Introduced: "2.0", Fixed: "3.0"},
				{Type: "SEMVER", Introduced: "1.0.0", Limit: "1.5.0"},
			}},
			{ID: "CVE-2026-0006", Distro: "debian", Release: "12", Package: "pkg-lastaff", Severity: "unknown", Ranges: []AffectedRange{
				{Type: "ECOSYSTEM", Introduced: "1.0", LastAffected: "1.2"},
			}},
			{ID: "CVE-2026-0007", Distro: "debian", Release: "12", Package: "pkg-lastaff", Severity: "high", Ranges: []AffectedRange{
				{Type: "ECOSYSTEM", Introduced: "0"},
			}},
			{ID: "CVE-2026-0008", Distro: "debian", Release: "12", Package: "pkg-ver-miss", Severity: "high", Versions: []string{"9.9"}, FixedVersion: "10.0"},
			{ID: "CVE-2026-0009", Distro: "debian", Release: "12", Package: "pkg-nofix", Severity: "high"},
		},
	}

	pkgs := []domain.Package{
		{Name: "requests", Version: "1.0", Manager: "pip"},
		{Name: "lodash", Version: "1.0", Manager: "npm"},
		{Name: "pkg-unknown", Version: "unknown", Manager: "apt"},
		{Name: "pkg-withdrawn", Version: "1.0", Manager: "apt"},
		{Name: "pkg-arch", Version: "1.0", Arch: "amd64", Manager: "apt"},
		{Name: "libbin", Source: "libsrc", Version: "1.0-1", Manager: "apt"},
		{Name: "pkg-fixedonly", Version: "1.9-1", Manager: "apt"},
		{Name: "pkg-ranges", Version: "1.2.0", Manager: "apt"},
		{Name: "pkg-lastaff", Version: "1.2", Manager: "apt"},
		{Name: "pkg-ver-miss", Version: "1.0", Manager: "apt"},
		{Name: "pkg-nofix", Version: "1.0", Manager: "apt"},
	}

	vulns, status := Match(pkgs, "debian", "12.4", db, nil, now, DefaultMaxAge)
	if !status.Available || !status.DistroCovered {
		t.Fatalf("unexpected match status: %+v", status)
	}
	wantIDs := []string{"CVE-2026-0003", "CVE-2026-0007", "CVE-2026-0005", "CVE-2026-0004", "CVE-2026-0006"}
	if len(vulns) != len(wantIDs) {
		t.Fatalf("got %d vulns (%+v), want %d (%v)", len(vulns), vulns, len(wantIDs), wantIDs)
	}
	for i, wid := range wantIDs {
		if vulns[i].ID != wid {
			t.Errorf("vulns[%d].ID = %q (sev=%s), want %q", i, vulns[i].ID, vulns[i].Severity, wid)
		}
	}

	// Non-matching Limit and LastAffected upper bounds return false.
	if _, aff := isVersionAffected(Advisory{Ranges: []AffectedRange{{Type: "ECOSYSTEM", Limit: "2.0"}}}, "2.0", "debian"); aff {
		t.Fatal("limit must be exclusive")
	}
	if _, aff := isVersionAffected(Advisory{Ranges: []AffectedRange{{Type: "ECOSYSTEM", LastAffected: "2.0"}}}, "2.1", "debian"); aff {
		t.Fatal("version above last_affected must not match")
	}
}

func TestSecurityEnrichAndThreatIntelOffline(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("XDG_CACHE_HOME", dir)

	// Missing catalogs return nil.
	if cat := LoadThreatIntelCatalog(""); cat != nil {
		t.Fatalf("expected nil catalog when files absent, got %+v", cat)
	}

	// Corrupt JSON catalogs return nil.
	cacheDir := filepath.Dir(DefaultDBPath())
	if err := os.MkdirAll(cacheDir, 0o700); err != nil {
		t.Fatal(err)
	}
	_ = os.WriteFile(filepath.Join(cacheDir, "kev.json"), []byte("{bad"), 0o600)
	_ = os.WriteFile(filepath.Join(cacheDir, "epss.json"), []byte("{bad"), 0o600)
	if cat := LoadThreatIntelCatalog(""); cat != nil {
		t.Fatalf("expected nil catalog on corrupt JSON, got %+v", cat)
	}

	// Valid KEV (both vulnerabilities[] and cves[]) + EPSS (with out-of-range filtered).
	kevJSON := `{"updated_at":"2026-07-01T00:00:00Z","vulnerabilities":[{"cveID":"cve-2026-1001"}],"cves":["CVE-2026-1002"]}`
	epssJSON := `{"scores":{"CVE-2026-1001":0.95,"CVE-2026-1002":0.20,"CVE-2026-BAD":1.5,"CVE-2026-NEG":-0.1}}`
	_ = os.WriteFile(filepath.Join(cacheDir, "kev.json"), []byte(kevJSON), 0o600)
	_ = os.WriteFile(filepath.Join(cacheDir, "epss.json"), []byte(epssJSON), 0o600)
	cat := LoadThreatIntelCatalog("")
	if cat == nil || !cat.KEVAvailable || !cat.EPSSAvailable || !cat.KEV["CVE-2026-1001"] || !cat.KEV["CVE-2026-1002"] {
		t.Fatalf("unexpected threat intel catalog: %+v", cat)
	}
	if _, bad := cat.EPSS["CVE-2026-BAD"]; bad {
		t.Fatal("out-of-range EPSS score should be ignored")
	}

	// Nil snapshot returns nil.
	if got := EnrichSnapshot(nil, cat); got != nil {
		t.Fatalf("expected nil for nil snapshot, got %+v", got)
	}

	// No processes observed -> RuntimeExposureUnknown.
	snapNoProc := &domain.Snapshot{
		Vulnerabilities: []domain.Vulnerability{
			{ID: "CVE-2026-1001", Package: "openssh-server", Severity: "critical"},
		},
	}
	resNoProc := EnrichSnapshot(snapNoProc, nil)
	if len(resNoProc) != 1 || resNoProc[0].RuntimeState != RuntimeExposureUnknown {
		t.Fatalf("expected exposure_unknown without process inventory, got %+v", resNoProc)
	}

	// Rich snapshot exercising all runtime states, seccomp, non-listening socket skip,
	// alias matching (sshd -> openssh, postgres -> postgresql), KEV/EPSS, score cap at 100, and all severities.
	snap := &domain.Snapshot{
		Processes: []domain.Process{
			{
				ID:           "p1",
				PID:          101,
				Name:         "sshd",
				Executable:   "/usr/sbin/sshd",
				Identity:     domain.Credentials{UID: [4]uint32{0, 0, 0, 0}},
				Seccomp:      2,
				Capabilities: map[string]uint64{"CapEff": 1},
			},
			{
				ID:         "p2",
				PID:        102,
				Name:       "postgres",
				Executable: "/usr/lib/postgresql/bin/postgres (deleted)",
				Identity:   domain.Credentials{UID: [4]uint32{100, 100, 100, 100}},
			},
			{
				ID:         "p3",
				PID:        103,
				Name:       "redis-server",
				Executable: "/usr/bin/redis-server",
				Identity:   domain.Credentials{UID: [4]uint32{101, 101, 101, 101}},
			},
		},
		Sockets: []domain.Socket{
			{Protocol: "tcp", Address: "0.0.0.0", Port: 22, State: "LISTEN", Owners: []string{"p1"}},
			{Protocol: "tcp", Address: "127.0.0.1", Port: 6379, State: "LISTEN", Owners: []string{"p3"}},
			{Protocol: "tcp", Address: "0.0.0.0", Port: 9999, State: "ESTABLISHED", Owners: []string{"p3"}},
		},
		Vulnerabilities: []domain.Vulnerability{
			// Critical + KEV + high EPSS + running + non-loopback listener + privileged -> capped at 100!
			{ID: "CVE-2026-1001", Package: "openssh-server", Ecosystem: "Debian:12", InstalledVersion: "1:9.0p1-1", FixedVersion: "1:9.2p1-1", Severity: "critical"},
			// Fix installed on disk, but running deleted binary -> fix_installed_runtime_stale!
			{ID: "CVE-2026-1002", Package: "postgresql-15", Ecosystem: "Debian:12", InstalledVersion: "15.8-1", FixedVersion: "15.7-1", Severity: "high"},
			// Running with loopback-only listener -> observed_running!
			{ID: "CVE-2026-1003", Package: "redis-tools", Ecosystem: "Debian:12", InstalledVersion: "7.0", Severity: "medium"},
			// Installed only (no matching process), low & unknown severities.
			{ID: "CVE-2026-1004", Package: "curl", Ecosystem: "Debian:12", InstalledVersion: "7.88", Severity: "low"},
			{ID: "CVE-2026-1005", Package: "zlib1g", Ecosystem: "Debian:12", InstalledVersion: "1.2.13", Severity: "unknown"},
		},
	}

	pvs := EnrichSnapshot(snap, cat)
	if len(pvs) != 5 {
		t.Fatalf("expected 5 prioritized vulns, got %d", len(pvs))
	}
	if pvs[0].RuntimeState != RuntimePotentiallyExposed || pvs[0].ContextScore != 100 || !pvs[0].KnownExploited || pvs[0].Vulnerability.Confinement != "seccomp_present(policy_not_modeled)" {
		t.Fatalf("unexpected sshd enrichment: %+v", pvs[0])
	}
	if pvs[1].RuntimeState != RuntimeFixInstalledStale || !pvs[1].RestartRequired {
		t.Fatalf("expected fix_installed_runtime_stale for deleted postgres binary: %+v", pvs[1])
	}
	if pvs[2].RuntimeState != RuntimeObservedRunning || pvs[2].Vulnerability.Confinement != "unconfined_or_unknown" {
		t.Fatalf("expected observed_running for loopback redis: %+v", pvs[2])
	}
	if pvs[3].RuntimeState != RuntimeInstalled || pvs[4].RuntimeState != RuntimeInstalled {
		t.Fatalf("expected installed state for non-running packages: %+v %+v", pvs[3], pvs[4])
	}
	if packageMatchesProcess("", "sshd") || packageMatchesProcess("curl", "") {
		t.Fatal("empty package or process must not match")
	}
}

func TestSecurityOSVZipFetchAndUpdateDBOffline(t *testing.T) {
	now := time.Date(2026, 7, 1, 12, 0, 0, 0, time.UTC)

	// Build a rich OSV zip exercising: dir entry, non-json entry, zip-slip paths, invalid JSON,
	// withdrawn advisory, GIT unsupported range, duplicate advisory merge, introduced/fixed/last_affected/limit,
	// multiple introduced events, open-ended introduced, modified timestamp, CVSS, >4 refs, severity fallbacks.
	rec1 := `{
		"id": "CVE-2026-5001",
		"aliases": ["DSA-5001-1"],
		"modified": "2026-06-30T10:00:00Z",
		"summary": "Test advisory",
		"severity": [{"type": "CVSS_V3", "score": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}],
		"database_specific": {"severity": "HIGH"},
		"references": [{"url":"https://a"},{"url":"https://b"},{"url":"https://c"},{"url":"https://d"},{"url":"https://e"}],
		"affected": [
			{"package": {"ecosystem": "", "name": ""}},
			{
				"package": {"ecosystem": "", "name": "openssl"},
				"versions": ["1.0.0"],
				"ranges": [
					{"type": "GIT", "events": [{"introduced": "abc"}, {"fixed": "def"}]},
					{"type": "", "events": [
						{"introduced": "0"},
						{"introduced": "1.0"},
						{"fixed": "1.1"},
						{"last_affected": "1.2"},
						{"limit": "1.3"},
						{"introduced": "2.0"}
					]}
				]
			},
			{
				"package": {"ecosystem": "Debian:12", "name": "zlib"},
				"ecosystem_specific": {"severity": ""},
				"ranges": [{"type": "ECOSYSTEM", "events": [{"fixed": "1.2.13"}]}]
			}
		]
	}`
	recDup := `{
		"id": "CVE-2026-5001",
		"affected": [{"package": {"ecosystem": "Debian", "name": "openssl"}, "versions": ["1.0.1"]}]
	}`
	recWithdrawn := `{
		"id": "CVE-2026-5002",
		"withdrawn": "2026-06-01T00:00:00Z",
		"affected": [{"package": {"ecosystem": "Debian:12", "name": "curl"}, "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}]}]}]
	}`
	recNoSev := `{
		"id": "CVE-2026-5003",
		"affected": [{"package": {"ecosystem": "Debian:12", "name": "bash"}, "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}]}]}]
	}`

	zipBytes := makeZipBytes(t, map[string]string{
		"dir/":            "",
		"README.txt":      "ignored",
		"../escape.json":  rec1,
		"/abs.json":       rec1,
		"01-invalid.json": "{not-json",
		"02-emptyid.json": `{"id":"   "}`,
		"03-rec1.json":    rec1,
		"04-dup.json":     recDup,
		"05-wd.json":      recWithdrawn,
		"06-nosev.json":   recNoSev,
	})

	// Test ParseOSVZip wrapper directly.
	advs, ecos, err := ParseOSVZip(zipBytes, "Debian")
	if err != nil {
		t.Fatalf("ParseOSVZip failed: %v", err)
	}
	if len(advs) != 4 || len(ecos) == 0 {
		t.Fatalf("unexpected ParseOSVZip result: len(advs)=%d ecos=%v", len(advs), ecos)
	}

	// Test ParseOSVZipWithStats counts, invalid zip, maxDecomp zip-bomb, and cancelled ctx.
	_, _, stats, err := ParseOSVZipWithStats(context.Background(), zipBytes, "Debian", 0, time.Minute)
	if err != nil {
		t.Fatalf("ParseOSVZipWithStats failed: %v", err)
	}
	if stats.InvalidRecords != 4 || stats.UnsupportedRanges != 1 || stats.WithdrawnCount != 1 || stats.DuplicateCount != 1 {
		t.Fatalf("unexpected ParseStats: %+v", stats)
	}
	if _, _, _, err := ParseOSVZipWithStats(context.Background(), []byte("not-a-zip"), "Debian", 0, 0); err == nil {
		t.Fatal("expected error for invalid zip data")
	}
	if _, _, _, err := ParseOSVZipWithStats(context.Background(), zipBytes, "Debian", 64, 0); err == nil {
		t.Fatal("expected zip-bomb maxDecomp error")
	}
	canceledCtx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, _, _, err := ParseOSVZipWithStats(canceledCtx, zipBytes, "Debian", 0, 0); err == nil {
		t.Fatal("expected cancelled context error")
	}

	// UpdateDB security checks with ZERO network calls using an in-memory RoundTripper.
	if _, err := UpdateDB(context.Background(), FetchOptions{BaseURL: "http://evil.example.com"}); err == nil {
		t.Fatal("expected non-HTTPS external BaseURL to be rejected")
	}
	if _, err := UpdateDB(canceledCtx, FetchOptions{BaseURL: "https://mock.local", Ecosystems: []string{"Debian"}}); err == nil {
		t.Fatal("expected cancelled context error in UpdateDB OSV loop")
	}
	if _, err := UpdateDB(canceledCtx, FetchOptions{
		BaseURL:     "https://mock.local",
		SkipOSV:     true,
		VendorFeeds: []VendorFeedConfig{{AdapterName: "debian-security-tracker", URL: "https://mock.local/deb.json"}},
	}); err == nil {
		t.Fatal("expected cancelled context error in UpdateDB vendor loop")
	}

	debTrackerJSON := `{"openssl":{"CVE-2026-5001":{"description":"Fixed in deb12","releases":{"bookworm":{"status":"resolved","fixed_version":"3.0.15-1","urgency":"high"}}}}}`
	client := &http.Client{
		Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
			switch req.URL.Path {
			case "/Debian/all.zip":
				return httpResp(http.StatusOK, zipBytes), nil
			case "/Ubuntu/all.zip":
				// Same zip creates cross-ecosystem duplicate when ecosystem is Debian:12 inside records.
				return httpResp(http.StatusOK, zipBytes), nil
			case "/Broken/all.zip":
				return httpResp(http.StatusInternalServerError, []byte("err")), nil
			case "/vendor/debian.json":
				return httpResp(http.StatusOK, []byte(debTrackerJSON)), nil
			case "/vendor/http500.json":
				return httpResp(http.StatusInternalServerError, []byte("fail")), nil
			case "/vendor/badjson.json":
				return httpResp(http.StatusOK, []byte("{corrupt")), nil
			case "/vendor/neterr.json":
				return nil, errors.New("simulated transport failure")
			default:
				return httpResp(http.StatusNotFound, nil), nil
			}
		}),
	}

	// AllowPartial=false fails on OSV HTTP error.
	if _, err := UpdateDB(context.Background(), FetchOptions{
		BaseURL:    "https://mock.local",
		Ecosystems: []string{"Broken"},
		Client:     client,
	}); err == nil {
		t.Fatal("expected failure on broken OSV feed with AllowPartial=false")
	}

	// Vendor feed validation errors when AllowPartial=false.
	vendorFailCases := []VendorFeedConfig{
		{AdapterName: "nonexistent-adapter", URL: "https://mock.local/x"},
		{AdapterName: "debian-security-tracker", URL: "http://evil.example.com/deb.json"},
		{AdapterName: "debian-security-tracker", URL: "https://mock.local/vendor/neterr.json"},
		{AdapterName: "debian-security-tracker", URL: "https://mock.local/vendor/http500.json"},
		{AdapterName: "debian-security-tracker", URL: "https://mock.local/vendor/badjson.json"},
	}
	for _, vf := range vendorFailCases {
		if _, err := UpdateDB(context.Background(), FetchOptions{
			BaseURL:     "https://mock.local",
			SkipOSV:     true,
			VendorFeeds: []VendorFeedConfig{vf},
			Client:      client,
		}); err == nil {
			t.Fatalf("expected error for vendor feed %+v with AllowPartial=false", vf)
		}
	}

	// Full UpdateDB with AllowPartial=true combining OSV + duplicate dedup + broken OSV + valid & failing vendor feeds + atomic save.
	destPath := filepath.Join(t.TempDir(), "updated-vulndb.json")
	db, err := UpdateDB(context.Background(), FetchOptions{
		BaseURL:      "http://127.0.0.1:9999", // exercises local_integrity trust model branch without any socket
		DestPath:     destPath,
		Ecosystems:   []string{"Debian", "Ubuntu", "Broken"},
		AllowPartial: true,
		Client:       client,
		Now:          func() time.Time { return now },
		VendorFeeds: []VendorFeedConfig{
			{AdapterName: "unknown-adapter", URL: "https://mock.local/x"},
			{AdapterName: "debian-security-tracker", URL: "https://mock.local/vendor/neterr.json"},
			{AdapterName: "debian-security-tracker", URL: "https://mock.local/vendor/http500.json"},
			{AdapterName: "debian-security-tracker", URL: "https://mock.local/vendor/badjson.json"},
			{AdapterName: "debian-security-tracker", URL: "https://mock.local/vendor/debian.json"},
		},
	})
	if err != nil {
		t.Fatalf("UpdateDB with AllowPartial=true failed: %v", err)
	}
	if db.TrustModel != "local_integrity" || len(db.FeedErrors) != 5 || db.DuplicateCount == 0 {
		t.Fatalf("unexpected UpdateDB result: trust=%q feedErrs=%v dups=%d", db.TrustModel, db.FeedErrors, db.DuplicateCount)
	}
	if _, err := LoadDB(destPath); err != nil {
		t.Fatalf("saved DB failed LoadDB verification: %v", err)
	}
}

func TestSecurityVendorAdaptersPrecedenceAndManifest(t *testing.T) {
	// Exercise RegisteredVendorAdapters Name() and Distro().
	adapters := RegisteredVendorAdapters()
	if len(adapters) < 10 {
		t.Fatalf("expected >=10 registered vendor adapters, got %d", len(adapters))
	}
	for _, ad := range adapters {
		if ad.Name() == "" || ad.Distro() == "" {
			t.Errorf("adapter missing Name/Distro: %#v", ad)
		}
	}

	// DebianTrackerAdapter: invalid JSON + unknown codename + resolved(0 -> not_affected), resolved(ver -> fixed), open, undetermined.
	if _, err := (DebianTrackerAdapter{}).Parse([]byte("{bad")); err == nil {
		t.Fatal("expected DebianTrackerAdapter invalid JSON error")
	}
	debRecs, err := (DebianTrackerAdapter{}).Parse([]byte(`{
		"openssl": {
			"CVE-2026-0001": {"description": "d1", "releases": {
				"bookworm": {"status": "resolved", "fixed_version": "0", "urgency": "unimportant"},
				"sid": {"status": "undetermined", "urgency": "low"},
				"trixie": {"status": "open", "urgency": "high"}
			}}
		}
	}`))
	if err != nil || len(debRecs) != 3 {
		t.Fatalf("DebianTrackerAdapter unexpected: %+v err=%v", debRecs, err)
	}

	// UbuntuTrackerAdapter: invalid JSON, missing ID, unknown codename, sources + binaries.
	if _, err := (UbuntuTrackerAdapter{}).Parse([]byte("{bad")); err == nil {
		t.Fatal("expected UbuntuTrackerAdapter invalid JSON error")
	}
	if _, err := (UbuntuTrackerAdapter{}).Parse([]byte(`{"title":"no id"}`)); err == nil {
		t.Fatal("expected UbuntuTrackerAdapter missing ID error")
	}
	ubuRecs, err := (UbuntuTrackerAdapter{}).Parse([]byte(`{
		"id": "USN-9999-1",
		"title": "OpenSSL vuln",
		"priority": "critical",
		"releases": {
			"customrel": {
				"sources": {"openssl": {"version": "3.0.1"}},
				"binaries": {"libssl3": {"version": "3.0.1"}}
			}
		}
	}`))
	if err != nil || len(ubuRecs) != 2 {
		t.Fatalf("UbuntuTrackerAdapter unexpected: %+v err=%v", ubuRecs, err)
	}

	// CSAFVEXAdapter: invalid JSON, missing tracking.id, default DistroID, nested arch branch, PURL, full_product_names, relationships, empty CVE fallback.
	if _, err := (CSAFVEXAdapter{}).Parse([]byte("{bad")); err == nil {
		t.Fatal("expected CSAF invalid JSON error")
	}
	if _, err := (CSAFVEXAdapter{}).Parse([]byte(`{"document":{}}`)); err == nil {
		t.Fatal("expected CSAF missing tracking.id error")
	}
	csafJSON := `{
		"document": {
			"title": "RHSA test",
			"tracking": {"id": "RHSA-2026:0001", "initial_release_date": "2026-06-01T00:00:00Z", "current_release_date": "2026-06-02T00:00:00Z"},
			"aggregate_severity": {"text": "Important"}
		},
		"product_tree": {
			"branches": [{
				"category": "architecture",
				"name": "x86_64",
				"branches": [{
					"category": "product_version",
					"product": {
						"product_id": "AppStream-9.4:openssl-0:3.0.7-27.el9.x86_64",
						"product_identification_helper": {"purl": "pkg:rpm/redhat/openssl@3.0.7-27.el9?arch=x86_64"}
					}
				}]
			}],
			"full_product_names": [{
				"product_id": "BaseOS-9.4:curl-0:7.76.1-29.el9.aarch64",
				"product_identification_helper": {"purl": "pkg:rpm/redhat/curl@7.76.1-29.el9?arch=aarch64"}
			}],
			"relationships": [{
				"product_reference": "AppStream-9.4:openssl-0:3.0.7-27.el9.x86_64",
				"relates_to_product_reference": "AppStream-9.4",
				"full_product_name": {"product_id": "rel-prod-1"}
			}, {
				"product_reference": "missing-ref",
				"relates_to_product_reference": "BaseOS-8.9",
				"full_product_name": {"product_id": "BaseOS-8.9:zlib-1.2.11-40.el8"}
			}]
		},
		"vulnerabilities": [{
			"cve": "",
			"product_status": {
				"fixed": ["rel-prod-1"],
				"known_affected": ["BaseOS-8.9:zlib-1.2.11-40.el8"],
				"known_not_affected": ["BaseOS-9.4:curl-0:7.76.1-29.el9.aarch64"],
				"under_investigation": ["standalone-pkg"]
			}
		}]
	}`
	csafRecs, err := (CSAFVEXAdapter{}).Parse([]byte(csafJSON))
	if err != nil || len(csafRecs) != 4 {
		t.Fatalf("CSAFVEXAdapter unexpected: %+v err=%v", csafRecs, err)
	}
	if csafRecs[0].Distro != "rhel" || csafRecs[0].ID != "RHSA-2026:0001" {
		t.Fatalf("expected default distro rhel and fallback tracking ID: %+v", csafRecs[0])
	}

	// AlpineSecDBAdapter & ArchTrackerAdapter error + status branches.
	if _, err := (AlpineSecDBAdapter{}).Parse([]byte("{bad")); err == nil {
		t.Fatal("expected Alpine invalid JSON error")
	}
	alpRecs, err := (AlpineSecDBAdapter{}).Parse([]byte(`{"distroversion":"v3.20","packages":[{"pkg":{"name":"curl","secfixes":{"0":["CVE-2026-0010"],"8.9.0-r0":["CVE-2026-0011"]}}}]}`))
	if err != nil || len(alpRecs) != 2 {
		t.Fatalf("AlpineSecDBAdapter unexpected: %+v err=%v", alpRecs, err)
	}
	if _, err := (ArchTrackerAdapter{}).Parse([]byte("{bad")); err == nil {
		t.Fatal("expected Arch invalid JSON error")
	}
	archRecs, err := (ArchTrackerAdapter{}).Parse([]byte(`[
		{"name":"AVG-1","packages":["curl"],"status":"Fixed","severity":"Moderate","fixed":"8.9-1","issues":["CVE-2026-0020"]},
		{"name":"AVG-2","packages":["zlib"],"status":"Not affected","severity":"Low"},
		{"name":"AVG-3","packages":["bash"],"status":"Vulnerable","severity":"Unknown","affected":"5.2-1"}
	]`))
	if err != nil || len(archRecs) != 3 {
		t.Fatalf("ArchTrackerAdapter unexpected: %+v err=%v", archRecs, err)
	}

	// MergeVendorPrecedence comprehensive security invariants:
	// 1. Unconditional not_affected suppresses generic OSV advisory.
	// 2. Arch-scoped not_affected does NOT suppress generic OSV advisory.
	// 3. under_investigation does NOT suppress generic OSV advisory.
	// 4. Concrete vendor fixed/affected replaces generic OSV advisory.
	// 5. Vendor-only fixed/affected added; vendor-only not_affected/withdrawn/under_investigation skipped.
	osv := []Advisory{
		{ID: "CVE-2026-1", Distro: "debian", Release: "12", Package: "unmatched", Severity: "high"},
		{ID: "CVE-2026-2", Distro: "debian", Release: "12", Package: "suppressed", Severity: "high"},
		{ID: "CVE-2026-3", Distro: "rhel", Release: "9", Package: "archpkg", Severity: "high"},
		{ID: "CVE-2026-4", Distro: "debian", Release: "12", Package: "investpkg", Severity: "high"},
		{ID: "CVE-2026-5", Distro: "debian", Release: "12", Package: "fixedpkg", Severity: "medium"},
	}
	vendor := []VendorAdvisoryRecord{
		{ID: "CVE-2026-2", Distro: "debian", Release: "12", SourcePackage: "suppressed", Status: VendorNotAffected},
		{ID: "CVE-2026-3", Distro: "rhel", Release: "9", BinaryPackage: "archpkg", Arch: "s390x", Status: VendorNotAffected},
		{ID: "CVE-2026-4", Distro: "debian", Release: "12", SourcePackage: "investpkg", Status: VendorUnderInvest},
		{ID: "CVE-2026-5", Distro: "debian", Release: "12", SourcePackage: "fixedpkg", Status: VendorFixed, FixedVersion: "2.0-1", Severity: "high", SourceName: "debian-security-tracker"},
		{ID: "CVE-2026-6", Distro: "ubuntu", Release: "24.04", BinaryPackage: "vendoronly", Status: VendorAffected, AffectedVersion: "1.0", Severity: "high", SourceName: "ubuntu-security-tracker"},
		{ID: "CVE-2026-7", Distro: "ubuntu", Release: "24.04", BinaryPackage: "vendorskip", Status: VendorNotAffected},
		{ID: "CVE-2026-5", Distro: "alpine", Release: "3.20", BinaryPackage: "fixedpkg", Status: VendorFixed, FixedVersion: "1.0-r0", Severity: "high", SourceName: "alpine-secdb"},
		{ID: "CVE-2026-5", Distro: "alpine", Release: "3.20", BinaryPackage: "aaa", Status: VendorFixed, FixedVersion: "1.0-r0", Severity: "high", SourceName: "alpine-secdb"},
	}
	merged := MergeVendorPrecedence(osv, vendor)
	gotSet := map[string]bool{}
	for _, a := range merged {
		gotSet[a.ID+"|"+a.Distro+"|"+a.Package] = true
	}
	if gotSet["CVE-2026-2|debian|suppressed"] {
		t.Fatal("unconditional VendorNotAffected must suppress OSV advisory")
	}
	if !gotSet["CVE-2026-3|rhel|archpkg"] {
		t.Fatal("arch-scoped VendorNotAffected must NOT suppress generic OSV advisory")
	}
	if !gotSet["CVE-2026-4|debian|investpkg"] {
		t.Fatal("VendorUnderInvest must keep generic OSV advisory as fallback")
	}
	if !gotSet["CVE-2026-6|ubuntu|vendoronly"] || gotSet["CVE-2026-7|ubuntu|vendorskip"] {
		t.Fatalf("unexpected vendor-only merge result: %+v", gotSet)
	}

	// VerifySignedAdvisoryManifest error branches.
	pub, _, _ := ed25519.GenerateKey(rand.Reader)
	data := []byte(`{"test":true}`)
	sum := sha256.Sum256(data)
	goodHex := hex.EncodeToString(sum[:])

	if err := VerifySignedAdvisoryManifest(data, SignedAdvisoryManifest{Schema: "wrong"}, pub); err == nil {
		t.Fatal("expected schema error")
	}
	if err := VerifySignedAdvisoryManifest(data, SignedAdvisoryManifest{Schema: "lasa.vulndb-manifest/v1"}, ed25519.PublicKey("short")); err == nil {
		t.Fatal("expected pubkey length error")
	}
	if err := VerifySignedAdvisoryManifest(data, SignedAdvisoryManifest{Schema: "lasa.vulndb-manifest/v1", SHA256: "0000"}, pub); err == nil {
		t.Fatal("expected digest mismatch error")
	}
	if err := VerifySignedAdvisoryManifest(data, SignedAdvisoryManifest{Schema: "lasa.vulndb-manifest/v1", SHA256: goodHex, SignatureB64: "!!!bad-b64"}, pub); err == nil {
		t.Fatal("expected base64 decode error")
	}
	if err := VerifySignedAdvisoryManifest(data, SignedAdvisoryManifest{Schema: "lasa.vulndb-manifest/v1", SHA256: goodHex, SignatureB64: base64.StdEncoding.EncodeToString([]byte("short"))}, pub); err == nil {
		t.Fatal("expected signature length error")
	}
}

func TestSecurityVersionComparatorsAllEcosystems(t *testing.T) {
	// Compare ecosystem dispatcher (including semver, pacman, unknown default).
	if Compare("semver", "1.0.0-alpha", "1.0.0") != -1 {
		t.Fatal("Compare semver failed")
	}
	if Compare("arch", "1.0-1", "1.0-2") != -1 {
		t.Fatal("Compare arch failed")
	}
	if Compare("unknown-eco", "1.0", "2.0") != -1 {
		t.Fatal("Compare default fallback failed")
	}

	// SemVer 2.0.0 precedence edge cases.
	semverCases := []struct {
		a, b string
		want int
	}{
		{"v1.0.0+build1", "1.0.0+build2", 0},
		{"2.0.0", "1.9.9", 1},
		{"1.0.0", "1.0.0-rc.1", 1},
		{"1.0.0-rc.1", "1.0.0", -1},
		{"1.0.0-alpha.1", "1.0.0-alpha.2", -1},
		{"1.0.0-alpha.10", "1.0.0-alpha.2", 1},
		{"1.0.0-1", "1.0.0-alpha", -1},
		{"1.0.0-alpha", "1.0.0-1", 1},
		{"1.0.0-alpha", "1.0.0-beta", -1},
		{"1.0.0-beta", "1.0.0-alpha", 1},
		{"1.0.0-alpha", "1.0.0-alpha.1", -1},
		{"1.0.0-alpha.1", "1.0.0-alpha", 1},
	}
	for _, tc := range semverCases {
		if got := CompareSemVer(tc.a, tc.b); got != tc.want {
			t.Errorf("CompareSemVer(%q, %q) = %d, want %d", tc.a, tc.b, got, tc.want)
		}
	}

	// DPKG epoch ordering.
	if CompareDPKG("2:1.0-1", "1:9.9-9") != 1 || CompareDPKG("1:1.0-1", "2:0.1-1") != -1 {
		t.Fatal("CompareDPKG epoch ordering failed")
	}

	// RPM EVR edge cases: epoch, tilde, caret, numeric vs alpha, length differences.
	rpmCases := []struct {
		a, b string
		want int
	}{
		{"2:1.0-1", "1:9.0-1", 1},
		{"1:1.0-1", "2:0.1-1", -1},
		{"1.0", "1.0~rc1", 1},
		{"1.0~rc1", "1.0", -1},
		{"1.0~rc1", "1.0~rc2", -1},
		{"1.0", "1.0^20260101", -1},
		{"1.0^20260101", "1.0", 1},
		{"1.0.1", "1.0^20260101", 1},
		{"1.0^20260101", "1.0.1", -1},
		{"1.0^20260101", "1.0^20260102", -1},
		{"1.2", "1.a", 1},
		{"1.a", "1.2", -1},
		{"1.b", "1.a", 1},
		{"1.a", "1.b", -1},
		{"1.0", "1.0.1", -1},
		{"1.0.1", "1.0", 1},
		{"1.0...", "1.0", 0},
	}
	for _, tc := range rpmCases {
		if got := CompareRPM(tc.a, tc.b); got != tc.want {
			t.Errorf("CompareRPM(%q, %q) = %d, want %d", tc.a, tc.b, got, tc.want)
		}
	}

	// APK all suffix ranks and numeric suffix comparisons.
	apkOrder := []string{
		"1.0_alpha1-r0",
		"1.0_alpha2-r0",
		"1.0_beta1-r0",
		"1.0_pre1-r0",
		"1.0_rc1-r0",
		"1.0-r0",
		"1.0-r1",
		"1.0_cvs1-r0",
		"1.0_svn1-r0",
		"1.0_git1-r0",
		"1.0_hg1-r0",
		"1.0_p1-r0",
		"1.0_custom1-r0",
		"1.0.1-r0",
		"1.0a-r0",
		"1.0b-r0",
	}
	for i := 0; i < len(apkOrder)-1; i++ {
		if got := CompareAPK(apkOrder[i], apkOrder[i+1]); got != -1 {
			t.Errorf("CompareAPK(%q, %q) = %d, want -1", apkOrder[i], apkOrder[i+1], got)
		}
		if got := CompareAPK(apkOrder[i+1], apkOrder[i]); got != 1 {
			t.Errorf("CompareAPK(%q, %q) = %d, want 1", apkOrder[i+1], apkOrder[i], got)
		}
	}

	// Pacman ALPM edge cases: epoch, omitted pkgrel, numeric vs alpha, trailing alpha sorts older.
	pacmanCases := []struct {
		a, b string
		want int
	}{
		{"2:1.0-1", "1:9.0-1", 1},
		{"1:1.0-1", "2:0.1-1", -1},
		{"1.0-1", "1.0", 0},
		{"1.2-1", "1.a-1", 1},
		{"1.a-1", "1.2-1", -1},
		{"1.b-1", "1.a-1", 1},
		{"1.a-1", "1.b-1", -1},
		{"1.0", "1.0a", 1},
		{"1.0a", "1.0", -1},
		{"1.0", "1.0.1", -1},
		{"1.0.1", "1.0", 1},
		{"1.0..", "1.0.", 0},
		{"1.0...", "1.0", 1},
	}
	for _, tc := range pacmanCases {
		if got := ComparePacman(tc.a, tc.b); got != tc.want {
			t.Errorf("ComparePacman(%q, %q) = %d, want %d", tc.a, tc.b, got, tc.want)
		}
	}

	// compareNumericStrings length/value branches.
	if compareNumericStrings("0010", "2") != 1 || compareNumericStrings("2", "10") != -1 || compareNumericStrings("05", "5") != 0 {
		t.Fatal("compareNumericStrings failed")
	}
}
