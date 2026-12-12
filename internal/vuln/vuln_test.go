package vuln

import (
	"archive/zip"
	"bytes"
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/jasonachkar/lasa/internal/domain"
)

func TestNativeVersionComparators(t *testing.T) {
	dpkgCases := []struct {
		a, b string
		want int
	}{
		{"1.0", "1.0", 0},
		{"1.0~rc1", "1.0", -1},
		{"1.0~beta1", "1.0~rc1", -1},
		{"1:1.0-1", "2.0-1", 1},
		{"1.1.1f-1ubuntu2.19", "1.1.1f-1ubuntu2.20", -1},
		{"3.0.13-0ubuntu3.4", "3.0.13-0ubuntu3.4", 0},
		{"2.35-0ubuntu3.8", "2.35-0ubuntu3.10", -1},
		{"1.2.3-1+deb12u1", "1.2.3-1+deb12u2", -1},
	}
	for _, tc := range dpkgCases {
		if got := CompareDPKG(tc.a, tc.b); got != tc.want {
			t.Errorf("CompareDPKG(%q, %q) = %d, want %d", tc.a, tc.b, got, tc.want)
		}
	}

	rpmCases := []struct {
		a, b string
		want int
	}{
		{"1.0-1.el9", "1.0-2.el9", -1},
		{"1:1.0-1.el9", "2.0-1.el9", 1},
		{"1.0~rc1-1", "1.0-1", -1},
		{"1.0-1", "1.0^20240101-1", -1},
		{"3.0.7-27.el9_4", "3.0.7-28.el9_4", -1},
		{"1.10-1", "1.2-1", 1},
	}
	for _, tc := range rpmCases {
		if got := CompareRPM(tc.a, tc.b); got != tc.want {
			t.Errorf("CompareRPM(%q, %q) = %d, want %d", tc.a, tc.b, got, tc.want)
		}
	}

	apkCases := []struct {
		a, b string
		want int
	}{
		{"3.3.1-r0", "3.3.1-r1", -1},
		{"1.0.0_rc1-r0", "1.0.0-r0", -1},
		{"1.0.0-r0", "1.0.0_p1-r0", -1},
		{"1.1.1w-r0", "1.1.1v-r0", 1},
		{"3.3.2-r0", "3.3.2-r0", 0},
	}
	for _, tc := range apkCases {
		if got := CompareAPK(tc.a, tc.b); got != tc.want {
			t.Errorf("CompareAPK(%q, %q) = %d, want %d", tc.a, tc.b, got, tc.want)
		}
	}

	pacmanCases := []struct {
		a, b string
		want int
	}{
		{"1.0-1", "1.0-2", -1},
		{"1:1.0-1", "2.0-1", 1},
		{"1.0a-1", "1.0-1", -1},
		{"3.3.1-1", "3.3.2-1", -1},
	}
	for _, tc := range pacmanCases {
		if got := ComparePacman(tc.a, tc.b); got != tc.want {
			t.Errorf("ComparePacman(%q, %q) = %d, want %d", tc.a, tc.b, got, tc.want)
		}
	}

	if Compare("Ubuntu:24.04", "1.0-1", "1.0-2") >= 0 {
		t.Fatal("Compare Ubuntu failed")
	}
	if Compare("Alpine:v3.20", "1.0-r0", "1.0-r1") >= 0 {
		t.Fatal("Compare Alpine failed")
	}
	if Compare("Red Hat", "1.0-1.el9", "1.0-2.el9") >= 0 {
		t.Fatal("Compare Red Hat failed")
	}
	if Compare("Arch Linux", "1.0-1", "1.0-2") >= 0 {
		t.Fatal("Compare Arch failed")
	}
}

func TestDBSaveLoadTamperAndMatch(t *testing.T) {
	dir := t.TempDir()
	dbPath := filepath.Join(dir, "vulndb.json")
	now := time.Date(2026, 12, 12, 12, 0, 0, 0, time.UTC)

	db := &AdvisoryDB{
		SchemaVersion: DBSchemaVersion,
		Source:        "https://osv-vulnerabilities.storage.googleapis.com",
		UpdatedAt:     now.Add(-2 * time.Hour),
		Ecosystems:    []string{"Ubuntu:24.04", "Alpine:v3.20"},
		Advisories: []Advisory{
			{
				ID:             "UBUNTU-CVE-2024-9999",
				Aliases:        []string{"CVE-2024-9999"},
				Ecosystem:      "Ubuntu:24.04",
				Distro:         "ubuntu",
				Release:        "24.04",
				Package:        "openssl",
				Ranges:         []AffectedRange{{Introduced: "0", Fixed: "3.0.13-0ubuntu3.4"}},
				FixedVersion:   "3.0.13-0ubuntu3.4",
				Severity:       "critical",
				AdvisorySource: "OSV/Ubuntu:24.04",
				Summary:        "Test OpenSSL backport fix",
			},
			{
				ID:             "UBUNTU-CVE-2024-WITHDRAWN",
				Ecosystem:      "Ubuntu:24.04",
				Distro:         "ubuntu",
				Release:        "24.04",
				Package:        "openssl",
				Ranges:         []AffectedRange{{Introduced: "0", Fixed: "9.0.0"}},
				Severity:       "high",
				AdvisorySource: "OSV/Ubuntu:24.04",
				Withdrawn:      true,
			},
		},
	}

	if err := SaveDBAtomic(dbPath, db); err != nil {
		t.Fatalf("SaveDBAtomic: %v", err)
	}
	loaded, err := LoadDB(dbPath)
	if err != nil {
		t.Fatalf("LoadDB: %v", err)
	}

	// Binary package mapped to source package "openssl"
	pkgs := []domain.Package{
		{Name: "libssl3t64", Source: "openssl", Version: "3.0.13-0ubuntu3.2", SourceVersion: "3.0.13-0ubuntu3.2", Manager: "apt", Distro: "ubuntu", Release: "24.04"},
		{Name: "openssl-patched", Source: "openssl", Version: "3.0.13-0ubuntu3.4", SourceVersion: "3.0.13-0ubuntu3.4", Manager: "apt", Distro: "ubuntu", Release: "24.04"},
	}
	matches, status := Match(pkgs, "ubuntu", "24.04", loaded, nil, now, DefaultMaxAge)
	if !status.Available || status.Stale || !status.DistroCovered {
		t.Fatalf("unexpected fresh DB status: %+v", status)
	}
	if len(matches) != 1 || matches[0].ID != "CVE-2024-9999" || matches[0].Package != "libssl3t64" {
		t.Fatalf("expected 1 match for vulnerable libssl3t64 (skipping patched and withdrawn), got %+v", matches)
	}

	// Stale DB check
	_, staleSt := Match(pkgs, "ubuntu", "24.04", loaded, nil, now.Add(10*24*time.Hour), DefaultMaxAge)
	if !staleSt.Stale {
		t.Fatalf("expected stale DB status, got %+v", staleSt)
	}

	// Missing DB check
	_, missingSt := Match(pkgs, "ubuntu", "24.04", nil, os.ErrNotExist, now, DefaultMaxAge)
	if missingSt.Available {
		t.Fatalf("missing DB must not report Available=true: %+v", missingSt)
	}

	// Tamper detection via SHA-256 sidecar
	if err := os.WriteFile(dbPath, []byte(`{"schema_version":"lasa.vulndb/v1"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadDB(dbPath); err == nil {
		t.Fatal("expected checksum mismatch error on tampered DB")
	}
}

func TestUpdateDBFromMockOSVZip(t *testing.T) {
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	f, err := zw.Create("UBUNTU-CVE-2025-1234.json")
	if err != nil {
		t.Fatal(err)
	}
	_, _ = f.Write([]byte(`{
		"id": "UBUNTU-CVE-2025-1234",
		"aliases": ["CVE-2025-1234"],
		"summary": "Example advisory",
		"affected": [{
			"package": {"ecosystem": "Ubuntu:24.04", "name": "curl"},
			"ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "8.5.0-2ubuntu10.4"}]}],
			"ecosystem_specific": {"severity": "HIGH"}
		}],
		"references": [{"url": "https://ubuntu.com/security/CVE-2025-1234"}]
	}`))
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/Ubuntu/all.zip" {
			_, _ = w.Write(buf.Bytes())
			return
		}
		http.NotFound(w, r)
	}))
	defer srv.Close()

	dest := filepath.Join(t.TempDir(), "vulndb.json")
	db, err := UpdateDB(context.Background(), FetchOptions{
		BaseURL:    srv.URL,
		DestPath:   dest,
		Ecosystems: []string{"Ubuntu"},
		Client:     srv.Client(),
	})
	if err != nil {
		t.Fatalf("UpdateDB failed: %v", err)
	}
	if len(db.Advisories) != 1 || db.Advisories[0].Package != "curl" || db.Advisories[0].Severity != "high" {
		t.Fatalf("unexpected parsed advisories: %+v", db.Advisories)
	}

	// Reject plain HTTP to non-localhost URLs
	if _, err := UpdateDB(context.Background(), FetchOptions{BaseURL: "http://example.com"}); err == nil {
		t.Fatal("expected non-HTTPS remote URL to be rejected")
	}
}

func FuzzCompareVersions(f *testing.F) {
	f.Add("1:1.2.3~rc1-1ubuntu2", "1:1.2.3-1ubuntu2")
	f.Add("3.0.7-27.el9_4", "3.0.7-28.el9_4")
	f.Add("1.0.0_rc1-r0", "1.0.0-r1")
	f.Fuzz(func(t *testing.T, a, b string) {
		if CompareDPKG(a, b) != -CompareDPKG(b, a) {
			t.Fatalf("DPKG antisymmetry violated for %q vs %q", a, b)
		}
		if CompareAPK(a, b) != -CompareAPK(b, a) {
			t.Fatalf("APK antisymmetry violated for %q vs %q", a, b)
		}
	})
}
