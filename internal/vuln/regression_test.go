package vuln

import (
	"archive/zip"
	"bytes"
	"context"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/jasonachkar/lasa/internal/domain"
)

func buildTestOSVZip(t *testing.T, files map[string]string) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	for name, body := range files {
		w, err := zw.Create(name)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := w.Write([]byte(body)); err != nil {
			t.Fatal(err)
		}
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func TestOSVRangeBoundariesVersionsDisjointAndUnsupportedGIT(t *testing.T) {
	now := time.Date(2026, 12, 12, 12, 0, 0, 0, time.UTC)
	z := buildTestOSVZip(t, map[string]string{
		// 1. Disjoint ranges with fixed (exclusive) + last_affected (inclusive) + limit (exclusive)
		"OSV-1.json": `{
			"id": "UBUNTU-CVE-2026-1001",
			"aliases": ["CVE-2026-1001"],
			"related": ["USN-9999-1"],
			"modified": "2026-12-10T00:00:00Z",
			"severity": [{"type": "CVSS_V3", "score": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}],
			"database_specific": {"severity": "CRITICAL"},
			"affected": [{
				"package": {"ecosystem": "Ubuntu:24.04", "name": "openssl"},
				"ranges": [
					{"type": "ECOSYSTEM", "events": [{"introduced": "3.0.0"}, {"fixed": "3.0.13-0ubuntu3.4"}]},
					{"type": "ECOSYSTEM", "events": [{"introduced": "3.2.0"}, {"last_affected": "3.2.1-0ubuntu1"}]},
					{"type": "ECOSYSTEM", "events": [{"introduced": "3.3.0"}, {"limit": "3.3.2"}]},
					{"type": "GIT", "events": [{"introduced": "abcdef1234567890"}]}
				],
				"versions": ["3.4.0-0ubuntu1"]
			}]
		}`,
		// 2. Withdrawn advisory must NEVER match
		"OSV-2.json": `{
			"id": "CVE-2026-2002",
			"withdrawn": "2026-12-01T00:00:00Z",
			"database_specific": {"severity": "HIGH"},
			"affected": [{
				"package": {"ecosystem": "Ubuntu:24.04", "name": "openssl"},
				"ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}]}]
			}]
		}`,
		// 3. Corrupted JSON entry must be counted (never silently ignored)
		"BAD.json": `{not valid json`,
		// 4. Duplicate advisory entry must be deduplicated & counted
		"OSV-1-DUP.json": `{
			"id": "UBUNTU-CVE-2026-1001",
			"aliases": ["CVE-2026-1001"],
			"affected": [{"package": {"ecosystem": "Ubuntu:24.04", "name": "openssl"}, "versions": ["3.4.0-0ubuntu1"]}]
		}`,
	})

	advs, ecos, stats, err := ParseOSVZipWithStats(context.Background(), z, "Ubuntu", 0, 0)
	if err != nil {
		t.Fatalf("ParseOSVZipWithStats failed: %v", err)
	}
	if stats.InvalidRecords != 1 || stats.UnsupportedRanges != 1 || stats.WithdrawnCount != 1 || stats.DuplicateCount != 1 {
		t.Fatalf("unexpected ParseStats: %+v", stats)
	}
	db := &AdvisoryDB{
		SchemaVersion:     DBSchemaVersion,
		Source:            "https://osv.dev",
		TrustModel:        "https_transport",
		UpdatedAt:         now,
		Ecosystems:        ecos,
		InvalidRecords:    stats.InvalidRecords,
		UnsupportedRanges: stats.UnsupportedRanges,
		WithdrawnCount:    stats.WithdrawnCount,
		Advisories:        advs,
	}

	cases := []struct {
		ver  string
		want bool
	}{
		{"2.9.9-1", false},           // before introduced
		{"3.0.13-0ubuntu3.3", true},  // inside [introduced, fixed)
		{"3.0.13-0ubuntu3.4", false}, // exact fixed (exclusive!) -> patched backport
		{"3.1.0-0ubuntu1", false},    // gap between disjoint ranges
		{"3.2.1-0ubuntu1", true},     // exact last_affected (inclusive!)
		{"3.2.1-0ubuntu2", false},    // after last_affected
		{"3.3.1", true},              // inside [introduced, limit)
		{"3.3.2", false},             // exact limit (exclusive!)
		{"3.4.0-0ubuntu1", true},     // explicit versions[] list match
		{"3.4.0-0ubuntu2", false},    // not in versions[] list
	}
	for _, tc := range cases {
		pkgs := []domain.Package{{Name: "libssl3t64", Source: "openssl", Version: tc.ver, SourceVersion: tc.ver, Manager: "apt"}}
		vulns, st := Match(pkgs, "ubuntu", "24.04", db, nil, now, DefaultMaxAge)
		if !st.Partial {
			t.Fatalf("expected Partial=true due to InvalidRecords=1, got %+v", st)
		}
		got := len(vulns) > 0
		if got != tc.want {
			t.Errorf("version %s: got affected=%v want=%v (vulns=%+v)", tc.ver, got, tc.want, vulns)
		}
	}
}

func TestVulnDBFutureTimestampRollbackZipBombAndPartialFeed(t *testing.T) {
	now := time.Date(2026, 12, 12, 12, 0, 0, 0, time.UTC)

	// 1. Future timestamp beyond MaxClockSkew -> FutureTimestamp=true, Stale=true
	futureDB := &AdvisoryDB{
		SchemaVersion: DBSchemaVersion,
		UpdatedAt:     now.Add(2 * time.Hour),
		Ecosystems:    []string{"Ubuntu:24.04"},
	}
	st := EvaluateStatus(futureDB, nil, "ubuntu", "24.04", now, DefaultMaxAge)
	if !st.FutureTimestamp || !st.Stale {
		t.Fatalf("expected FutureTimestamp=true and Stale=true, got %+v", st)
	}

	// 2. Rollback protection in SaveDBAtomic
	dbPath := filepath.Join(t.TempDir(), "vulndb.json")
	newer := &AdvisoryDB{SchemaVersion: DBSchemaVersion, UpdatedAt: now, Ecosystems: []string{"Ubuntu:24.04"}}
	if err := SaveDBAtomic(dbPath, newer); err != nil {
		t.Fatalf("save newer failed: %v", err)
	}
	older := &AdvisoryDB{SchemaVersion: DBSchemaVersion, UpdatedAt: now.Add(-24 * time.Hour), Ecosystems: []string{"Ubuntu:24.04"}}
	if err := SaveDBAtomic(dbPath, older); err == nil {
		t.Fatal("expected rollback refusal when saving older DB over newer DB")
	}

	// 3. Aggregate decompression limit (zip-bomb protection)
	bigPayload := `{"id":"CVE-2026-9999","summary":"` + strings.Repeat("A", 8192) + `","affected":[]}`
	z := buildTestOSVZip(t, map[string]string{"a.json": bigPayload, "b.json": bigPayload})
	if _, _, _, err := ParseOSVZipWithStats(context.Background(), z, "Ubuntu", 4096, 0); err == nil {
		t.Fatal("expected aggregate decompression cap error")
	}

	// 4. Partial feed failure recorded in FeedErrors when AllowPartial=true
	goodZip := buildTestOSVZip(t, map[string]string{
		"ok.json": `{"id":"CVE-2026-3000","affected":[{"package":{"ecosystem":"Ubuntu:24.04","name":"curl"},"versions":["8.5.0-2ubuntu10"]}]}`,
	})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.Contains(r.URL.Path, "Ubuntu") {
			_, _ = w.Write(goodZip)
			return
		}
		http.Error(w, "upstream failure", http.StatusBadGateway)
	}))
	defer srv.Close()

	outDB, err := UpdateDB(context.Background(), FetchOptions{
		BaseURL:      srv.URL,
		Ecosystems:   []string{"Ubuntu", "Debian"},
		AllowPartial: true,
		Now:          func() time.Time { return now },
	})
	if err != nil {
		t.Fatalf("UpdateDB with AllowPartial failed: %v", err)
	}
	if len(outDB.FeedErrors) != 1 || len(outDB.Advisories) != 1 {
		t.Fatalf("expected 1 feed error and 1 advisory, got errs=%v advs=%d", outDB.FeedErrors, len(outDB.Advisories))
	}
	stPartial := EvaluateStatus(outDB, nil, "ubuntu", "24.04", now, DefaultMaxAge)
	if !stPartial.Partial {
		t.Fatalf("expected Partial=true on partial feed update, got %+v", stPartial)
	}

	// 5. SemVer comparison semantics
	if CompareSemVer("1.2.3-alpha.1", "1.2.3") >= 0 || CompareSemVer("1.2.3-beta", "1.2.3-alpha.9") <= 0 || CompareSemVer("1.2.3+build1", "1.2.3+build2") != 0 {
		t.Fatal("CompareSemVer precedence failed")
	}
	if CompareSemVer("1.2.3-alpha.01", "1.2.3-alpha.1") != 0 || CompareSemVer("1.2.3-alpha.1", "1.2.3-alpha.01") != 0 {
		t.Fatal("CompareSemVer numeric pre-release equality violated antisymmetry")
	}
	if v, r := splitAPKRev("1.2.3-r+1"); v != "1.2.3-r+1" || r != 0 {
		t.Fatalf("splitAPKRev accepted signed revision: (%q, %d)", v, r)
	}
	if e, u, _ := splitDPKG("+1:2.0-1"); e != 0 || u != "+1:2.0" {
		t.Fatalf("splitDPKG accepted signed epoch: (%d, %q)", e, u)
	}
	if e, u, _ := splitRPM("+2:1.0-1"); e != 0 || u != "+2:1.0" {
		t.Fatalf("splitRPM accepted signed epoch: (%d, %q)", e, u)
	}
}

func TestAdvisoryMatchesDistroUsesEcosystemReleaseFallback(t *testing.T) {
	adv := Advisory{ID: "CVE-2026-9100", Distro: "ubuntu", Ecosystem: "Ubuntu:22.04", Package: "curl"}
	advNoDistro := Advisory{ID: "CVE-2026-9101", Ecosystem: "Ubuntu:22.04", Package: "curl"}
	for _, a := range []Advisory{adv, advNoDistro} {
		if advisoryMatchesDistro(a, "ubuntu", "24.04") {
			t.Errorf("advisory %+v must not match ubuntu 24.04", a)
		}
		if !advisoryMatchesDistro(a, "ubuntu", "22.04") {
			t.Errorf("advisory %+v should match ubuntu 22.04", a)
		}
		if !advisoryMatchesDistro(a, "ubuntu", "") {
			t.Errorf("advisory %+v should match ubuntu with empty host release", a)
		}
	}
	advNoRel := Advisory{ID: "CVE-2026-9102", Distro: "ubuntu", Ecosystem: "Ubuntu", Package: "curl"}
	if !advisoryMatchesDistro(advNoRel, "ubuntu", "24.04") {
		t.Errorf("advisory without release should still match ubuntu 24.04")
	}
}

func FuzzParseOSVRecord(f *testing.F) {
	f.Add([]byte(`{"id":"CVE-2025-1","affected":[{"package":{"name":"openssl","ecosystem":"Ubuntu:24.04"},"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"0"},{"fixed":"3.0.2"}]}]}]}`))
	f.Add([]byte(`{"id":"OSV-2025-2","withdrawn":"2025-01-01T00:00:00Z"}`))
	f.Add([]byte(`not-json`))
	f.Fuzz(func(t *testing.T, data []byte) {
		_, _ = parseOSVRecordWithStats(data, "Ubuntu")
	})
}

func FuzzCompareSemVer(f *testing.F) {
	f.Add("1.2.3-rc.1+meta", "1.2.3")
	f.Add("2.0.0-alpha.1", "2.0.0-alpha.2")
	f.Add("0.0.1", "1.0.0")
	f.Fuzz(func(t *testing.T, a, b string) {
		_ = CompareSemVer(a, b)
		if CompareSemVer(a, a) != 0 {
			t.Fatalf("CompareSemVer(%q, %q) != 0", a, a)
		}
	})
}
