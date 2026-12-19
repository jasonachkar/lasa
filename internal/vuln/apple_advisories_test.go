package vuln

import (
	"bytes"
	"encoding/json"
	"testing"
	"time"

	"github.com/jasonachkar/lasa/internal/domain"
)

func TestMacOSVersionAndAppleBuildParseAndCompare(t *testing.T) {
	// Apple build parsing and exact numeric comparison (24C99 < 24C101!)
	b1, err := ParseAppleBuild("24C99")
	if err != nil || b1.Train != 24 || b1.Letter != 'C' || b1.Sequence != 99 {
		t.Fatalf("unexpected ParseAppleBuild(24C99): %+v err=%v", b1, err)
	}
	b2, err := ParseAppleBuild("24C101a")
	if err != nil || b2.Sequence != 101 || b2.Suffix != "a" {
		t.Fatalf("unexpected ParseAppleBuild(24C101a): %+v err=%v", b2, err)
	}
	if cmp, err := CompareAppleBuild("24C99", "24C101"); err != nil || cmp != -1 {
		t.Fatalf("CompareAppleBuild(24C99, 24C101) = %d, %v; want -1", cmp, err)
	}
	if cmp, err := CompareAppleBuild("24C101", "24C99"); err != nil || cmp != 1 {
		t.Fatalf("CompareAppleBuild(24C101, 24C99) = %d, %v; want 1", cmp, err)
	}
	if cmp, err := CompareAppleBuild("23G93", "24A335"); err != nil || cmp != -1 {
		t.Fatalf("CompareAppleBuild train failed: %d, %v", cmp, err)
	}
	if cmp, err := CompareAppleBuild("24A335", "23G93"); err != nil || cmp != 1 {
		t.Fatalf("CompareAppleBuild train > failed: %d, %v", cmp, err)
	}
	if cmp, err := CompareAppleBuild("24B83", "24C101"); err != nil || cmp != -1 {
		t.Fatalf("CompareAppleBuild letter failed: %d, %v", cmp, err)
	}
	if cmp, err := CompareAppleBuild("24C101", "24B83"); err != nil || cmp != 1 {
		t.Fatalf("CompareAppleBuild letter > failed: %d, %v", cmp, err)
	}
	if cmp, err := CompareAppleBuild("24C101", "24C101a"); err != nil || cmp != -1 {
		t.Fatalf("CompareAppleBuild suffix failed: %d, %v", cmp, err)
	}
	if cmp, err := CompareAppleBuild("24C101a", "24C101"); err != nil || cmp != 1 {
		t.Fatalf("CompareAppleBuild suffix > failed: %d, %v", cmp, err)
	}
	if cmp, err := CompareAppleBuild("24C101", "24C101"); err != nil || cmp != 0 {
		t.Fatalf("CompareAppleBuild equal failed: %d, %v", cmp, err)
	}
	for _, bad := range []string{"", "24", "C101", "24-101", "24C", "24C101-1", "99999999999999999999999C1", "24C9999999999999999999999"} {
		if _, err := ParseAppleBuild(bad); err == nil {
			t.Errorf("expected error for malformed Apple build %q", bad)
		}
	}
	if _, err := CompareAppleBuild("bad", "24C101"); err == nil {
		t.Fatal("expected error for invalid left build")
	}
	if _, err := CompareAppleBuild("24C101", "bad"); err == nil {
		t.Fatal("expected error for invalid right build")
	}

	// MacOSVersion parsing with RSR and Arch
	v1, err := ParseMacOSVersion("15.2 (a)", "24C101", "", "apple_silicon")
	if err != nil {
		t.Fatalf("ParseMacOSVersion failed: %v", err)
	}
	if v1.Major != 15 || v1.Minor != 2 || v1.Patch != 0 || v1.RapidSecurityResponse != "a" || v1.Arch != "arm64" {
		t.Fatalf("unexpected MacOSVersion: %+v", v1)
	}
	if v1.String() != "15.2 (a)" {
		t.Fatalf("unexpected String(): %q", v1.String())
	}

	vBase, _ := ParseMacOSVersion("15.2", "24C100", "", "intel")
	if vBase.Arch != "amd64" {
		t.Fatalf("expected intel -> amd64, got %q", vBase.Arch)
	}
	if CompareMacOSVersion(vBase, v1) != -1 || CompareMacOSVersion(v1, vBase) != 1 {
		t.Fatalf("expected 15.2 < 15.2 (a)")
	}

	vPatch, _ := ParseMacOSVersion("15.2.1", "24C101", "", "universal")
	if vPatch.String() != "15.2.1" || vPatch.Arch != "" {
		t.Fatalf("unexpected vPatch: %+v", vPatch)
	}
	if CompareMacOSVersion(v1, vPatch) != -1 {
		t.Fatalf("expected 15.2 (a) < 15.2.1")
	}

	vBuildA, _ := ParseMacOSVersion("15.2", "24C99", "", "")
	vBuildB, _ := ParseMacOSVersion("15.2", "24C101", "", "")
	if CompareMacOSVersion(vBuildA, vBuildB) != -1 || CompareMacOSVersion(vBuildB, vBuildB) != 0 {
		t.Fatalf("build disambiguation failed")
	}

	vExplicitRSR, err := ParseMacOSVersion("15.2", "24C101", "15.2 (b)", "")
	if err != nil || vExplicitRSR.RapidSecurityResponse != "b" {
		t.Fatalf("explicit RSR extraction failed: %+v err=%v", vExplicitRSR, err)
	}

	// Malformed macOS version cases
	for _, tc := range []struct{ ver, bld, rsr string }{
		{"", "", ""},
		{"15.2 (a", "", ""},
		{"15.2 (123)", "", ""},
		{"15.2.1.4", "", ""},
		{"15..2", "", ""},
		{"15.x", "", ""},
		{"15.2", "bad-build", ""},
		{"15.2", "", "(123)"},
		{"15.2", "", "(unclosed"},
	} {
		if _, err := ParseMacOSVersion(tc.ver, tc.bld, tc.rsr, ""); err == nil {
			t.Errorf("expected error for %+v", tc)
		}
	}
}

func TestHomebrewVersionCompare(t *testing.T) {
	cases := []struct {
		a, b string
		want int
	}{
		{"3.4.0", "3.4.0", 0},
		{"3.4.0", "3.4.0_1", -1},
		{"3.4.0_1", "3.4.0", 1},
		{"3.4.0_2", "3.4.0_10", -1},
		{"3.4.0_10", "3.4.0_2", 1},
		{"1.2.3", "1.2.3p1", -1},
		{"1.2.3p2", "1.2.3p10", -1},
		{"1.1.1v", "1.1.1w", -1},
		{"1:1.0.0", "2.0.0", 1},
		{"0:2.0.0", "1:1.0.0", -1},
		{"1.2.3-rc1", "1.2.3", -1},
		{"1.2.3", "1.2.3-rc1", 1},
		{"1.2.3-alpha1", "1.2.3-beta1", -1},
		{"1.2.3-rc1", "1.2.3-rc1", 0},
		{"v8.9.1", "8.10.0", -1},
		{"16.2", "16.2.0", 0},
	}
	for _, tc := range cases {
		if got := CompareHomebrewVersion(tc.a, tc.b); got != tc.want {
			t.Errorf("CompareHomebrewVersion(%q, %q) = %d, want %d", tc.a, tc.b, got, tc.want)
		}
	}
}

func TestAppleParseAdvisoriesAndRejections(t *testing.T) {
	if _, err := ParseAppleAdvisories(nil); err == nil {
		t.Fatal("expected error for empty payload")
	}
	oversized := bytes.Repeat([]byte(" "), MaxAppleAdvisoryBytes+1)
	if _, err := ParseAppleAdvisories(oversized); err == nil {
		t.Fatal("expected error for oversized payload")
	}
	if _, err := ParseAppleAdvisories([]byte("{bad-json")); err == nil {
		t.Fatal("expected error for invalid JSON")
	}
	if _, err := ParseAppleAdvisories([]byte(`{}`)); err == nil {
		t.Fatal("expected error for payload with neither advisories nor releases")
	}

	// Apple releases schema
	releasesJSON := `{
		"updated_at": "2024-12-12T00:00:00Z",
		"supported_trains": ["14.x", "15.x"],
		"eol_trains": ["12.x", "13.x"],
		"releases": [
			{
				"advisory_id": "HT214119",
				"product": "macOS",
				"train": "15.x",
				"version": "15.2",
				"build": "24C101",
				"arch": "universal",
				"url": "https://support.apple.com/en-us/121839",
				"cves": [
					{"id": "CVE-2024-54529", "severity": "High", "summary": "Kernel memory corruption", "exploited": true},
					{"id": "", "severity": "Low"}
				]
			},
			{
				"advisory_id": "HT214120",
				"product": "RapidSecurityResponse",
				"train": "15",
				"version": "15.3",
				"rsr": "15.2 (a)",
				"cves": [
					{"id": "CVE-2024-54530", "severity": "Critical", "summary": "WebKit zero-day", "exploited": true}
				]
			}
		]
	}`
	db, err := ParseAppleAdvisories([]byte(releasesJSON))
	if err != nil {
		t.Fatalf("ParseAppleAdvisories releases failed: %v", err)
	}
	if db.InvalidRecords != 1 || len(db.Advisories) != 2 {
		t.Fatalf("unexpected release DB counts: invalid=%d adv=%d", db.InvalidRecords, len(db.Advisories))
	}
	if db.Advisories[0].Train != "15" || !db.Advisories[0].Exploited {
		t.Fatalf("unexpected first advisory: %+v", db.Advisories[0])
	}

	// Normalized advisories schema with invalid records (unknown product, bad build, bad RSR, bad macOS version)
	normJSON := `{
		"updated_at": "2024-12-12T00:00:00Z",
		"advisories": [
			{"id": "CVE-2024-1", "product": "unknown-product", "severity": "high"},
			{"id": "CVE-2024-2", "product": "macOS", "fixed_build": "bad", "severity": "high"},
			{"id": "CVE-2024-3", "product": "macOS", "fixed_rsr": "15.2 (99)", "severity": "high"},
			{"id": "CVE-2024-4", "product": "macOS", "fixed_version": "not-a-ver", "severity": "high"},
			{"id": "CVE-2024-5", "product": "Homebrew", "package": "openssl@3", "fixed_version": "3.4.0_1", "severity": "high"}
		]
	}`
	ndb, err := ParseAppleAdvisories([]byte(normJSON))
	if err != nil {
		t.Fatalf("ParseAppleAdvisories normalized failed: %v", err)
	}
	if ndb.InvalidRecords != 4 || len(ndb.Advisories) != 1 {
		t.Fatalf("expected 4 invalid + 1 valid advisory, got invalid=%d valid=%d", ndb.InvalidRecords, len(ndb.Advisories))
	}
}

func TestMacOSMatchTrainBuildArchRSRProductsAndEOL(t *testing.T) {
	now := time.Date(2025, 1, 15, 12, 0, 0, 0, time.UTC)
	db := AppleAdvisoryDB{
		Source:          "apple-security-releases",
		UpdatedAt:       now.Add(-2 * time.Hour),
		SupportedTrains: []string{"14", "15"},
		EOLTrains:       []string{"12"},
		TrainLifecycles: []AppleTrainLifecycle{
			{Train: "13", Name: "macOS Ventura", EOL: true},
		},
		Advisories: []AppleAdvisory{
			{
				ID:           "CVE-2024-54529",
				Product:      "macOS",
				Train:        "15",
				FixedVersion: "15.2",
				FixedBuild:   "24C101",
				Severity:     "high",
				Summary:      "Same-version build disambiguation test",
			},
			{
				ID:           "CVE-2024-44444",
				Product:      "macOS",
				Train:        "14",
				FixedVersion: "14.7.2",
				Severity:     "critical",
				Summary:      "macOS 14 train only (must not match macOS 15)",
			},
			{
				ID:           "CVE-2024-54530",
				Product:      "RapidSecurityResponse",
				Train:        "15",
				FixedVersion: "15.3",
				FixedRSR:     "15.2 (a)",
				Severity:     "critical",
				Exploited:    true,
				Summary:      "Resolved by RSR 15.2 (a) without requiring 15.3",
			},
			{
				ID:           "CVE-2024-54531",
				Product:      "macOS",
				Train:        "15",
				Arch:         "arm64",
				FixedVersion: "15.2.1",
				Severity:     "high",
				Summary:      "Apple Silicon arm64-only vulnerability",
			},
			{
				ID:           "CVE-2024-54532",
				Product:      "macOS",
				Train:        "15",
				Arch:         "amd64",
				FixedVersion: "15.2.1",
				Severity:     "medium",
				Summary:      "Intel amd64-only vulnerability",
			},
			{
				ID:           "CVE-2024-54540",
				Product:      "Safari",
				FixedVersion: "18.2",
				Severity:     "high",
			},
			{
				ID:           "CVE-2024-54550",
				Product:      "Xcode",
				FixedVersion: "16.2",
				Severity:     "medium",
			},
			{
				ID:           "CVE-2024-13176",
				Product:      "Homebrew",
				Package:      "openssl@3",
				FixedVersion: "3.4.0_1",
				Severity:     "high",
			},
			{
				ID:           "CVE-2024-99901",
				Product:      "AppBundle",
				Package:      "com.google.Chrome",
				FixedVersion: "131.0.6778.109",
				Severity:     "critical",
				KEV:          true,
			},
			{
				ID:           "CVE-2024-00099",
				Product:      "macOS",
				Train:        "15",
				FixedVersion: "15.9",
				Severity:     "low",
				Withdrawn:    true,
			},
		},
	}

	// Case 1: arm64 host on 15.2 (a) build 24C99:
	// - CVE-2024-54529 VULNERABLE (same 15.2 version, build 24C99 < 24C101!)
	// - CVE-2024-44444 NOT matched (train 14 != 15)
	// - CVE-2024-54530 RESOLVED by RSR 15.2 (a)!
	// - CVE-2024-54531 VULNERABLE (arm64-only, 15.2 < 15.2.1)
	// - CVE-2024-54532 NOT matched (amd64-only != arm64)
	// - Safari 18.1 (< 18.2) VULNERABLE
	// - Xcode 16.1 (< 16.2) VULNERABLE
	// - Homebrew openssl@3 3.4.0 (< 3.4.0_1) VULNERABLE
	// - AppBundle com.google.Chrome 131.0.6778.85 (< 131.0.6778.109) VULNERABLE (KEV -> prioritized first!)
	rep := MatchMacOS(MacOSHostInventory{
		ProductVersion: "15.2 (a)",
		BuildVersion:   "24C99",
		Arch:           "arm64",
		SafariVersion:  "18.1",
		XcodeVersion:   "16.1",
		HomebrewPackages: []domain.Package{
			{Name: "openssl@3", Version: "3.4.0", Arch: "arm64", Manager: "homebrew"},
		},
		AppBundles: []AppleAppBundle{
			{BundleID: "com.google.Chrome", Name: "Google Chrome", ShortVersion: "131.0.6778.85", Arch: "arm64"},
		},
		Now: now,
	}, db)
	if rep.Status != domain.ControlFail || rep.EOLDetected || rep.Inconclusive {
		t.Fatalf("unexpected report flags: status=%s eol=%v inc=%v reasons=%v", rep.Status, rep.EOLDetected, rep.Inconclusive, rep.InconclusiveReasons)
	}
	if rep.ResolvedByRSR["CVE-2024-54530"] != "15.2 (a)" {
		t.Fatalf("expected CVE-2024-54530 resolved by RSR, got %+v", rep.ResolvedByRSR)
	}
	if len(rep.Vulnerabilities) != 6 {
		t.Fatalf("expected 6 vulnerabilities, got %d: %+v", len(rep.Vulnerabilities), rep.Vulnerabilities)
	}
	if rep.Vulnerabilities[0].ID != "CVE-2024-99901" || !rep.Vulnerabilities[0].KnownExploited {
		t.Fatalf("expected KEV Chrome vulnerability prioritized first: %+v", rep.Vulnerabilities[0])
	}
	// Verify Snapshot compatibility
	snap := domain.Snapshot{Vulnerabilities: rep.Vulnerabilities}
	if _, err := json.Marshal(snap); err != nil {
		t.Fatalf("Snapshot marshal failed: %v", err)
	}

	// Case 2: Fully patched arm64 host on 15.3 build 24D60 -> PASS
	repClean := MatchMacOS(MacOSHostInventory{
		ProductVersion: "15.3",
		BuildVersion:   "24D60",
		Arch:           "arm64",
		SafariVersion:  "18.2",
		XcodeVersion:   "16.2",
		HomebrewPackages: []domain.Package{
			{Name: "openssl@3", Version: "3.4.0_1", Arch: "arm64", Manager: "homebrew"},
		},
		AppBundles: []AppleAppBundle{
			{BundleID: "com.google.Chrome", Name: "Google Chrome", Version: "131.0.6778.109", Arch: "arm64"},
		},
		Now: now,
	}, db)
	if repClean.Status != domain.ControlPass || len(repClean.Vulnerabilities) != 0 {
		t.Fatalf("expected clean PASS, got status=%s vulns=%+v reasons=%v", repClean.Status, repClean.Vulnerabilities, repClean.InconclusiveReasons)
	}

	// Case 3: Intel amd64 host on 15.2 build 24C101 (no RSR) -> amd64 CVE matches, arm64 CVE skipped, build 24C101 fixes 54529, RSR CVE vulnerable!
	repIntel := MatchMacOS(MacOSHostInventory{
		ProductVersion: "15.2",
		BuildVersion:   "24C101",
		Arch:           "x86_64",
		Now:            now,
	}, db)
	if len(repIntel.Vulnerabilities) != 2 {
		t.Fatalf("expected 2 vulns on Intel 15.2/24C101 (RSR + amd64), got %d: %+v", len(repIntel.Vulnerabilities), repIntel.Vulnerabilities)
	}

	// Case 4: EOL macOS detection (via EOLTrains, TrainLifecycles, SupportedTrains, and built-in fallback)
	repEOL12 := MatchMacOS(MacOSHostInventory{ProductVersion: "12.7.6", BuildVersion: "21H1320", Now: now}, db)
	if !repEOL12.EOLDetected || repEOL12.Status != domain.ControlFail {
		t.Fatalf("expected EOL detection for macOS 12: %+v", repEOL12)
	}
	repEOL13 := MatchMacOS(MacOSHostInventory{ProductVersion: "13.7.2", BuildVersion: "22H313", Now: now}, db)
	if !repEOL13.EOLDetected || repEOL13.Status != domain.ControlFail {
		t.Fatalf("expected EOL detection for macOS 13 via TrainLifecycles: %+v", repEOL13)
	}
	repEOL11 := MatchMacOS(MacOSHostInventory{ProductVersion: "11.7.10", BuildVersion: "20G1427", Now: now}, db)
	if !repEOL11.EOLDetected || repEOL11.Status != domain.ControlFail {
		t.Fatalf("expected EOL detection for macOS 11 via SupportedTrains: %+v", repEOL11)
	}
	// Built-in default EOL fallback (no SupportedTrains / EOLTrains configured in DB)
	simpleDB := AppleAdvisoryDB{
		Source:    "apple-security-releases",
		UpdatedAt: now.Add(-1 * time.Hour),
		Advisories: []AppleAdvisory{
			{ID: "CVE-2024-54529", Product: "macOS", Train: "15", FixedVersion: "15.2", FixedBuild: "24C101", Severity: "high"},
		},
	}
	repDefaultEOL := MatchMacOS(MacOSHostInventory{ProductVersion: "12.7.6", BuildVersion: "21H1320", Now: now}, simpleDB)
	if !repDefaultEOL.EOLDetected || repDefaultEOL.Status != domain.ControlFail {
		t.Fatalf("expected built-in EOL detection for macOS 12: %+v", repDefaultEOL)
	}
}

func TestMacOSMatchConservativeDegradation(t *testing.T) {
	now := time.Date(2025, 1, 15, 12, 0, 0, 0, time.UTC)
	db := AppleAdvisoryDB{
		Source:    "apple-security-releases",
		UpdatedAt: now.Add(-1 * time.Hour),
		Advisories: []AppleAdvisory{
			{ID: "CVE-2024-54529", Product: "macOS", Train: "15", FixedVersion: "15.2", FixedBuild: "24C101", Severity: "high"},
			{ID: "CVE-2024-54560", Product: "macOS", Train: "15", FixedBuild: "24C101", Severity: "medium"},
			{ID: "CVE-2024-54561", Product: "macOS", Train: "15", FixedVersion: "15.2", FixedRSR: "15.2 (a)", Severity: "high"},
			{ID: "CVE-2024-54562", Product: "macOS", Train: "15", Severity: "low"}, // unpatched
			{ID: "CVE-2024-54563", Product: "Homebrew", Package: "curl", FixedVersion: "8.11.0", Severity: "medium"},
			{ID: "CVE-2024-54564", Product: "AppBundle", Package: "Slack", FixedVersion: "4.41.0", Severity: "low"},
		},
	}

	// 1. Missing build on same version 15.2 -> inconclusive + conservative exposure_unknown findings!
	repNoBuild := MatchMacOS(MacOSHostInventory{
		ProductVersion: "15.2",
		HomebrewPackages: []domain.Package{
			{Name: "curl", Version: "unknown", Manager: "homebrew"},
		},
		AppBundles: []AppleAppBundle{
			{Name: "Slack", Version: ""},
		},
		Now: now,
	}, db)
	if !repNoBuild.Inconclusive || repNoBuild.Confidence != "low" || repNoBuild.Status == domain.ControlPass {
		t.Fatalf("missing build must never PASS: %+v", repNoBuild)
	}
	if len(repNoBuild.Vulnerabilities) != 4 {
		t.Fatalf("expected 4 conservative findings (2 missing-build + 1 missing-RSR + 1 unpatched), got %d: %+v", len(repNoBuild.Vulnerabilities), repNoBuild.Vulnerabilities)
	}

	// 2. Invalid build string while version parses -> inconclusive
	repBadBuild := MatchMacOS(MacOSHostInventory{
		ProductVersion: "15.3",
		BuildVersion:   "NOT-A-BUILD",
		Now:            now,
	}, AppleAdvisoryDB{
		Source:    "apple-security-releases",
		UpdatedAt: now.Add(-1 * time.Hour),
		Advisories: []AppleAdvisory{
			{ID: "CVE-2024-54529", Product: "macOS", Train: "15", FixedVersion: "15.2", Severity: "high"},
		},
	})
	if !repBadBuild.Inconclusive || repBadBuild.Status != domain.ControlUnknown {
		t.Fatalf("invalid build must degrade to UNKNOWN: %+v", repBadBuild)
	}

	// 3. Missing & unparseable ProductVersion -> UNKNOWN
	repMissing := MatchMacOS(MacOSHostInventory{Now: now}, db)
	if repMissing.Status != domain.ControlUnknown || !repMissing.Inconclusive {
		t.Fatalf("missing ProductVersion must yield UNKNOWN: %+v", repMissing)
	}
	repBadVer := MatchMacOS(MacOSHostInventory{ProductVersion: "Sequoia", Now: now}, db)
	if repBadVer.Status != domain.ControlUnknown || !repBadVer.Inconclusive {
		t.Fatalf("unparseable ProductVersion must yield UNKNOWN: %+v", repBadVer)
	}

	// 4. Empty DB, stale DB, future DB, partial DB
	repEmptyDB := MatchMacOS(MacOSHostInventory{ProductVersion: "15.3", BuildVersion: "24D60", Now: now}, AppleAdvisoryDB{})
	if repEmptyDB.Status != domain.ControlUnknown || repEmptyDB.DBStatus.Available {
		t.Fatalf("empty DB must yield UNKNOWN: %+v", repEmptyDB)
	}

	cleanDB := AppleAdvisoryDB{
		Source:    "apple-security-releases",
		UpdatedAt: now.Add(-30 * 24 * time.Hour),
		Advisories: []AppleAdvisory{
			{ID: "CVE-2024-54529", Product: "macOS", Train: "15", FixedVersion: "15.2", Severity: "high"},
		},
	}
	repStale := MatchMacOS(MacOSHostInventory{ProductVersion: "15.3", BuildVersion: "24D60", Now: now}, cleanDB)
	if !repStale.DBStatus.Stale || repStale.Status != domain.ControlUnknown {
		t.Fatalf("stale DB must yield UNKNOWN: %+v", repStale)
	}

	futureDB := cleanDB
	futureDB.UpdatedAt = now.Add(2 * time.Hour)
	repFuture := MatchMacOS(MacOSHostInventory{ProductVersion: "15.3", BuildVersion: "24D60", Now: now}, futureDB)
	if !repFuture.DBStatus.FutureTimestamp || repFuture.Status != domain.ControlUnknown {
		t.Fatalf("future DB must yield UNKNOWN: %+v", repFuture)
	}

	partialDB := cleanDB
	partialDB.UpdatedAt = now.Add(-1 * time.Hour)
	partialDB.InvalidRecords = 2
	repPartial := MatchMacOS(MacOSHostInventory{ProductVersion: "15.3", BuildVersion: "24D60", Now: now}, partialDB)
	if !repPartial.DBStatus.Partial || repPartial.Status != domain.ControlUnknown {
		t.Fatalf("partial DB must yield UNKNOWN: %+v", repPartial)
	}
}

func TestAppleEdgeCasesAndCoverage(t *testing.T) {
	// Direct RSR token without parens, empty parens error, custom arch, equal without build
	vPlain, err := ParseMacOSVersion("15.2", "", "a", "ppc64")
	if err != nil || vPlain.RapidSecurityResponse != "a" || vPlain.Arch != "ppc64" {
		t.Fatalf("unexpected vPlain: %+v err=%v", vPlain, err)
	}
	if CompareMacOSVersion(vPlain, vPlain) != 0 {
		t.Fatal("expected equal MacOSVersion without build")
	}
	if _, err := ParseMacOSVersion("15.2 ()", "", "", ""); err == nil {
		t.Fatal("expected error for empty RSR parens")
	}
	if _, err := ParseMacOSVersion("999999999999999999999999.1", "", "", ""); err == nil {
		t.Fatal("expected overflow error")
	}

	// Homebrew edge cases: non-numeric underscore suffix, alpha-only segments
	if got := CompareHomebrewVersion("1.2_beta", "1.2_beta"); got != 0 {
		t.Fatalf("expected 0, got %d", got)
	}
	if got := CompareHomebrewVersion("1.a", "1.2"); got != -1 {
		t.Fatalf("CompareHomebrewVersion(1.a, 1.2) = %d, want -1", got)
	}
	if got := CompareHomebrewVersion("1.2", "1.a"); got != 1 {
		t.Fatalf("CompareHomebrewVersion(1.2, 1.a) = %d, want 1", got)
	}

	// normalizeTrainList with empty/dotted entries
	trains := normalizeTrainList([]string{"", "14.5", "15.x", "15"})
	if len(trains) != 2 || trains[0] != "14" || trains[1] != "15" {
		t.Fatalf("unexpected trains: %v", trains)
	}

	// IntroducedVersion filtering, build-only fixes, non-CVE HT ID, unfixed remediations,
	// arch mismatch on Homebrew/AppBundle, AppBundle fallback to BundleID, dedup, TrainLifecycle active/nameless
	now := time.Now().UTC()
	db := AppleAdvisoryDB{
		Source:    "apple-security-releases",
		UpdatedAt: now.Add(-10 * time.Minute),
		TrainLifecycles: []AppleTrainLifecycle{
			{Train: "15", Name: "macOS Sequoia", EOL: false, EOLDate: now.Add(365 * 24 * time.Hour)},
			{Train: "11", EOL: true},
		},
		Advisories: []AppleAdvisory{
			{ID: "HT214199", Product: "macOS", Train: "15", IntroducedVersion: "15.3", FixedVersion: "15.4", Severity: "high"},
			{ID: "HT214200", Product: "macOS", Train: "15", FixedBuild: "24C101", Severity: "high"},
			{ID: "HT214201", Product: "RapidSecurityResponse", Train: "15", FixedVersion: "15.9", Severity: "critical", Exploited: true},
			{ID: "HT214202", Product: "Safari", IntroducedVersion: "18.5", FixedVersion: "18.6", Severity: "high"},
			{ID: "HT214203", Product: "Xcode", IntroducedVersion: "16.5", FixedVersion: "16.6", Severity: "medium"},
			{ID: "HT214204", Product: "Homebrew", Package: "curl", Arch: "amd64", FixedVersion: "8.11.0", Severity: "high"},
			{ID: "HT214205", Product: "Homebrew", Package: "curl", IntroducedVersion: "9.0.0", FixedVersion: "9.1.0", Severity: "low"},
			{ID: "HT214206", Product: "Homebrew", Package: "curl", Severity: "critical", KEV: true}, // unfixed homebrew
			{ID: "HT214206", Product: "Homebrew", Package: "curl", Severity: "critical", KEV: true}, // duplicate dedup
			{ID: "HT214207", Product: "AppBundle", Package: "com.example.tool", Arch: "amd64", FixedVersion: "2.0.0", Severity: "high"},
			{ID: "HT214208", Product: "AppBundle", Package: "com.example.tool", IntroducedVersion: "2.0.0", FixedVersion: "2.1.0", Severity: "low"},
			{ID: "HT214209", Product: "AppBundle", Package: "com.example.tool", Severity: "medium"}, // unfixed appbundle without Name
			{ID: "", Product: "invalid", Severity: "low"},                                           // skipped invalid
		},
	}

	// Host on 15.2 build 24C99 arm64 (default zero Now exercises time.Now fallback)
	rep := MatchMacOS(MacOSHostInventory{
		ProductVersion: "15.2",
		BuildVersion:   "24C99",
		Arch:           "arm64",
		SafariVersion:  "18.2",
		XcodeVersion:   "16.2",
		HomebrewPackages: []domain.Package{
			{Name: "curl", Version: "8.10.0", Arch: "arm64", Manager: "homebrew"},
		},
		AppBundles: []AppleAppBundle{
			{BundleID: "com.example.tool", Version: "1.0.0", Arch: "arm64"},
		},
	}, db)
	if rep.EOLDetected {
		t.Fatalf("macOS 15 with future EOLDate must not be EOL")
	}
	// Expected matches: HT214200 (build 24C99 < 24C101), HT214201 (RSR 15.2 < 15.9), HT214206 (unfixed curl, deduped), HT214209 (unfixed appbundle)
	if len(rep.Vulnerabilities) != 4 {
		t.Fatalf("expected 4 vulns, got %d: %+v", len(rep.Vulnerabilities), rep.Vulnerabilities)
	}

	// Host on 15.2 build 24C101 resolves build-only HT214200
	repPatchedBuild := MatchMacOS(MacOSHostInventory{
		ProductVersion: "15.2",
		BuildVersion:   "24C101",
		Arch:           "arm64",
		Now:            now,
	}, AppleAdvisoryDB{
		Source:    "apple-security-releases",
		UpdatedAt: now.Add(-1 * time.Minute),
		Advisories: []AppleAdvisory{
			{ID: "HT214200", Product: "macOS", Train: "15", FixedBuild: "24C101", Severity: "high"},
		},
	})
	if repPatchedBuild.Status != domain.ControlPass || len(repPatchedBuild.Vulnerabilities) != 0 {
		t.Fatalf("expected build-only advisory patched at 24C101, got %+v", repPatchedBuild)
	}

	// Nameless EOL TrainLifecycle entry
	repNamelessEOL := MatchMacOS(MacOSHostInventory{ProductVersion: "11.7.10", BuildVersion: "20G1427", Now: now}, db)
	if !repNamelessEOL.EOLDetected {
		t.Fatalf("expected EOL for train 11")
	}

	// Entry cap enforcement on ParseAppleAdvisories (both advisories and releases)
	var b bytes.Buffer
	b.WriteString(`{"advisories":[`)
	for i := 0; i < MaxAppleAdvisoryEntries+1; i++ {
		if i > 0 {
			b.WriteByte(',')
		}
		b.WriteString(`{"id":"A","product":"macOS"}`)
	}
	b.WriteString(`]}`)
	if _, err := ParseAppleAdvisories(b.Bytes()); err == nil {
		t.Fatal("expected entry cap error for advisories")
	}

	var rb bytes.Buffer
	rb.WriteString(`{"releases":[{"product":"macOS","version":"15.2","cves":[`)
	for i := 0; i < MaxAppleAdvisoryEntries+1; i++ {
		if i > 0 {
			rb.WriteByte(',')
		}
		rb.WriteString(`{"id":"CVE-2024-1"}`)
	}
	rb.WriteString(`]}]}`)
	if _, err := ParseAppleAdvisories(rb.Bytes()); err == nil {
		t.Fatal("expected entry cap error for releases")
	}
}
