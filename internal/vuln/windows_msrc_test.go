package vuln

import (
	"bytes"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/jasonachkar/lasa/internal/domain"
)

func TestWindowsBuildParseAndCompare(t *testing.T) {
	b1, err := ParseWindowsBuild("10.0.22631.999")
	if err != nil {
		t.Fatalf("ParseWindowsBuild failed: %v", err)
	}
	b2, err := ParseWindowsBuild("v10.0.22631.4602")
	if err != nil {
		t.Fatalf("ParseWindowsBuild failed: %v", err)
	}
	if !b1.HasUBR || b1.Major != 10 || b1.Minor != 0 || b1.Build != 22631 || b1.UBR != 999 {
		t.Fatalf("unexpected parsed build: %+v", b1)
	}
	if b1.String() != "10.0.22631.999" {
		t.Fatalf("unexpected String(): %q", b1.String())
	}
	if !b1.SameBranch(b2) {
		t.Fatalf("expected same servicing branch")
	}
	// Exact numeric comparison: 999 < 4602 (lexicographically "999" > "4602")
	if got := CompareWindowsBuild(b1, b2); got != -1 {
		t.Fatalf("CompareWindowsBuild(999, 4602) = %d, want -1", got)
	}
	if got := CompareWindowsBuild(b2, b1); got != 1 {
		t.Fatalf("CompareWindowsBuild(4602, 999) = %d, want 1", got)
	}
	if got := CompareWindowsBuild(b2, b2); got != 0 {
		t.Fatalf("CompareWindowsBuild(eq) = %d, want 0", got)
	}

	b3, err := ParseWindowsBuild("10.0.20348")
	if err != nil {
		t.Fatalf("ParseWindowsBuild 3-part failed: %v", err)
	}
	if b3.HasUBR || b3.String() != "10.0.20348" {
		t.Fatalf("unexpected 3-part build: %+v (%q)", b3, b3.String())
	}
	if b3.SameBranch(b1) {
		t.Fatalf("build 20348 must not match branch 22631")
	}

	// Verify Major/Minor/Build ordering
	bWin11, _ := ParseWindowsBuild("11.0.26100.1")
	if CompareWindowsBuild(b1, bWin11) != -1 || CompareWindowsBuild(bWin11, b1) != 1 {
		t.Fatalf("major version comparison failed")
	}
	bMinor, _ := ParseWindowsBuild("10.1.22631.1")
	if CompareWindowsBuild(b1, bMinor) != -1 {
		t.Fatalf("minor version comparison failed")
	}

	// Error cases
	for _, bad := range []string{"", "10.0", "10.0.22631.1.2", "10.0..1", "10.0.22631.abc", "10.0.99999999999999999999999999.1"} {
		if _, err := ParseWindowsBuild(bad); err == nil {
			t.Errorf("expected error for malformed build %q", bad)
		}
	}
}

func TestWindowsVersionCompare(t *testing.T) {
	cases := []struct {
		a, b string
		want int
	}{
		{"16.0.18227.20162", "16.0.18227.20162", 0},
		{"16.0.9999.20000", "16.0.18227.20162", -1},
		{"8.0.11", "8.0.2", 1},
		{"131.0.2903.86", "131.0.2903.100", -1},
		{"9.5.0.0p2", "9.5.0.0p10", -1},
		{"9.5.0.0", "9.5.0.0p1", -1},
		{"9.5.0.0p1", "9.5.0.0", 1},
		{"8.0.0-preview1", "8.0.0", -1},
		{"8.0.0", "8.0.0-preview1", 1},
		{"8.0.0-alpha1", "8.0.0-beta1", -1},
		{"8.0.0-beta1", "8.0.0-alpha1", 1},
		{"v1.2", "1.2.0", 0},
		{"1.2.a", "1.2.b", -1},
	}
	for _, tc := range cases {
		if got := CompareWindowsVersion(tc.a, tc.b); got != tc.want {
			t.Errorf("CompareWindowsVersion(%q, %q) = %d, want %d", tc.a, tc.b, got, tc.want)
		}
	}
}

func TestWindowsKBGraphDirectSupersedenceAndCycles(t *testing.T) {
	if got := NormalizeKB("kb5044285"); got != "KB5044285" {
		t.Fatalf("NormalizeKB = %q", got)
	}
	if got := NormalizeKB("5044285"); got != "KB5044285" {
		t.Fatalf("NormalizeKB digits = %q", got)
	}
	for _, bad := range []string{"", "KB", "KB123ABC", "MS24-001"} {
		if got := NormalizeKB(bad); got != "" {
			t.Fatalf("NormalizeKB(%q) = %q, want empty", bad, got)
		}
	}

	g := NewWindowsKBGraph(map[string][]string{
		"KB5046633": {"KB5045594", "KB5045594", "KB5046633", "invalid"},
		"KB5045594": {"KB5044285"},
		"KB5044285": {"KB5043076"},
		// Cycle between KB9000001 and KB9000002
		"KB9000001": {"KB9000002"},
		"KB9000002": {"KB9000001"},
		"invalid":   {"KB5044285"},
	})

	// Direct match
	ok, via, chain := g.Resolves([]string{"kb5044285", "KB5044285", "bad"}, "KB5044285")
	if !ok || via != "KB5044285" || len(chain) != 1 {
		t.Fatalf("direct match failed: ok=%v via=%q chain=%v", ok, via, chain)
	}

	// Multi-hop supersedence: KB5046633 -> KB5045594 -> KB5044285 -> KB5043076
	ok, via, chain = g.Resolves([]string{"KB5046633"}, "KB5043076")
	if !ok || via != "KB5046633" || strings.Join(chain, "->") != "KB5046633->KB5045594->KB5044285->KB5043076" {
		t.Fatalf("multi-hop match failed: ok=%v via=%q chain=%v", ok, via, chain)
	}

	// Cycle-safe termination when target is unreachable
	ok, _, _ = g.Resolves([]string{"KB9000001"}, "KB9999999")
	if ok {
		t.Fatalf("cycle graph must not falsely resolve unreachable KB")
	}

	// Empty/nil graph cases
	var nilGraph *WindowsKBGraph
	if ok, _, _ := nilGraph.Resolves([]string{"KB5046633"}, "KB5044285"); ok {
		t.Fatalf("nil graph should not resolve non-direct KB")
	}
	if ok, _, _ := g.Resolves(nil, "KB5044285"); ok {
		t.Fatalf("empty installedKBs must return false")
	}

	// Depth cap safety check (> MaxKBSupersedenceDepth)
	deep := map[string][]string{}
	for i := 0; i < MaxKBSupersedenceDepth+5; i++ {
		deep[fmt.Sprintf("KB%d", 1000+i)] = []string{fmt.Sprintf("KB%d", 1001+i)}
	}
	deepGraph := NewWindowsKBGraph(deep)
	if ok, _, _ := deepGraph.Resolves([]string{"KB1000"}, fmt.Sprintf("KB%d", 1000+MaxKBSupersedenceDepth+5)); ok {
		t.Fatalf("expected depth limit to stop traversal beyond MaxKBSupersedenceDepth")
	}
}

func TestMSRCParseCSAFAndNormalizedAndRejections(t *testing.T) {
	// 1. Rejection cases
	if _, err := ParseMSRCAdvisories(nil); err == nil {
		t.Fatal("expected error for empty payload")
	}
	oversized := bytes.Repeat([]byte(" "), MaxMSRCAdvisoryBytes+1)
	if _, err := ParseMSRCAdvisories(oversized); err == nil {
		t.Fatal("expected error for oversized payload")
	}
	if _, err := ParseMSRCAdvisories([]byte("{invalid-json")); err == nil {
		t.Fatal("expected error for invalid JSON")
	}
	if _, err := ParseMSRCAdvisories([]byte(`{}`)); err == nil {
		t.Fatal("expected error for empty object")
	}
	if _, err := ParseMSRCAdvisories([]byte(`{"document":{"tracking":{"id":""}},"vulnerabilities":[]}`)); err == nil {
		t.Fatal("expected error for missing CSAF tracking id")
	}

	// 2. CSAF 2.0 MSRC document
	csafJSON := `{
		"document": {
			"title": "Microsoft November 2024 Security Updates",
			"tracking": {
				"id": "MSRC-2024-Nov",
				"current_release_date": "2024-11-12T18:00:00Z"
			},
			"aggregate_severity": {"text": "Important"}
		},
		"product_tree": {
			"branches": [{
				"category": "vendor",
				"name": "Microsoft",
				"branches": [
					{"category": "product_name", "product": {"product_id": "WIN11-23H2-X64", "name": "Windows 11 Version 23H2 for x64-based Systems"}},
					{"category": "product_name", "product": {"product_id": "M365-CUR-ARM64", "name": "Microsoft 365 Apps Current Channel ARM64"}},
					{"category": "product_name", "product": {"product_id": "DOTNET-X86", "name": ".NET 8.0 x86"}},
					{"category": "product_name", "product": {"product_id": "EDGE-X64", "name": "Microsoft Edge x64"}},
					{"category": "product_name", "product": {"product_id": "SSH-X64", "name": "OpenSSH for Windows x64"}},
					{"category": "product_name", "product": {"product_id": "M365-SA", "name": "Microsoft Office Semi-Annual Enterprise"}},
					{"category": "product_name", "product": {"product_id": "M365-ME", "name": "Microsoft Office Monthly Enterprise"}}
				]
			}],
			"full_product_names": [
				{"product_id": "SRV2022-X64", "name": "Windows Server 2022 for x64-based Systems"}
			]
		},
		"vulnerabilities": [
			{"cve": ""},
			{
				"cve": "CVE-2024-43451",
				"title": "NTLM Hash Disclosure Spoofing Vulnerability",
				"scores": [{"cvss_v3": {"baseScore": 8.8, "baseSeverity": "HIGH"}}],
				"threats": [
					{"category": "exploit_status", "details": "Publicly Disclosed:Yes;Exploited:Yes"},
					{"category": "impact", "details": "Critical"}
				],
				"remediations": [
					{"category": "workaround", "details": "Disable NTLM"},
					{
						"category": "vendor_fix",
						"details": "Install KB5046633",
						"url": "https://catalog.update.microsoft.com/v7/site/Search.aspx?q=KB5046633",
						"fixed_build": "10.0.22631.4460",
						"supersedes": ["KB5044285"],
						"product_ids": ["WIN11-23H2-X64"]
					},
					{
						"category": "vendor_fix",
						"url": "https://support.microsoft.com/help/KB5046616",
						"fixed_build": "10.0.20348.2849",
						"product_ids": ["SRV2022-X64"]
					},
					{
						"category": "vendor_fix",
						"details": "Invalid build test",
						"fixed_build": "bad-build",
						"product_ids": ["WIN11-23H2-X64"]
					}
				]
			},
			{
				"cve": "CVE-2024-49019",
				"title": "Multi-product update",
				"threats": [{"category": "impact", "description": "Critical"}],
				"remediations": [{
					"category": "vendor_fix",
					"fixed_version": "16.0.18227.20162",
					"product_ids": ["M365-CUR-ARM64", "DOTNET-X86", "EDGE-X64", "SSH-X64", "M365-SA", "M365-ME"]
				}]
			}
		]
	}`
	db, err := ParseMSRCAdvisories([]byte(csafJSON))
	if err != nil {
		t.Fatalf("ParseMSRCAdvisories CSAF failed: %v", err)
	}
	if db.InvalidRecords != 2 {
		t.Fatalf("expected 2 invalid records (empty CVE + bad fixed_build), got %d", db.InvalidRecords)
	}
	if len(db.Advisories) != 8 {
		t.Fatalf("expected 8 parsed CSAF advisories, got %d", len(db.Advisories))
	}
	if !db.Advisories[0].Exploited || db.Advisories[0].TargetBuild != 22631 || db.Advisories[0].FixedUBR != 4460 {
		t.Fatalf("unexpected first CSAF advisory: %+v", db.Advisories[0])
	}
	if len(db.KBSupersedence["KB5046633"]) != 1 || db.KBSupersedence["KB5046633"][0] != "KB5044285" {
		t.Fatalf("expected KB supersedence from CSAF remediation, got %+v", db.KBSupersedence)
	}

	// 3. Normalized JSON with per-advisory supersedes & invalid record
	normJSON := `{
		"updated_at": "2024-11-12T18:00:00Z",
		"kb_supersedence": {"KB5046633": ["KB5044285"]},
		"advisories": [
			{"id": "", "cve": ""},
			{
				"id": "CVE-2024-11111",
				"product": "windows",
				"fixed_build": "10.0.22631.4602",
				"fixed_kbs": ["kb5044285", "KB5044285", "bad"],
				"supersedes": {"KB5044285": ["KB5043076"]},
				"severity": "Critical",
				"kev": true
			}
		]
	}`
	ndb, err := ParseMSRCAdvisories([]byte(normJSON))
	if err != nil {
		t.Fatalf("ParseMSRCAdvisories normalized failed: %v", err)
	}
	if ndb.InvalidRecords != 1 || len(ndb.Advisories) != 1 {
		t.Fatalf("unexpected normalized DB counts: invalid=%d adv=%d", ndb.InvalidRecords, len(ndb.Advisories))
	}
}

func TestWindowsMatchBuildUBRBranchKBAndPendingReboot(t *testing.T) {
	now := time.Date(2024, 11, 15, 12, 0, 0, 0, time.UTC)
	db := WindowsAdvisoryDB{
		SchemaVersion: WindowsMSRCSchemaVersion,
		Source:        "msrc-csaf",
		UpdatedAt:     now.Add(-2 * time.Hour),
		KBSupersedence: map[string][]string{
			"KB5046633": {"KB5045594"},
			"KB5045594": {"KB5044285"},
		},
		Advisories: []WindowsAdvisory{
			{
				ID:         "CVE-2024-43451",
				Product:    "windows",
				FixedBuild: "10.0.22631.4602",
				FixedKBs:   []string{"KB5044285"},
				Severity:   "high",
				Exploited:  true,
				Summary:    "NTLM spoofing on 23H2",
				Edition:    "Enterprise",
				Arch:       "amd64",
				Channel:    "23H2",
				References: []string{"https://msrc.microsoft.com/update-guide/vulnerability/CVE-2024-43451"},
			},
			{
				ID:         "CVE-2024-99999",
				Product:    "windows",
				FixedBuild: "10.0.19045.5131",
				FixedKBs:   []string{"KB5046613"},
				Severity:   "critical",
				Summary:    "Windows 10 22H2 branch only",
			},
			{
				ID:         "CVE-2024-88888",
				Product:    "windows",
				FixedBuild: "10.0.22631.4602",
				Severity:   "medium",
				Withdrawn:  true,
			},
			{
				ID:          "CVE-2024-77777",
				Product:     "windows",
				TargetMajor: 10,
				TargetMinor: 0,
				TargetBuild: 22631,
				FixedKBs:    []string{"KB5049999"},
				Severity:    "medium",
				Summary:     "KB-only advisory without FixedUBR",
			},
		},
	}

	// Case 1: Vulnerable on Build 22631.4460 (< 4602), Build 19045 advisory MUST NOT match!
	rep := MatchWindows(WindowsHostInventory{
		OSVersion: "10.0.22631.4460",
		Edition:   "Enterprise",
		Arch:      "x64",
		Channel:   "23H2",
		Now:       now,
	}, db)
	if rep.Status != domain.ControlFail || rep.Inconclusive || rep.Confidence != "high" {
		t.Fatalf("unexpected report status: %+v", rep)
	}
	if len(rep.Vulnerabilities) != 2 {
		t.Fatalf("expected 2 vulns on build 22631 (not 19045), got %d: %+v", len(rep.Vulnerabilities), rep.Vulnerabilities)
	}
	// Exploited CVE-2024-43451 must be prioritized first
	if rep.Vulnerabilities[0].ID != "CVE-2024-43451" || !rep.Vulnerabilities[0].KnownExploited || rep.ExploitedCount != 1 {
		t.Fatalf("expected exploited CVE first: %+v", rep.Vulnerabilities[0])
	}
	// Verify Snapshot compatibility via JSON roundtrip
	snap := domain.Snapshot{Vulnerabilities: rep.Vulnerabilities}
	if _, err := json.Marshal(snap); err != nil {
		t.Fatalf("Snapshot marshal failed: %v", err)
	}

	// Case 2: Multi-hop KB supersedence resolves CVE-2024-43451 cleanly when reboot completed
	repSup := MatchWindows(WindowsHostInventory{
		OSVersion:    "10.0.22631.4460",
		Edition:      "Enterprise",
		Arch:         "amd64",
		Channel:      "23H2",
		InstalledKBs: []string{"KB5046633", "KB5049999"},
		Now:          now,
	}, db)
	if repSup.Status != domain.ControlPass || len(repSup.Vulnerabilities) != 0 {
		t.Fatalf("expected PASS via KB supersedence, got status=%s vulns=%+v", repSup.Status, repSup.Vulnerabilities)
	}
	if chain := repSup.ResolvedByKB["CVE-2024-43451"]; chain != "KB5046633->KB5045594->KB5044285" {
		t.Fatalf("unexpected supersedence chain %q", chain)
	}

	// Case 3: PendingReboot = true MUST keep KB-fixed advisory flagged as pending_reboot_not_yet_active!
	repPend := MatchWindows(WindowsHostInventory{
		OSVersion:     "10.0.22631.4460",
		Edition:       "Enterprise",
		Arch:          "amd64",
		Channel:       "23H2",
		InstalledKBs:  []string{"KB5046633"},
		PendingReboot: true,
		Now:           now,
	}, db)
	if repPend.Status != domain.ControlFail || repPend.PendingRebootCount != 1 {
		t.Fatalf("expected pending reboot finding, got status=%s pending=%d", repPend.Status, repPend.PendingRebootCount)
	}
	if repPend.Vulnerabilities[0].RuntimeState != WindowsRuntimePendingReboot || !repPend.Vulnerabilities[0].RestartRequired {
		t.Fatalf("expected pending_reboot_not_yet_active and RestartRequired=true, got %+v", repPend.Vulnerabilities[0])
	}

	// Case 4: Patched by UBR >= FixedUBR (clean when not pending reboot; pending when PendingReboot=true)
	repUBR := MatchWindows(WindowsHostInventory{
		OSVersion:    "10.0.22631.4602",
		Edition:      "Enterprise",
		Arch:         "amd64",
		Channel:      "23H2",
		InstalledKBs: []string{"KB5049999"},
		Now:          now,
	}, db)
	if repUBR.Status != domain.ControlPass || len(repUBR.Vulnerabilities) != 0 {
		t.Fatalf("expected PASS at exact FixedUBR, got %+v", repUBR)
	}
	repUBRPend := MatchWindows(WindowsHostInventory{
		OSVersion:     "10.0.22631.4602",
		Edition:       "Enterprise",
		Arch:          "amd64",
		Channel:       "23H2",
		InstalledKBs:  []string{"KB5049999"},
		PendingReboot: true,
		Now:           now,
	}, db)
	if repUBRPend.Status != domain.ControlFail || repUBRPend.PendingRebootCount != 2 {
		t.Fatalf("expected pending reboot to block silent resolution even at FixedUBR: %+v", repUBRPend)
	}

	// Case 5: Edition/Arch/Channel/Major/Minor mismatch skips advisory
	repOther := MatchWindows(WindowsHostInventory{
		OSVersion: "10.0.22631.4460",
		Edition:   "Home",
		Arch:      "arm64",
		Channel:   "22H2",
		Now:       now,
	}, db)
	if len(repOther.Vulnerabilities) != 1 || repOther.Vulnerabilities[0].ID != "CVE-2024-77777" {
		t.Fatalf("expected edition/arch/channel-scoped advisory skipped, got %+v", repOther.Vulnerabilities)
	}
}

func TestWindowsMatchOfficeRuntimesAndDegradation(t *testing.T) {
	now := time.Date(2024, 11, 15, 12, 0, 0, 0, time.UTC)
	db := WindowsAdvisoryDB{
		Source:    "msrc-csaf",
		UpdatedAt: now.Add(-1 * time.Hour),
		Advisories: []WindowsAdvisory{
			{
				ID:           "CVE-2024-38021",
				Product:      "office",
				Channel:      "Current",
				FixedVersion: "16.0.18129.20158",
				Severity:     "critical",
				Summary:      "Microsoft 365 Apps Current Channel RCE",
			},
			{
				ID:           "CVE-2024-38022",
				Product:      "office",
				Channel:      "Semi-Annual Enterprise",
				FixedVersion: "16.0.17328.20612",
				Severity:     "high",
			},
			{
				ID:                "CVE-2024-43485",
				Product:           "dotnet",
				IntroducedVersion: "8.0.0",
				FixedVersion:      "8.0.10",
				Severity:          "high",
			},
			{
				ID:           "CVE-2024-9602",
				Product:      "edge",
				FixedVersion: "130.0.2849.56",
				Severity:     "medium",
			},
			{
				ID:           "CVE-2024-6387",
				Product:      "openssh-win",
				FixedVersion: "9.8.0.0",
				FixedKBs:     []string{"KB5040001"},
				Severity:     "critical",
				KEV:          true,
			},
			{
				ID:       "CVE-2024-00001",
				Product:  "edge",
				Arch:     "arm64",
				Severity: "low", // No fixed version
			},
		},
	}

	// Office Current Channel vulnerable, Semi-Annual advisory must NOT match Current Channel!
	rep := MatchWindows(WindowsHostInventory{
		OSVersion:        "10.0.22631.4602",
		Arch:             "amd64",
		PendingRebootKBs: []string{"KB5040001"},
		Products: []WindowsProductInventory{
			{Product: "office", Name: "Microsoft 365 Apps", Version: "16.0.17928.20114", Channel: "Current", Arch: "amd64"},
			{Product: "dotnet", Name: ".NET 8.0", Version: "8.0.8", Arch: "amd64"},
			{Product: "edge", Name: "Microsoft Edge", Version: "130.0.2849.56", Arch: "amd64"}, // patched
			{Product: "openssh-win", Name: "OpenSSH for Windows", Version: "9.5.0.0", Arch: "amd64"},
		},
		Now: now,
	}, db)
	if rep.Status != domain.ControlFail {
		t.Fatalf("expected FAIL, got %s", rep.Status)
	}
	if len(rep.Vulnerabilities) != 3 {
		t.Fatalf("expected 3 vulns (office Current, dotnet 8.0.8, openssh pending reboot), got %d: %+v", len(rep.Vulnerabilities), rep.Vulnerabilities)
	}
	if rep.Vulnerabilities[0].ID != "CVE-2024-6387" || rep.Vulnerabilities[0].RuntimeState != WindowsRuntimePendingReboot {
		t.Fatalf("expected exploited OpenSSH pending reboot first: %+v", rep.Vulnerabilities[0])
	}

	// Conservative degradation: missing UBR -> NEVER false PASS
	osOnlyDB := WindowsAdvisoryDB{
		Source:    "msrc-csaf",
		UpdatedAt: now.Add(-1 * time.Hour),
		Advisories: []WindowsAdvisory{
			{ID: "CVE-2024-50001", Product: "windows", FixedBuild: "10.0.22631.4602", Severity: "high"},
		},
	}
	repNoUBR := MatchWindows(WindowsHostInventory{
		OSVersion: "10.0.22631", // Missing UBR!
		Now:       now,
	}, osOnlyDB)
	if !repNoUBR.Inconclusive || repNoUBR.Confidence != "low" || repNoUBR.Status == domain.ControlPass {
		t.Fatalf("missing UBR must be inconclusive/low and never PASS: %+v", repNoUBR)
	}
	if len(repNoUBR.Vulnerabilities) != 1 || repNoUBR.Vulnerabilities[0].RuntimeState != RuntimeExposureUnknown {
		t.Fatalf("missing UBR on matching branch must emit conservative exposure_unknown finding: %+v", repNoUBR.Vulnerabilities)
	}

	// Unparseable & missing OSVersion -> ControlUnknown (never false PASS)
	repEmptyOS := MatchWindows(WindowsHostInventory{Now: now}, osOnlyDB)
	if repEmptyOS.Status != domain.ControlUnknown || !repEmptyOS.Inconclusive || repEmptyOS.Confidence != "low" {
		t.Fatalf("missing OSVersion must yield UNKNOWN: %+v", repEmptyOS)
	}
	repBadOS := MatchWindows(WindowsHostInventory{OSVersion: "Windows 11", Now: now}, osOnlyDB)
	if repBadOS.Status != domain.ControlUnknown || !repBadOS.Inconclusive {
		t.Fatalf("unparseable OSVersion must yield UNKNOWN: %+v", repBadOS)
	}

	// Empty DB, stale DB, future DB, partial DB
	repEmptyDB := MatchWindows(WindowsHostInventory{OSVersion: "10.0.22631.4602", Now: now}, WindowsAdvisoryDB{})
	if repEmptyDB.Status != domain.ControlUnknown || repEmptyDB.DBStatus.Available {
		t.Fatalf("empty DB must yield UNKNOWN: %+v", repEmptyDB)
	}

	staleDB := osOnlyDB
	staleDB.UpdatedAt = now.Add(-30 * 24 * time.Hour)
	repStale := MatchWindows(WindowsHostInventory{OSVersion: "10.0.22631.4602", Now: now}, staleDB)
	if repStale.Status != domain.ControlUnknown || !repStale.DBStatus.Stale || !repStale.Inconclusive {
		t.Fatalf("stale DB must never yield PASS: %+v", repStale)
	}

	futureDB := osOnlyDB
	futureDB.UpdatedAt = now.Add(2 * time.Hour)
	repFuture := MatchWindows(WindowsHostInventory{OSVersion: "10.0.22631.4602", Now: now}, futureDB)
	if !repFuture.DBStatus.FutureTimestamp || repFuture.Status != domain.ControlUnknown {
		t.Fatalf("future DB timestamp must be flagged inconclusive: %+v", repFuture)
	}

	partialDB := osOnlyDB
	partialDB.InvalidRecords = 3
	repPartial := MatchWindows(WindowsHostInventory{OSVersion: "10.0.22631.4602", Now: now}, partialDB)
	if !repPartial.DBStatus.Partial || repPartial.Status != domain.ControlUnknown {
		t.Fatalf("partial DB must degrade to UNKNOWN: %+v", repPartial)
	}

	// Missing product version degrades conservatively + unfixed arch-matched product triggers finding
	repProdMissing := MatchWindows(WindowsHostInventory{
		OSVersion: "10.0.22631.4602",
		Products: []WindowsProductInventory{
			{Product: "edge", Version: "unknown", Arch: "arm64"},
			{Product: "edge", Version: "130.0.2849.56", Arch: "arm64"},
			{Product: "dotnet", Version: "6.0.35"}, // below IntroducedVersion 8.0.0
			{Product: "openssh-win", Version: "9.5.0.0"},
		},
		InstalledKBs: []string{"KB5040001"},
		Now:          now,
	}, db)
	if !repProdMissing.Inconclusive || repProdMissing.ResolvedByKB["CVE-2024-6387"] != "KB5040001" {
		t.Fatalf("expected inconclusive from missing version and KB resolution for OpenSSH: %+v", repProdMissing)
	}
	if len(repProdMissing.Vulnerabilities) != 1 || repProdMissing.Vulnerabilities[0].ID != "CVE-2024-00001" {
		t.Fatalf("expected unfixed arm64 edge advisory match, got %+v", repProdMissing.Vulnerabilities)
	}
}

func TestWindowsEdgeCasesAndCoverage(t *testing.T) {
	// Version compare edge cases: alpha-only segment, identical tails
	if got := CompareWindowsVersion("1.a", "1.2"); got != -1 {
		t.Fatalf("CompareWindowsVersion(1.a, 1.2) = %d, want -1", got)
	}
	if got := CompareWindowsVersion("1.2", "1.a"); got != 1 {
		t.Fatalf("CompareWindowsVersion(1.2, 1.a) = %d, want 1", got)
	}
	if got := compareVersionTail("p1", "p1"); got != 0 {
		t.Fatalf("compareVersionTail equal = %d, want 0", got)
	}

	// Custom product / arch normalization and mergeKBSupersedence edge cases
	if got := normalizeWindowsProduct("custom-agent"); got != "custom-agent" {
		t.Fatalf("unexpected product %q", got)
	}
	if got := normalizeWindowsArch("ia64"); got != "ia64" {
		t.Fatalf("unexpected arch %q", got)
	}
	m := map[string][]string{"KB100": {"KB200"}}
	mergeKBSupersedence(m, "bad", []string{"KB200"})
	mergeKBSupersedence(m, "KB100", []string{"KB200", "KB100", "bad", "KB300"})
	if len(m["KB100"]) != 2 {
		t.Fatalf("unexpected merged supersedence: %+v", m)
	}

	// CSAF without product_ids, non-CVE ID, Major/Minor/Edition/Channel mismatches, dedup,
	// default zero Now, and sortCrossPlatformVulns tie-breaking
	csafNoPids := `{
		"document": {"tracking": {"id": "MSRC-2024-12", "current_release_date": "2024-12-10T00:00:00Z"}},
		"vulnerabilities": [{
			"cve": "MSRC-ADV-001",
			"title": "General Windows advisory",
			"remediations": [{"category": "vendor_fix", "fixed_build": "10.0.22631.4602"}]
		}]
	}`
	csafDB, err := ParseMSRCAdvisories([]byte(csafNoPids))
	if err != nil || len(csafDB.Advisories) != 1 || windowsPrimaryID(csafDB.Advisories[0]) != "MSRC-ADV-001" {
		t.Fatalf("CSAF without product_ids failed: %+v err=%v", csafDB, err)
	}

	now := time.Now().UTC()
	db := WindowsAdvisoryDB{
		Source:    "msrc-csaf",
		UpdatedAt: now.Add(-5 * time.Minute),
		Advisories: []WindowsAdvisory{
			{ID: "MSRC-1", Product: "windows", TargetMajor: 11, TargetMinor: 0, TargetBuild: 22631, FixedUBR: 4602, Severity: "high"},
			{ID: "MSRC-2", Product: "windows", TargetMajor: 10, TargetMinor: 1, TargetBuild: 22631, FixedUBR: 4602, Severity: "high"},
			{ID: "MSRC-3", Product: "windows", TargetMajor: 10, TargetMinor: 0, TargetBuild: 22631, Edition: "Server", FixedUBR: 4602, Severity: "high"},
			{ID: "MSRC-4", Product: "windows", TargetMajor: 10, TargetMinor: 0, TargetBuild: 22631, Channel: "LTSC", FixedUBR: 4602, Severity: "high"},
			{ID: "MSRC-5", Product: "windows", TargetMajor: 10, TargetMinor: 0, TargetBuild: 22631, FixedUBR: 4602, Severity: "high"},
			{ID: "MSRC-5", Product: "windows", TargetMajor: 10, TargetMinor: 0, TargetBuild: 22631, FixedUBR: 4602, Severity: "high"}, // dup
			{ID: "MSRC-6", Product: "windows", TargetMajor: 10, TargetMinor: 0, TargetBuild: 22631, FixedUBR: 4602, Severity: "high", FixedKBs: []string{"KB5040002"}},
			{ID: "", Product: "windows"}, // skipped invalid
		},
	}
	rep := MatchWindows(WindowsHostInventory{
		OSVersion:        "10.0.22631.4460",
		Edition:          "Enterprise",
		Channel:          "23H2",
		PendingRebootKBs: []string{"KB5040002"},
	}, db)
	// MSRC-6 (pending reboot -> higher ContextPriority) must sort before MSRC-5 (same severity)
	if len(rep.Vulnerabilities) != 2 || rep.Vulnerabilities[0].ID != "MSRC-6" || rep.Vulnerabilities[1].ID != "MSRC-5" {
		t.Fatalf("unexpected tie-break/dedup result: %+v", rep.Vulnerabilities)
	}

	// Entry cap enforcement on ParseMSRCAdvisories (normalized + CSAF)
	var b bytes.Buffer
	b.WriteString(`{"advisories":[`)
	for i := 0; i < MaxMSRCAdvisoryEntries+1; i++ {
		if i > 0 {
			b.WriteByte(',')
		}
		b.WriteString(`{"id":"A"}`)
	}
	b.WriteString(`]}`)
	if _, err := ParseMSRCAdvisories(b.Bytes()); err == nil {
		t.Fatal("expected entry cap error for normalized MSRC payload")
	}

	var cb bytes.Buffer
	cb.WriteString(`{"document":{"tracking":{"id":"M"}},"vulnerabilities":[`)
	for i := 0; i < MaxMSRCAdvisoryEntries+1; i++ {
		if i > 0 {
			cb.WriteByte(',')
		}
		cb.WriteString(`{"cve":"C"}`)
	}
	cb.WriteString(`]}`)
	if _, err := ParseMSRCAdvisories(cb.Bytes()); err == nil {
		t.Fatal("expected entry cap error for CSAF vulnerability list")
	}
}

func TestMSRCCSAFExploitedWhitespaceAndHighestSeverity(t *testing.T) {
	payload := []byte(`{
		"document": {
			"title": "CSAF Test",
			"tracking": {"id": "MSRC-TEST", "current_release_date": "2026-12-08T08:00:00Z"}
		},
		"product_tree": {
			"full_product_names": [{"product_id": "P1", "name": "Windows 11 Version 23H2 for x64-based Systems"}]
		},
		"vulnerabilities": [
			{
				"cve": "CVE-2026-61001",
				"scores": [
					{"cvss_v3": {"baseScore": 9.8, "baseSeverity": "CRITICAL"}},
					{"cvss_v3": {"baseScore": 3.1, "baseSeverity": "LOW"}}
				],
				"threats": [
					{"category": "exploit_status", "details": "Publicly Disclosed: No; Exploited: Yes"}
				],
				"remediations": [
					{"category": "vendor_fix", "details": "Install KB5048685", "fixed_build": "10.0.22631.4602", "product_ids": ["P1"]}
				]
			},
			{
				"cve": "CVE-2026-61002",
				"threats": [
					{"category": "exploit_status", "details": "NotExploited:Yes; Exploited:No"}
				],
				"remediations": [
					{"category": "vendor_fix", "details": "Install KB5048685", "fixed_build": "10.0.22631.4602", "product_ids": ["P1"]}
				]
			}
		]
	}`)
	db, err := ParseMSRCAdvisories(payload)
	if err != nil {
		t.Fatalf("ParseMSRCAdvisories failed: %v", err)
	}
	if len(db.Advisories) != 2 {
		t.Fatalf("Advisories=%d, want 2", len(db.Advisories))
	}
	if !db.Advisories[0].Exploited || db.Advisories[0].Severity != "critical" {
		t.Fatalf("advisory 0 got exploited=%v severity=%q, want true / critical", db.Advisories[0].Exploited, db.Advisories[0].Severity)
	}
	if db.Advisories[1].Exploited {
		t.Fatalf("advisory 1 must not match NotExploited:Yes as exploited")
	}
}
