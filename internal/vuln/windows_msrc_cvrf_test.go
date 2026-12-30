package vuln

import (
	"testing"
	"time"

	"github.com/jasonachkar/lasa/internal/domain"
)

func TestParseMSRCCVRFAndMatchWindows(t *testing.T) {
	cvrfJSON := []byte(`{
		"DocumentTitle": {"Value": "December 2026 Security Updates"},
		"DocumentTracking": {
			"Identification": {"ID": {"Value": "2026-Dec"}},
			"CurrentReleaseDate": "2026-12-08T08:00:00Z"
		},
		"ProductTree": {
			"FullProductName": [
				{"ProductID": "12242", "Value": "Windows 11 Version 23H2 for x64-based Systems"}
			]
		},
		"Vulnerability": [
			{
				"CVE": "CVE-2026-41001",
				"Title": {"Value": "Windows Kernel Elevation of Privilege Vulnerability"},
				"Threats": [
					{"Type": 1, "Description": {"Value": "Exploited:Yes;Publicly Disclosed:Yes"}, "ProductID": ["12242"]},
					{"Type": 3, "Description": {"Value": "Critical"}, "ProductID": ["12242"]}
				],
				"CVSSScoreSets": [
					{"BaseScore": 9.8, "ProductID": ["12242"]}
				],
				"Remediations": [
					{
						"Type": 2,
						"Description": {"Value": "5048685"},
						"URL": "https://catalog.update.microsoft.com/v7/site/Search.aspx?q=KB5048685",
						"FixedBuild": "10.0.22631.4602",
						"Supercedence": "5046633",
						"ProductID": ["12242"]
					}
				]
			}
		]
	}`)

	db, err := ParseMSRCAdvisories(cvrfJSON)
	if err != nil {
		t.Fatalf("ParseMSRCAdvisories(CVRF) failed: %v", err)
	}
	if db.Source != "msrc-cvrf-v3" {
		t.Fatalf("Source=%q, want msrc-cvrf-v3", db.Source)
	}
	if len(db.Advisories) != 1 {
		t.Fatalf("Advisories=%d, want 1", len(db.Advisories))
	}
	adv := db.Advisories[0]
	if adv.CVE != "CVE-2026-41001" || adv.Severity != "critical" || !adv.Exploited || adv.FixedBuild != "10.0.22631.4602" {
		t.Fatalf("unexpected parsed advisory: %+v", adv)
	}
	if len(adv.FixedKBs) != 1 || adv.FixedKBs[0] != "KB5048685" {
		t.Fatalf("unexpected FixedKBs: %+v", adv.FixedKBs)
	}

	freshNow := time.Date(2026, 12, 10, 0, 0, 0, 0, time.UTC)

	// Unpatched host below 10.0.22631.4602 must match CVE-2026-41001.
	rep := MatchWindows(WindowsHostInventory{
		OSVersion: "10.0.22631.4400",
		Arch:      "amd64",
		Now:       freshNow,
	}, db)
	if len(rep.Vulnerabilities) != 1 || rep.Vulnerabilities[0].ID != "CVE-2026-41001" {
		t.Fatalf("expected CVE-2026-41001 match on unpatched host, got %+v", rep.Vulnerabilities)
	}

	// Host with KB5048685 installed against fresh DB must resolve the advisory and PASS.
	repPatched := MatchWindows(WindowsHostInventory{
		OSVersion:    "10.0.22631.4602",
		Arch:         "amd64",
		InstalledKBs: []string{"KB5048685"},
		Now:          freshNow,
	}, db)
	if len(repPatched.Vulnerabilities) != 0 || repPatched.Status != domain.ControlPass {
		t.Fatalf("expected patched host with fresh DB to have 0 vulns and PASS, got vulns=%d status=%s reasons=%v", len(repPatched.Vulnerabilities), repPatched.Status, repPatched.InconclusiveReasons)
	}

	// Stale DB (12 days old) must never return PASS even when patched.
	repStale := MatchWindows(WindowsHostInventory{
		OSVersion:    "10.0.22631.4602",
		Arch:         "amd64",
		InstalledKBs: []string{"KB5048685"},
		Now:          time.Date(2026, 12, 20, 0, 0, 0, 0, time.UTC),
	}, db)
	if repStale.Status != domain.ControlUnknown {
		t.Fatalf("expected stale DB to return UNKNOWN (no false PASS), got %s", repStale.Status)
	}
}

func TestParseMSRCCVRFRejectsMissingTrackingID(t *testing.T) {
	_, err := ParseMSRCAdvisories([]byte(`{"Vulnerability":[{"CVE":"CVE-2026-0001"}]}`))
	if err == nil {
		t.Fatal("expected error for CVRF payload missing DocumentTracking.Identification.ID.Value")
	}
}

func TestParseMSRCCVRFExploitedWhitespaceAndHighestSeverity(t *testing.T) {
	cvrfJSON := []byte(`{
		"DocumentTitle": {"Value": "Test CVRF"},
		"DocumentTracking": {
			"Identification": {"ID": {"Value": "2026-Dec"}},
			"CurrentReleaseDate": "2026-12-08T08:00:00Z"
		},
		"ProductTree": {
			"FullProductName": [
				{"ProductID": "12242", "Value": "Windows 11 Version 23H2 for x64-based Systems"}
			]
		},
		"Vulnerability": [
			{
				"CVE": "CVE-2026-42001",
				"Title": {"Value": "Whitespace exploited and escalating severity"},
				"Threats": [
					{"Type": 1, "Description": {"Value": "Publicly Disclosed: No; Exploited: Yes"}, "ProductID": ["12242"]},
					{"Type": 3, "Description": {"Value": "Important"}, "ProductID": ["12242"]},
					{"Type": 3, "Description": {"Value": "Critical"}, "ProductID": ["12242"]}
				],
				"CVSSScoreSets": [
					{"BaseScore": 7.5, "ProductID": ["12242"]},
					{"BaseScore": 9.8, "ProductID": ["12242"]}
				],
				"Remediations": [
					{
						"Type": 2,
						"Description": {"Value": "5048685"},
						"FixedBuild": "10.0.22631.4602",
						"ProductID": ["12242"]
					}
				]
			},
			{
				"CVE": "CVE-2026-42002",
				"Title": {"Value": "Not exploited lookalike and escalating CVSS"},
				"Threats": [
					{"Type": 1, "Description": {"Value": "NotExploited:Yes; Exploited:No"}, "ProductID": ["12242"]}
				],
				"CVSSScoreSets": [
					{"BaseScore": 5.5, "ProductID": ["12242"]},
					{"BaseScore": 9.1, "ProductID": ["12242"]}
				],
				"Remediations": [
					{
						"Type": 2,
						"Description": {"Value": "5048685"},
						"FixedBuild": "10.0.22631.4602",
						"ProductID": ["12242"]
					}
				]
			}
		]
	}`)

	db, err := ParseMSRCAdvisories(cvrfJSON)
	if err != nil {
		t.Fatalf("ParseMSRCAdvisories failed: %v", err)
	}
	if len(db.Advisories) != 2 {
		t.Fatalf("Advisories=%d, want 2", len(db.Advisories))
	}
	a1, a2 := db.Advisories[0], db.Advisories[1]
	if !a1.Exploited || a1.Severity != "critical" {
		t.Fatalf("a1 got exploited=%v severity=%q, want true / critical", a1.Exploited, a1.Severity)
	}
	if a2.Exploited || a2.Severity != "critical" {
		t.Fatalf("a2 got exploited=%v severity=%q, want false / critical", a2.Exploited, a2.Severity)
	}
}

func FuzzParseMSRCAdvisories(f *testing.F) {
	f.Add([]byte(`{"DocumentTracking":{"Identification":{"ID":{"Value":"2026-Dec"}},"CurrentReleaseDate":"2026-12-08T08:00:00Z"},"Vulnerability":[{"CVE":"CVE-2026-1","Remediations":[{"Type":2,"Description":{"Value":"5048685"},"FixedBuild":"10.0.22631.4602"}]}]}`))
	f.Add([]byte(`{"document":{"tracking":{"id":"MSRC-1"}},"vulnerabilities":[{"cve":"CVE-2026-2"}]}`))
	f.Add([]byte(`{}`))
	f.Add([]byte{})

	f.Fuzz(func(t *testing.T, raw []byte) {
		if len(raw) > 256*1024 {
			return
		}
		_, _ = ParseMSRCAdvisories(raw)
	})
}
