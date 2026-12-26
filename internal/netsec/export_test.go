package netsec

import (
	"encoding/json"
	"strings"
	"testing"
	"time"
)

func canaryEnvironment() Environment {
	now := time.Now().UTC()
	return Environment{
		Schema:      NetworkReportSchema,
		Mode:        ModeOfflineCombined,
		GeneratedAt: now,
		Scope:       "lab",
		Assets: []Asset{{
			ID:                  "10.9.8.7",
			Hostname:            "secret-db.internal",
			StableHostID:        "host-canary-id",
			Class:               AssetLinuxServer,
			ClassificationState: ClassUnknown,
			Enrollment:          EnrollmentImported,
			EvidenceSource:      "fixture",
			ObservedAddresses:   []string{"10.9.8.7", "192.168.10.20"},
			Interfaces: []NetworkInterface{{
				Name:      "eth0",
				Addresses: []string{"10.9.8.7"},
				MAC:       "aa:bb:cc:dd:ee:ff",
			}},
			DeviceEvidence: map[string]string{
				"dev.admin.password": "LASA_SYNTH_EXPORT_SECRET_aa11",
				"requirepass":        "LASA_SYNTH_EXPORT_SECRET_aa11",
			},
		}},
		Segments: []NetworkSegment{{
			ID: "seg-1", Name: "corp-lan", CIDR: "10.9.8.0/24", Zone: "server", Sensitive: true,
		}},
		Connections: []ConnectionRecord{{
			ID: "c1", SourceAssetID: "10.9.8.7", DestAssetID: "nas-1", Service: "ssh",
			Notes: []string{"peer 10.9.8.7 mac aa:bb:cc:dd:ee:ff"},
		}},
		Relationships: []TrustRelationship{{
			ID: "r1", FromAssetID: "10.9.8.7", ToAssetID: "nas-1", Type: "backup_target",
			MitigationNote: "requirepass LASA_SYNTH_EXPORT_SECRET_aa11",
		}},
		SegmentationFindings: []SegmentationFinding{{
			RuleID: "LASA-XNET-SEG-0001", Severity: "high", Title: "fixture",
			Detail: "asset 10.9.8.7 observed at aa:bb:cc:dd:ee:ff", AssetIDs: []string{"10.9.8.7"},
		}},
	}
}

func TestExportPolicyRedactsShareableDefaultsAndNeverLeaksSecrets(t *testing.T) {
	env := canaryEnvironment()
	secret := "LASA_SYNTH_EXPORT_SECRET_aa11"
	privateIP := "10.9.8.7"
	mac := "aa:bb:cc:dd:ee:ff"
	host := "secret-db.internal"

	redacted := ExportEnvironment(env, ExportOptions{})
	raw, err := json.Marshal(redacted)
	if err != nil {
		t.Fatal(err)
	}
	body := string(raw)
	for _, leak := range []string{secret, privateIP, mac, host, "192.168.10.20", "10.9.8.0/24", "host-canary-id"} {
		if strings.Contains(body, leak) {
			t.Errorf("shareable export leaked %q", leak)
		}
	}
	if len(redacted.Connections) != 0 || len(redacted.Relationships) != 0 {
		t.Fatal("default export retained topology edges")
	}
	if env.Connections[0].SourceAssetID != privateIP {
		t.Fatal("export mutated the assessment environment")
	}
	if env.SegmentationFindings[0].AssetIDs[0] != privateIP {
		t.Fatal("export mutated original finding asset IDs")
	}

	detailed := ExportEnvironment(env, ExportOptions{IncludeTopology: true})
	raw, err = json.Marshal(detailed)
	if err != nil {
		t.Fatal(err)
	}
	body = string(raw)
	if strings.Contains(body, secret) {
		t.Fatal("detailed export leaked a credential canary")
	}
	if !strings.Contains(body, privateIP) || !strings.Contains(body, mac) {
		t.Fatal("explicit topology export omitted authorized local identifiers")
	}

	interactive := ExportEnvironment(env, ExportOptions{Interactive: true})
	raw, err = json.Marshal(interactive)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(raw), secret) {
		t.Fatal("interactive view leaked a credential canary")
	}
	if len(interactive.Connections) != 1 {
		t.Fatal("interactive view dropped authorized connection details")
	}
}

func TestShareableExportRedactsDiscoveryIdentifiersAndPrefixedAddresses(t *testing.T) {
	now := time.Date(2026, 12, 26, 2, 0, 0, 0, time.UTC)
	env := Environment{
		Schema: NetworkReportSchema, Mode: ModeLocalPassive, GeneratedAt: now, Scope: "local_passive_discovery",
		Assets: []Asset{{
			ID: "local:observer", Class: AssetMacOSWorkstation, ClassificationState: ClassVerified,
			Enrollment: EnrollmentUnverified, EvidenceSource: "local_authenticated_collector",
			ObservedAddresses: []string{"192.168.0.190/24", "fe80::899:22ad:a779:c29f/64", "2607:fa49:553c:7500::fe46/64"},
			Interfaces: []NetworkInterface{{
				Name: "en0", MAC: "aa:bb:cc:dd:ee:01",
				Addresses: []string{"192.168.0.190/24", "fe80::899:22ad:a779:c29f/64"},
			}},
		}, {
			ID: "neigh:aabbccddee30", Class: AssetUnmanaged, ClassificationState: ClassUnknown,
			Enrollment: EnrollmentUnverified, EvidenceSource: "passive_neighbor",
			ObservedAddresses: []string{"192.168.10.30", "239.255.255.250"},
			Interfaces:        []NetworkInterface{{Name: "en0", MAC: "aa:bb:cc:dd:ee:30", Addresses: []string{"192.168.10.30"}}},
		}, {
			ID: "neigh:fe80--30%1", Class: AssetUnmanaged, ClassificationState: ClassUnknown,
			Enrollment: EnrollmentUnverified, EvidenceSource: "passive_neighbor",
			ObservedAddresses: []string{"fe80::30"},
		}, {
			ID: "neigh:169.254.169.254", Class: AssetUnmanaged, ClassificationState: ClassUnknown,
			Enrollment: EnrollmentUnverified, EvidenceSource: "passive_neighbor",
			ObservedAddresses: []string{"169.254.169.254"},
		}},
		SegmentationFindings: []SegmentationFinding{{
			RuleID: "LASA-XNET-VIS-0001", Severity: "medium",
			Title:    "Discovered neighbor device is unverified and unenrolled",
			Detail:   "asset neigh:169.254.169.254 (unmanaged_device) was observed without enrollment or authorized assessment evidence",
			AssetIDs: []string{"neigh:169.254.169.254"},
		}},
	}
	redacted := ExportEnvironment(env, ExportOptions{})
	raw, err := json.Marshal(redacted)
	if err != nil {
		t.Fatal(err)
	}
	body := string(raw)
	for _, leak := range []string{
		"neigh:aabbccddee30", "aabbccddee30", "aa:bb:cc:dd:ee:30", "aa:bb:cc:dd:ee:01",
		"192.168.0.190", "192.168.10.30", "fe80::", "fe80--30", "169.254.169.254",
		"239.255.255.250", "2607:fa49:553c:7500::fe46",
	} {
		if strings.Contains(body, leak) {
			t.Errorf("shareable discovery export leaked %q: %s", leak, body)
		}
	}
	if len(redacted.SegmentationFindings) != 1 || strings.Contains(redacted.SegmentationFindings[0].Detail, "redacted-address") {
		t.Fatalf("finding detail lost the redacted asset identity: %+v", redacted.SegmentationFindings)
	}
	if !strings.Contains(redacted.SegmentationFindings[0].Detail, "redacted-identity") {
		t.Fatalf("finding detail did not rewrite the discovery identifier: %s", redacted.SegmentationFindings[0].Detail)
	}
	if strings.Contains(redacted.SegmentationFindings[0].Detail, "redacted-hostname") {
		t.Fatalf("finding detail treated a discovery identifier as a hostname: %s", redacted.SegmentationFindings[0].Detail)
	}
	detailed := ExportEnvironment(env, ExportOptions{IncludeTopology: true})
	raw, err = json.Marshal(detailed)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(raw), "neigh:aabbccddee30") || !strings.Contains(string(raw), "192.168.0.190/24") {
		t.Fatal("explicit topology export omitted authorized discovery identifiers")
	}
}

func TestExportImpactAppliesIdentityPolicy(t *testing.T) {
	env := canaryEnvironment()
	rep := CompromiseImpactReport{
		SourceAssetID: "10.9.8.7",
		Disclaimer:    "requirepass LASA_SYNTH_EXPORT_SECRET_aa11",
		Affected: []AffectedAsset{{
			AssetID: "10.9.8.7", Explanation: "If 10.9.8.7 were hypothetically compromised",
			RelationshipPath: []string{"10.9.8.7", "backup_target", "nas-1"},
		}},
	}
	out := ExportImpact(rep, env, ExportOptions{})
	raw, _ := json.Marshal(out)
	body := string(raw)
	if strings.Contains(body, "LASA_SYNTH_EXPORT_SECRET_aa11") || strings.Contains(body, "10.9.8.7") {
		t.Fatalf("impact export leaked sensitive identifiers: %s", body)
	}
}

func TestExportCounterfactualRedactsAssetIdentity(t *testing.T) {
	env := canaryEnvironment()
	res := CounterfactualResult{
		Simulated: true,
		AppliedChanges: []CounterfactualChange{{
			Kind: ChangeRestrictAdminTrust, AssetID: "10.9.8.7", Note: "peer 10.9.8.7 requirepass LASA_SYNTH_EXPORT_SECRET_aa11",
		}},
		Summary: "source 10.9.8.7 requirepass LASA_SYNTH_EXPORT_SECRET_aa11",
	}
	out := ExportCounterfactual(res, env, ExportOptions{})
	raw, _ := json.Marshal(out)
	body := string(raw)
	if strings.Contains(body, "LASA_SYNTH_EXPORT_SECRET_aa11") || strings.Contains(body, "10.9.8.7") {
		t.Fatalf("counterfactual export leaked sensitive identifiers: %s", body)
	}
}
