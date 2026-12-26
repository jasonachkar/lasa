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
