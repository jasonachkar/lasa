package report

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/jasonachkar/lasa/internal/netsec"
)

func TestNetworkExportCanariesAcrossFormats(t *testing.T) {
	secret := "LASA_SYNTH_" + "VAL_" + "export99zz"
	env := netsec.Environment{
		Schema: netsec.NetworkReportSchema, Mode: netsec.ModeOfflineCombined, GeneratedAt: time.Now().UTC(),
		Assets: []netsec.Asset{{
			ID: "10.1.2.3", Hostname: "fileserver.lan", Class: netsec.AssetNAS,
			ObservedAddresses: []string{"10.1.2.3"},
			Interfaces:        []netsec.NetworkInterface{{Name: "eth0", MAC: "de:ad:be:ef:00:01", Addresses: []string{"10.1.2.3"}}},
			DeviceEvidence:    map[string]string{"api_key": secret},
		}},
		Connections: []netsec.ConnectionRecord{{ID: "c1", SourceAssetID: "10.1.2.3", DestAssetID: "host-a", Service: "smb"}},
		Segments:    []netsec.NetworkSegment{{ID: "s1", Name: "storage", CIDR: "10.1.2.0/24", Zone: "storage"}},
		SegmentationFindings: []netsec.SegmentationFinding{{
			RuleID: "LASA-XNET-SEG-0001", Severity: "high", Title: "fixture",
			Detail: "asset 10.1.2.3 fileserver.lan de:ad:be:ef:00:01 10.1.2.0/24 api_key=" + secret, AssetIDs: []string{"10.1.2.3"},
		}},
	}
	jsonOut, err := RenderNetworkJSON(env, false, false, NetworkExport{Assets: env.Assets, Connections: env.Connections, Segments: env.Segments})
	if err != nil {
		t.Fatal(err)
	}
	htmlOut, err := RenderNetworkHTML(env, NetworkHTMLOptions{IncludeTopology: false})
	if err != nil {
		t.Fatal(err)
	}
	sarifOut, err := RenderNetworkSARIF(env, false)
	if err != nil {
		t.Fatal(err)
	}
	secureObs, err := RenderSecureObsNetworkJSON(env, false)
	if err != nil {
		t.Fatal(err)
	}
	view := netsec.ExportEnvironment(env, netsec.ExportOptions{})
	terminal := RenderNetworkTerminal([]string{
		fmt.Sprintf("asset %s host %s mac %s range %s", view.Assets[0].ID, view.Assets[0].Hostname, view.Assets[0].Interfaces[0].MAC, view.Segments[0].CIDR),
		"api_key=" + secret,
	}, netsec.ExportOptions{})
	for name, blob := range map[string][]byte{"json": jsonOut, "html": htmlOut, "sarif": sarifOut, "secureobs": secureObs, "terminal": terminal} {
		for _, leak := range []string{secret, "10.1.2.3", "de:ad:be:ef:00:01", "fileserver.lan", "10.1.2.0/24"} {
			if bytes.Contains(blob, []byte(leak)) {
				t.Errorf("%s leaked %q", name, leak)
			}
		}
	}
	detailed, err := RenderNetworkJSON(env, true, false, NetworkExport{Assets: env.Assets, Connections: env.Connections})
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(detailed, []byte(secret)) {
		t.Fatal("detailed JSON leaked credential")
	}
	if !bytes.Contains(detailed, []byte("10.1.2.3")) {
		t.Fatal("include-topology JSON omitted authorized address")
	}
}

func TestNetworkJSONExportKeepsEmptySegmentationFindings(t *testing.T) {
	env := netsec.Environment{
		Schema: netsec.NetworkReportSchema, Mode: netsec.ModeLocalPassive, Scope: "local_passive_discovery", GeneratedAt: time.Now().UTC(),
		Assets: []netsec.Asset{{ID: "local:observer", Class: netsec.AssetLinuxServer, Enrollment: netsec.EnrollmentUnverified}},
	}
	raw, err := RenderNetworkJSON(env, false, false, NetworkExport{Assets: env.Assets, SegmentationFindings: env.SegmentationFindings})
	if err != nil {
		t.Fatal(err)
	}
	var doc map[string]any
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	findings, ok := doc["segmentation_findings"]
	if !ok {
		t.Fatal("JSON export omitted empty segmentation_findings")
	}
	arr, ok := findings.([]any)
	if !ok {
		t.Fatalf("segmentation_findings = %#v, want array", findings)
	}
	if len(arr) != 0 {
		t.Fatalf("segmentation_findings = %#v, want empty array", arr)
	}
	sarifRaw, err := RenderNetworkSARIF(env, false)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(sarifRaw), `"results": null`) {
		t.Fatalf("SARIF export emitted null results instead of empty array: %s", string(sarifRaw))
	}
	term := string(RenderNetworkTerminal([]string{`quoted "192.168.1.10" angle <10.0.0.5>`}, netsec.ExportOptions{}))
	if strings.Contains(term, "192.168.1.10") || strings.Contains(term, "10.0.0.5") {
		t.Fatalf("shareable terminal leaked quoted/bracketed IPs: %q", term)
	}
}

func TestNetworkJSONExportIncludesScopeAndGeneratedAt(t *testing.T) {
	generated := time.Date(2026, 12, 26, 3, 0, 0, 0, time.UTC)
	env := netsec.Environment{
		Schema: netsec.NetworkReportSchema, Mode: netsec.ModeLocalPassive, Scope: "local_passive_discovery", GeneratedAt: generated,
		Assets: []netsec.Asset{{ID: "local:observer", Class: netsec.AssetMacOSWorkstation, Enrollment: netsec.EnrollmentUnverified}},
	}
	raw, err := RenderNetworkJSON(env, false, false, NetworkExport{Assets: env.Assets})
	if err != nil {
		t.Fatal(err)
	}
	var doc map[string]any
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	if doc["scope"] != "local_passive_discovery" {
		t.Fatalf("JSON export scope = %v", doc["scope"])
	}
	if doc["generated_at"] != generated.Format(time.RFC3339Nano) && doc["generated_at"] != generated.Format(time.RFC3339) {
		t.Fatalf("JSON export generated_at = %v", doc["generated_at"])
	}
}

func TestSharedFleetContractFixtureHasRequiredFields(t *testing.T) {
	raw, err := os.ReadFile("../../testdata/contracts/lasa-network-report-v1.min.json")
	if err != nil {
		t.Fatal(err)
	}
	var doc map[string]any
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	for _, key := range []string{"schema", "mode", "scope", "generated_at", "assets", "segmentation_findings", "topology_redacted_default"} {
		if _, ok := doc[key]; !ok {
			t.Fatalf("shared contract fixture missing %s", key)
		}
	}
}

func TestSecureObsNetworkExportMatchesFleetContract(t *testing.T) {
	env := netsec.Environment{
		Schema: netsec.NetworkReportSchema, Mode: netsec.ModeOfflineCombined, Scope: "lab-env", GeneratedAt: time.Date(2026, 12, 25, 20, 0, 0, 0, time.UTC),
		Assets: []netsec.Asset{
			{ID: "host:lnx-1", Class: netsec.AssetLinuxServer, ClassificationState: netsec.ClassVerified, Enrollment: netsec.EnrollmentImported},
			{ID: "iot-1", Class: netsec.AssetIoTDevice, ClassificationState: netsec.ClassHighConfidence, Enrollment: netsec.EnrollmentUnverified, Stale: true},
		},
		SegmentationFindings: []netsec.SegmentationFinding{{
			RuleID: "LASA-XNET-SEG-0001", Severity: "high", Title: "Unverified IoT in server segment",
			Detail: "iot-1 shares seg-server", AssetIDs: []string{"iot-1"}, Remediation: "Isolate VLAN",
		}},
		MissingVisibilityHints: []string{"guest isolation evidence is incomplete"},
	}
	raw, err := RenderSecureObsNetworkJSON(env, false)
	if err != nil {
		t.Fatal(err)
	}
	var doc map[string]any
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	if doc["schema"] != netsec.NetworkReportSchema {
		t.Fatalf("SecureObs export schema %v is not the coordinated fleet contract", doc["schema"])
	}
	if _, ok := doc["segmentation_findings"]; !ok {
		t.Fatal("SecureObs export omitted segmentation_findings required by the fleet contract")
	}
	if _, ok := doc["missing_visibility_hints"]; !ok {
		t.Fatal("SecureObs export omitted missing_visibility_hints")
	}
	if _, ok := doc["topology_redacted_default"]; !ok {
		t.Fatal("SecureObs export omitted topology_redacted_default")
	}
	if _, ok := doc["connections"]; ok {
		t.Fatal("default SecureObs export included detailed connections")
	}
}

func TestValidateNetworkFormatRejectsUnknown(t *testing.T) {
	if err := ValidateNetworkFormat("yaml"); err == nil || !strings.Contains(err.Error(), "unsupported format") {
		t.Fatalf("expected explicit format error, got %v", err)
	}
	if err := ValidateNetworkFormat("secureobs"); err != nil {
		t.Fatal(err)
	}
}
