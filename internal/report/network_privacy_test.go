package report

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/jasonachkar/lasa/internal/domain"
	"github.com/jasonachkar/lasa/internal/netsec"
)

// This value deliberately has no credential keyword or secret-shaped prefix.
// Imported free text has no place in an externally shareable projection.
const untrustedLabel = "OrchidFixture029471"

func hostileLabels() netsec.Environment {
	x := untrustedLabel
	const h = "finance-backup.example"
	rec := domain.EvidenceRecord{ID: x, CollectorID: x, AuthorizationScope: x, ResourceID: x, Limitations: []string{x}}
	return netsec.Environment{Mode: netsec.ModeOfflineCombined, Schema: netsec.NetworkReportSchema, Scope: x, GeneratedAt: time.Now().UTC(),
		Assets: []netsec.Asset{{
			ID: h, Class: netsec.AssetNAS, ClassificationState: netsec.ClassLowConfidence, Enrollment: netsec.EnrollmentImported, Tags: []string{x}, Owner: x, Vendor: x, Model: x, OSFamily: x, SoftwareVersion: x, Hostname: x, StableHostID: x, Criticality: x, ManagedBy: x, EvidenceSource: x,
			Segments: []string{x}, ObservedAddresses: []string{"10.3.2.1", x}, Interfaces: []netsec.NetworkInterface{{Name: x, MAC: "00:11:22:33:44:55", Addresses: []string{x}, SegmentID: x}},
			Evidence: []domain.EvidenceRecord{rec}, DeviceEvidence: map[string]string{x: x},
		}, {ID: x, Class: netsec.AssetPrinter, Enrollment: netsec.EnrollmentImported}},
		Segments:               []netsec.NetworkSegment{{ID: x, Name: x, CIDR: "10.3.2.0/24", Zone: x, PolicyRefs: []string{x}}},
		Connections:            []netsec.ConnectionRecord{{ID: x, SourceAssetID: h, DestAssetID: x, Zone: x, Kind: netsec.ConnHostToPrinter, Service: x, Notes: []string{x}, Evidence: &rec}},
		Relationships:          []netsec.TrustRelationship{{ID: x, FromAssetID: h, ToAssetID: x, Type: x, Confidence: x, MitigationNote: x, Evidence: &rec}},
		MissingVisibilityHints: []string{x}, Truncated: true, TruncationReason: x,
		DeviceResults:        []netsec.DeviceControlResult{{ControlID: "LASA-DEV-PRN-0001", AssetID: x, Status: domain.ControlUnknown, Reason: x, Evidence: x, EvidenceIDs: []string{x}}},
		CrossAssetResults:    []netsec.CrossAssetResult{{ControlID: "LASA-XNET-SEG-0001", Status: domain.ControlUnknown, AssetIDs: []string{x}, Reason: x}},
		SegmentationFindings: []netsec.SegmentationFinding{{RuleID: "LASA-XNET-SEG-0001", Severity: "high", Detail: x, Title: x, AssetIDs: []string{h}, SegmentIDs: []string{x}, Remediation: x, Evidence: x}},
	}
}

func TestEveryNetworkRendererProjectsOnlySafeFields(t *testing.T) {
	for _, detail := range []bool{false, true} {
		env := hostileLabels()
		opts := netsec.ExportOptions{IncludeTopology: detail}
		raw, err := json.Marshal(netsec.ExportEnvironment(env, opts))
		if err != nil {
			t.Fatal(err)
		}
		batches := map[string][]byte{"environment": raw}
		impact := netsec.CompromiseImpactReport{SourceAssetID: env.Assets[0].ID, Disclaimer: untrustedLabel, TruncationReason: untrustedLabel, Affected: []netsec.AffectedAsset{{AssetID: env.Assets[1].ID, RelationshipPath: []string{untrustedLabel}, Explanation: untrustedLabel}}}
		sim := netsec.CounterfactualResult{Summary: untrustedLabel, AppliedChanges: []netsec.CounterfactualChange{{Kind: netsec.ChangeSegmentZone, SegmentID: untrustedLabel, Note: untrustedLabel}}}
		batches["json"], err = RenderNetworkJSON(env, detail, false, NetworkExport{Posture: &netsec.EnvironmentPostureSummary{}, Assets: env.Assets, Connections: env.Connections, Segments: env.Segments, Impact: &impact, Counterfactual: &sim})
		if err != nil {
			t.Fatal(err)
		}
		batches["html"], err = RenderNetworkHTML(env, NetworkHTMLOptions{IncludeTopology: detail})
		if err != nil {
			t.Fatal(err)
		}
		batches["sarif"], err = RenderNetworkSARIF(env, detail)
		if err != nil {
			t.Fatal(err)
		}
		batches["secureobs"], err = RenderSecureObsNetworkJSON(env, detail)
		if err != nil {
			t.Fatal(err)
		}
		for format, body := range batches {
			if bytes.Contains(body, []byte(untrustedLabel)) {
				t.Errorf("%s exported arbitrary imported text (detail=%t)", format, detail)
			}
			if !detail && bytes.Contains(body, []byte("finance-backup.example")) {
				t.Errorf("%s exported an internal asset identifier", format)
			}
		}
		if detail && !bytes.Contains(batches["json"], []byte("10.3.2.1")) {
			t.Error("operator-supplied address missing in detailed mode")
		}
		if !detail && strings.Contains(string(batches["json"]), "relationship_path\": [") {
			t.Error("summary included an edge path")
		}
	}
}
