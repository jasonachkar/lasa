package report

import (
	"encoding/json"
	"fmt"
	"time"

	"github.com/jasonachkar/lasa/internal/domain"
)

const SecureObsExportSchema = "lasa.secureobs-host/v1"

// SecureObsHostExport is LASA's standalone, explicitly invoked, privacy-safe
// unified host-security export contract designed for SecureObs ingestion and
// forward-compatible with future native Windows and macOS collectors.
//
// SECURITY INVARIANT: Never requires SecureObs credentials or connectivity;
// never exports password hashes, private keys, credential values, raw argv,
// process environments, sensitive file contents, or network payloads.
type SecureObsHostExport struct {
	Schema           string                     `json:"schema"`
	ExportedAt       time.Time                  `json:"exported_at"`
	ScannerVersion   string                     `json:"scanner_version"`
	ScanID           string                     `json:"scan_id"`
	OS               string                     `json:"os"` // linux (future: windows, darwin)
	Architecture     string                     `json:"architecture"`
	HostID           string                     `json:"host_id"`
	Distribution     string                     `json:"distribution,omitempty"`
	Kernel           string                     `json:"kernel,omitempty"`
	Environment      string                     `json:"environment,omitempty"`
	Profile          string                     `json:"profile"`
	ScanComplete     bool                       `json:"scan_complete"`
	PostureSummary   SecureObsPostureSummary    `json:"posture_summary"`
	Controls         []domain.ControlResult     `json:"controls,omitempty"`
	Findings         []domain.Finding           `json:"findings,omitempty"`
	Vulnerabilities  []domain.Vulnerability     `json:"vulnerabilities,omitempty"`
	Packages         []domain.Package           `json:"packages,omitempty"`
	Coverage         []domain.Coverage          `json:"coverage,omitempty"`
	GraphSummary     SecureObsGraphSummary      `json:"graph_summary"`
	Limitations      []string                   `json:"limitations,omitempty"`
}

// SecureObsPostureSummary separates observed posture, completeness, assurance,
// freshness, and mandatory policy compliance so SecureObs always distinguishes
// a clean assessment from an incomplete assessment.
type SecureObsPostureSummary struct {
	Baseline            string  `json:"baseline,omitempty"`
	Verdict             string  `json:"verdict,omitempty"`
	VerdictReason       string  `json:"verdict_reason,omitempty"`
	TotalControls       int     `json:"total_controls"`
	PassedControls      int     `json:"passed_controls"`
	FailedControls      int     `json:"failed_controls"`
	UnknownControls     int     `json:"unknown_controls"`
	ErrorControls       int     `json:"error_controls"`
	NotAssessedControls int     `json:"not_assessed_controls"`
	CompletenessPercent float64 `json:"completeness_percent"`
	PrivilegeScope      string  `json:"privilege_scope,omitempty"`
	VulnDBFresh         bool    `json:"vulndb_fresh"`
	UnassessedNetNS     int     `json:"unassessed_namespaces,omitempty"`
}

// SecureObsGraphSummary exports bounded trust-graph relationship metadata.
type SecureObsGraphSummary struct {
	NodeCount int           `json:"node_count"`
	EdgeCount int           `json:"edge_count"`
	Edges     []domain.Edge `json:"edges,omitempty"`
}

// BuildSecureObsExport constructs a privacy-preserving, schema-versioned
// SecureObsHostExport from a Snapshot without mutating or sending anything over the network.
func BuildSecureObsExport(s domain.Snapshot) SecureObsHostExport {
	exp := SecureObsHostExport{
		Schema:          SecureObsExportSchema,
		ExportedAt:      time.Now().UTC(),
		ScannerVersion:  s.ScannerVersion,
		ScanID:          s.ScanID,
		OS:              s.Host.OS,
		Architecture:    s.Host.Architecture,
		HostID:          s.Host.ID,
		Distribution:    s.Host.Distribution,
		Kernel:          s.Host.Kernel,
		Profile:         s.Profile,
		ScanComplete:    s.Complete,
		Controls:        s.ControlResults,
		Findings:        s.Findings,
		Vulnerabilities: s.Vulnerabilities,
		Packages:        s.Packages,
		Coverage:        s.Coverage,
		GraphSummary: SecureObsGraphSummary{
			NodeCount: len(s.Graph.Nodes),
			EdgeCount: len(s.Graph.Edges),
		},
	}
	if s.Platform != nil {
		exp.Environment = s.Platform.Environment
		exp.Limitations = append(exp.Limitations, s.Platform.Limitations...)
	}
	if s.Assessment != nil {
		exp.PostureSummary = SecureObsPostureSummary{
			Baseline:            s.Assessment.Baseline,
			Verdict:             string(s.Assessment.Verdict),
			VerdictReason:       s.Assessment.VerdictReason,
			TotalControls:       s.Assessment.TotalControls,
			PassedControls:      s.Assessment.Passed,
			FailedControls:      s.Assessment.Failed,
			UnknownControls:     s.Assessment.Unknown,
			ErrorControls:       s.Assessment.Errors,
			NotAssessedControls: s.Assessment.NotAssessed,
		}
		if s.Assessment.AssuranceMetrics != nil {
			exp.PostureSummary.CompletenessPercent = s.Assessment.AssuranceMetrics.CompletenessPercent
			exp.PostureSummary.PrivilegeScope = s.Assessment.AssuranceMetrics.PrivilegeScope
			exp.PostureSummary.VulnDBFresh = s.Assessment.AssuranceMetrics.VulnDBFresh
			exp.PostureSummary.UnassessedNetNS = s.Assessment.AssuranceMetrics.UnassessedNamespaces
		}
	}
	if len(s.Graph.Edges) <= 2048 {
		exp.GraphSummary.Edges = s.Graph.Edges
	} else {
		exp.GraphSummary.Edges = s.Graph.Edges[:2048]
		exp.Limitations = append(exp.Limitations, fmt.Sprintf("graph edge export bounded at 2048 of %d edges", len(s.Graph.Edges)))
	}
	return exp
}

// RenderSecureObsJSON marshals BuildSecureObsExport deterministically.
func RenderSecureObsJSON(s domain.Snapshot) ([]byte, error) {
	return json.MarshalIndent(BuildSecureObsExport(s), "", "  ")
}
