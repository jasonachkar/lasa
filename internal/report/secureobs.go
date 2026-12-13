package report

import (
	"encoding/json"
	"fmt"
	"regexp"
	"strings"
	"time"

	"github.com/jasonachkar/lasa/internal/domain"
)

const SecureObsExportSchema = "lasa.secureobs-host/v1"

// secretRedactRE defends in depth against accidental secret/hash/token leakage
// in any exported string field.
var secretRedactRE = regexp.MustCompile(`(?i)(-----BEGIN [A-Z0-9 ]+PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]+PRIVATE KEY-----|ghp_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|AKIA[0-9A-Z]{16}|Bearer\s+[A-Za-z0-9._\-]{16,}|\$(?:1|2[aby]|5|6|y)\$[A-Za-z0-9./$=_+-]{16,})`)

// SecureObsHostExport is LASA's local, standalone, explicitly invoked,
// privacy-sanitized JSON export renderer for future SecureObs ingestion.
//
// NOTE: This produces a local versioned JSON document (`lasa.secureobs-host/v1`);
// LASA does not include an automatic network upload client and requires no
// SecureObs account or API key.
type SecureObsHostExport struct {
	Schema              string                   `json:"schema"`
	SnapshotCompletedAt time.Time                `json:"snapshot_completed_at"`
	ScannerVersion      string                   `json:"scanner_version"`
	ScanID              string                   `json:"scan_id"`
	OS                  string                   `json:"os"` // linux (future: windows, darwin)
	Architecture        string                   `json:"architecture"`
	HostID              string                   `json:"host_id"`
	Distribution        string                   `json:"distribution,omitempty"`
	Kernel              string                   `json:"kernel,omitempty"`
	Environment         string                   `json:"environment,omitempty"`
	Profile             string                   `json:"profile"`
	ScanComplete        bool                     `json:"scan_complete"`
	PostureSummary      SecureObsPostureSummary  `json:"posture_summary"`
	Controls            []SecureObsControlExport `json:"controls,omitempty"`
	Findings            []SecureObsFindingExport `json:"findings,omitempty"`
	Vulnerabilities     []domain.Vulnerability   `json:"vulnerabilities,omitempty"`
	Packages            []domain.Package         `json:"packages,omitempty"`
	Coverage            []domain.Coverage        `json:"coverage,omitempty"`
	GraphSummary        SecureObsGraphSummary    `json:"graph_summary"`
	Limitations         []string                 `json:"limitations,omitempty"`
}

// SecureObsControlExport is a minimized, sanitized control outcome record.
type SecureObsControlExport struct {
	ID               string                   `json:"id"`
	Domain           string                   `json:"domain"`
	Title            string                   `json:"title"`
	Status           domain.ControlStatus     `json:"status"`
	Severity         string                   `json:"severity"`
	Assurance        domain.AssuranceLevel    `json:"assurance,omitempty"`
	ReasonCode       domain.ReasonCode        `json:"reason_code,omitempty"`
	Mandatory        bool                     `json:"mandatory"`
	Actual           string                   `json:"actual,omitempty"`
	Reason           string                   `json:"reason,omitempty"`
	ResourceOutcomes []domain.ResourceOutcome `json:"resource_outcomes,omitempty"`
	ResourceCoverage *domain.ResourceCoverage `json:"resource_coverage,omitempty"`
}

// SecureObsFindingExport is a minimized, sanitized finding record.
type SecureObsFindingExport struct {
	ID            string          `json:"id"`
	RuleID        string          `json:"rule_id"`
	Title         string          `json:"title"`
	Description   string          `json:"description"`
	Severity      string          `json:"severity"`
	Confidence    string          `json:"confidence"`
	Exposure      domain.Exposure `json:"exposure"`
	StableSubject string          `json:"stable_subject"`
	Priority      int             `json:"priority"`
	Suppressed    bool            `json:"suppressed,omitempty"`
	Remediation   string          `json:"remediation,omitempty"`
}

// SecureObsPostureSummary separates observed posture, completeness, assurance,
// freshness, and mandatory policy compliance so receivers distinguish a clean
// assessment from an incomplete assessment.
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

// SecureObsGraphSummary exports bounded trust-graph edges TOGETHER with their
// referenced nodes and explicit truncation flags so receivers can interpret
// every exported relationship without dangling IDs.
type SecureObsGraphSummary struct {
	NodeCount int           `json:"node_count"`
	EdgeCount int           `json:"edge_count"`
	Truncated bool          `json:"truncated,omitempty"`
	Nodes     []domain.Node `json:"nodes,omitempty"`
	Edges     []domain.Edge `json:"edges,omitempty"`
}

func sanitizeExportText(raw string) string {
	if raw == "" {
		return ""
	}
	clean := secretRedactRE.ReplaceAllString(raw, "[redacted]")
	return strings.Map(func(r rune) rune {
		if r < 0x20 && r != '\n' && r != '\t' {
			return -1
		}
		return r
	}, clean)
}

// BuildSecureObsExport constructs a deterministic, minimized, privacy-sanitized
// SecureObsHostExport from a Snapshot without mutating or sending network traffic.
func BuildSecureObsExport(s domain.Snapshot) SecureObsHostExport {
	exp := SecureObsHostExport{
		Schema:              SecureObsExportSchema,
		SnapshotCompletedAt: s.Completed,
		ScannerVersion:      s.ScannerVersion,
		ScanID:              s.ScanID,
		OS:                  s.Host.OS,
		Architecture:        s.Host.Architecture,
		HostID:              s.Host.ID,
		Distribution:        sanitizeExportText(s.Host.Distribution),
		Kernel:              sanitizeExportText(s.Host.Kernel),
		Profile:             s.Profile,
		ScanComplete:        s.Complete,
		Vulnerabilities:     s.Vulnerabilities,
		Packages:            s.Packages,
		Coverage:            s.Coverage,
		GraphSummary: SecureObsGraphSummary{
			NodeCount: len(s.Graph.Nodes),
			EdgeCount: len(s.Graph.Edges),
		},
	}
	for _, c := range s.ControlResults {
		exp.Controls = append(exp.Controls, SecureObsControlExport{
			ID:               c.ID,
			Domain:           c.Domain,
			Title:            sanitizeExportText(c.Title),
			Status:           c.Status,
			Severity:         c.Severity,
			Assurance:        c.Assurance,
			ReasonCode:       c.ReasonCode,
			Mandatory:        c.Mandatory,
			Actual:           sanitizeExportText(c.Actual),
			Reason:           sanitizeExportText(c.Reason),
			ResourceOutcomes: c.ResourceOutcomes,
			ResourceCoverage: c.ResourceCoverage,
		})
	}
	for _, f := range s.Findings {
		exp.Findings = append(exp.Findings, SecureObsFindingExport{
			ID:            f.ID,
			RuleID:        f.RuleID,
			Title:         sanitizeExportText(f.Title),
			Description:   sanitizeExportText(f.Description),
			Severity:      f.Severity,
			Confidence:    f.Confidence,
			Exposure:      f.Exposure,
			StableSubject: sanitizeExportText(f.StableSubject),
			Priority:      f.Priority,
			Suppressed:    f.Suppressed,
			Remediation:   sanitizeExportText(f.Remediation),
		})
	}
	if s.Platform != nil {
		exp.Environment = s.Platform.Environment
		for _, lim := range s.Platform.Limitations {
			exp.Limitations = append(exp.Limitations, sanitizeExportText(lim))
		}
	}
	if s.Assessment != nil {
		exp.PostureSummary = SecureObsPostureSummary{
			Baseline:            s.Assessment.Baseline,
			Verdict:             string(s.Assessment.Verdict),
			VerdictReason:       sanitizeExportText(s.Assessment.VerdictReason),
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

	const maxExportEdges = 2048
	edges := s.Graph.Edges
	if len(edges) > maxExportEdges {
		edges = edges[:maxExportEdges]
		exp.GraphSummary.Truncated = true
		exp.Limitations = append(exp.Limitations, fmt.Sprintf("graph edge export bounded at %d of %d edges", maxExportEdges, len(s.Graph.Edges)))
	}
	exp.GraphSummary.Edges = edges
	nodeRefs := map[string]bool{}
	for _, e := range edges {
		nodeRefs[e.From] = true
		nodeRefs[e.To] = true
	}
	for _, n := range s.Graph.Nodes {
		if nodeRefs[n.ID] {
			sn := n
			sn.Label = sanitizeExportText(n.Label)
			exp.GraphSummary.Nodes = append(exp.GraphSummary.Nodes, sn)
		}
	}
	return exp
}

// RenderSecureObsJSON marshals BuildSecureObsExport deterministically.
func RenderSecureObsJSON(s domain.Snapshot) ([]byte, error) {
	return json.MarshalIndent(BuildSecureObsExport(s), "", "  ")
}
