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

// secretRedactRE serves as defense-in-depth redaction on top of LASA's
// dedicated field-allowlisted export structs (never the primary privacy boundary).
var secretRedactRE = regexp.MustCompile(`(?i)(-----BEGIN [A-Z0-9 ]+PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]+PRIVATE KEY-----|ghp_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|glpat-[A-Za-z0-9_\-]{20,}|xox[baprs]-[A-Za-z0-9\-]{10,}|(?:AKIA|ASIA)[0-9A-Z]{16}|Bearer\s+[A-Za-z0-9._\-]{16,}|\$(?:1|2[aby]|5|6|y)\$[A-Za-z0-9./$=_+-]{16,})`)

// SecureObsHostExport is LASA's local, standalone, explicitly invoked,
// field-allowlisted JSON export renderer for future SecureObs ingestion.
// Every resource collection uses a dedicated export struct rather than raw
// internal domain structs.
//
// NOTE: This produces a local versioned JSON document (`lasa.secureobs-host/v1`);
// LASA does not include an automatic network upload client and requires no
// SecureObs account or API key.
type SecureObsHostExport struct {
	Schema              string                    `json:"schema"`
	SnapshotCompletedAt time.Time                 `json:"snapshot_completed_at"`
	ScannerVersion      string                    `json:"scanner_version"`
	ScanID              string                    `json:"scan_id"`
	OS                  string                    `json:"os"` // linux, windows, darwin
	Architecture        string                    `json:"architecture"`
	HostID              string                    `json:"host_id"`
	Distribution        string                    `json:"distribution,omitempty"`
	Kernel              string                    `json:"kernel,omitempty"`
	Environment         string                    `json:"environment,omitempty"`
	Profile             string                    `json:"profile"`
	ScanComplete        bool                      `json:"scan_complete"`
	PostureSummary      SecureObsPostureSummary   `json:"posture_summary"`
	Controls            []SecureObsControlExport  `json:"controls,omitempty"`
	Findings            []SecureObsFindingExport  `json:"findings,omitempty"`
	Vulnerabilities     []SecureObsVulnExport     `json:"vulnerabilities,omitempty"`
	Packages            []SecureObsPackageExport  `json:"packages,omitempty"`
	Coverage            []SecureObsCoverageExport `json:"coverage,omitempty"`
	GraphSummary        SecureObsGraphSummary     `json:"graph_summary"`
	Limitations         []string                  `json:"limitations,omitempty"`
}

// SecureObsControlExport is a dedicated field-allowlisted control export record.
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

// SecureObsFindingExport is a dedicated field-allowlisted finding export record.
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

// SecureObsPackageExport is a dedicated field-allowlisted software inventory record.
type SecureObsPackageExport struct {
	Name    string `json:"name"`
	Version string `json:"version"`
	Arch    string `json:"arch,omitempty"`
	Manager string `json:"manager"`
	Distro  string `json:"distro,omitempty"`
	Release string `json:"release,omitempty"`
}

// SecureObsVulnExport is a dedicated field-allowlisted vulnerability export record.
type SecureObsVulnExport struct {
	ID               string  `json:"id"`
	Package          string  `json:"package"`
	InstalledVersion string  `json:"installed_version"`
	FixedVersion     string  `json:"fixed_version,omitempty"`
	Distro           string  `json:"distro"`
	Ecosystem        string  `json:"ecosystem"`
	Severity         string  `json:"severity"`
	AdvisorySource   string  `json:"advisory_source"`
	ContextPriority  int     `json:"context_priority,omitempty"`
	RuntimeState     string  `json:"runtime_state,omitempty"`
	KnownExploited   bool    `json:"known_exploited,omitempty"`
	EPSSScore        float64 `json:"epss_score,omitempty"`
	RestartRequired  bool    `json:"restart_required,omitempty"`
	Summary          string  `json:"summary,omitempty"`
}

// SecureObsCoverageExport is a dedicated field-allowlisted collector coverage record.
type SecureObsCoverageExport struct {
	Collector    string `json:"collector"`
	Version      string `json:"version"`
	Attempted    int    `json:"attempted"`
	Successful   int    `json:"successful"`
	Skipped      int    `json:"skipped"`
	Unsupported  int    `json:"unsupported"`
	Inconclusive int    `json:"inconclusive"`
	Complete     bool   `json:"complete"`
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
	clean = domain.ScrubText(clean)
	return strings.Map(func(r rune) rune {
		if r < 0x20 && r != '\n' && r != '\t' {
			return -1
		}
		return r
	}, clean)
}

// ValidateSecureObsExport enforces required schema invariants on a SecureObsHostExport.
func ValidateSecureObsExport(exp SecureObsHostExport) error {
	if exp.Schema != SecureObsExportSchema {
		return fmt.Errorf("unexpected SecureObs export schema %q", exp.Schema)
	}
	if exp.HostID == "" || exp.ScanID == "" || exp.OS == "" {
		return fmt.Errorf("SecureObs export requires non-empty host_id, scan_id, and os")
	}
	nodeIDs := make(map[string]bool, len(exp.GraphSummary.Nodes))
	for _, n := range exp.GraphSummary.Nodes {
		nodeIDs[n.ID] = true
	}
	for _, e := range exp.GraphSummary.Edges {
		if !nodeIDs[e.From] || !nodeIDs[e.To] {
			return fmt.Errorf("exported graph edge %s -> %s references missing node", e.From, e.To)
		}
	}
	return nil
}

// BuildSecureObsExport constructs a deterministic, field-allowlisted,
// privacy-sanitized SecureObsHostExport from a Snapshot without network calls.
func BuildSecureObsExport(s domain.Snapshot) SecureObsHostExport {
	s = domain.SanitizeSnapshot(s)
	exp := SecureObsHostExport{
		Schema:              SecureObsExportSchema,
		SnapshotCompletedAt: s.Completed,
		ScannerVersion:      sanitizeExportText(s.ScannerVersion),
		ScanID:              sanitizeExportText(s.ScanID),
		OS:                  sanitizeExportText(s.Host.OS),
		Architecture:        sanitizeExportText(s.Host.Architecture),
		HostID:              sanitizeExportText(s.Host.ID),
		Distribution:        sanitizeExportText(s.Host.Distribution),
		Kernel:              sanitizeExportText(s.Host.Kernel),
		Profile:             sanitizeExportText(s.Profile),
		ScanComplete:        s.Complete,
		GraphSummary: SecureObsGraphSummary{
			NodeCount: len(s.Graph.Nodes),
			EdgeCount: len(s.Graph.Edges),
		},
	}
	for _, c := range s.ControlResults {
		var sanitizedRO []domain.ResourceOutcome
		for _, ro := range c.ResourceOutcomes {
			ro.ResourceName = sanitizeExportText(ro.ResourceName)
			ro.Actual = sanitizeExportText(ro.Actual)
			ro.Reason = sanitizeExportText(ro.Reason)
			sanitizedRO = append(sanitizedRO, ro)
		}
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
			ResourceOutcomes: sanitizedRO,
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
	for _, p := range s.Packages {
		exp.Packages = append(exp.Packages, SecureObsPackageExport{
			Name:    sanitizeExportText(p.Name),
			Version: sanitizeExportText(p.Version),
			Arch:    sanitizeExportText(p.Arch),
			Manager: sanitizeExportText(p.Manager),
			Distro:  sanitizeExportText(p.Distro),
			Release: sanitizeExportText(p.Release),
		})
	}
	for _, v := range s.Vulnerabilities {
		exp.Vulnerabilities = append(exp.Vulnerabilities, SecureObsVulnExport{
			ID:               sanitizeExportText(v.ID),
			Package:          sanitizeExportText(v.Package),
			InstalledVersion: sanitizeExportText(v.InstalledVersion),
			FixedVersion:     sanitizeExportText(v.FixedVersion),
			Distro:           sanitizeExportText(v.Distro),
			Ecosystem:        sanitizeExportText(v.Ecosystem),
			Severity:         sanitizeExportText(v.Severity),
			AdvisorySource:   sanitizeExportText(v.AdvisorySource),
			ContextPriority:  v.ContextPriority,
			RuntimeState:     sanitizeExportText(v.RuntimeState),
			KnownExploited:   v.KnownExploited,
			EPSSScore:        v.EPSSScore,
			RestartRequired:  v.RestartRequired,
			Summary:          sanitizeExportText(v.Summary),
		})
	}
	for _, cov := range s.Coverage {
		exp.Coverage = append(exp.Coverage, SecureObsCoverageExport{
			Collector:    sanitizeExportText(cov.Collector),
			Version:      sanitizeExportText(cov.Version),
			Attempted:    cov.Attempted,
			Successful:   cov.Successful,
			Skipped:      cov.Skipped,
			Unsupported:  cov.Unsupported,
			Inconclusive: cov.Inconclusive,
			Complete:     cov.Complete,
		})
	}
	if s.Platform != nil {
		exp.Environment = sanitizeExportText(s.Platform.Environment)
		for _, lim := range s.Platform.Limitations {
			exp.Limitations = append(exp.Limitations, sanitizeExportText(lim))
		}
	}
	if s.Assessment != nil {
		exp.PostureSummary = SecureObsPostureSummary{
			Baseline:            sanitizeExportText(s.Assessment.Baseline),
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
			exp.PostureSummary.PrivilegeScope = sanitizeExportText(s.Assessment.AssuranceMetrics.PrivilegeScope)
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

// RenderSecureObsJSON marshals and validates BuildSecureObsExport deterministically.
func RenderSecureObsJSON(s domain.Snapshot) ([]byte, error) {
	exp := BuildSecureObsExport(s)
	if err := ValidateSecureObsExport(exp); err != nil {
		return nil, err
	}
	return json.MarshalIndent(exp, "", "  ")
}
