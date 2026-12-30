package report

import (
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"github.com/jasonachkar/lasa/internal/controlspec"
	"github.com/jasonachkar/lasa/internal/domain"
	"github.com/jasonachkar/lasa/internal/netsec"
)

const SecureObsNetworkSchema = netsec.NetworkReportSchema

// NetworkExport is the shareable JSON envelope used by network commands.
type NetworkExport struct {
	CrossAssetResults    []netsec.CrossAssetResult         `json:"cross_asset_results,omitempty"`
	DeviceResults        []netsec.DeviceControlResult      `json:"device_results,omitempty"`
	Truncated            bool                              `json:"truncated,omitempty"`
	TruncationReason     string                            `json:"truncation_reason,omitempty"`
	Schema               string                            `json:"schema"`
	Mode                 netsec.OperatingMode              `json:"mode,omitempty"`
	Scope                string                            `json:"scope,omitempty"`
	GeneratedAt          time.Time                         `json:"generated_at,omitempty"`
	Summary              any                               `json:"summary,omitempty"`
	Posture              *netsec.EnvironmentPostureSummary `json:"posture,omitempty"`
	Assets               []netsec.Asset                    `json:"assets,omitempty"`
	Connections          []netsec.ConnectionRecord         `json:"connections,omitempty"`
	Segments             []netsec.NetworkSegment           `json:"segments,omitempty"`
	Relationships        []netsec.TrustRelationship        `json:"relationships,omitempty"`
	SegmentationFindings []netsec.SegmentationFinding      `json:"segmentation_findings"`
	MissingVisibility    []string                          `json:"missing_visibility,omitempty"`
	Impact               *netsec.CompromiseImpactReport    `json:"impact,omitempty"`
	Counterfactual       *netsec.CounterfactualResult      `json:"counterfactual,omitempty"`
	TopologyRedacted     bool                              `json:"topology_redacted"`
	IncludeTopology      bool                              `json:"include_topology"`
}

func networkOptions(includeTopology, interactive bool) netsec.ExportOptions {
	return netsec.ExportOptions{IncludeTopology: includeTopology, Interactive: interactive}
}

// RenderNetworkJSON applies the centralized export policy and encodes JSON.
func RenderNetworkJSON(env netsec.Environment, includeTopology, interactive bool, payload NetworkExport) ([]byte, error) {
	opt := networkOptions(includeTopology, interactive)
	exported := netsec.ExportEnvironment(env, opt)
	payload.CrossAssetResults = exported.CrossAssetResults
	payload.DeviceResults = exported.DeviceResults
	payload.Truncated = exported.Truncated
	payload.TruncationReason = exported.TruncationReason
	payload.Schema = netsec.NetworkReportSchema
	payload.Mode = exported.Mode
	scope := strings.TrimSpace(exported.Scope)
	if scope == "" {
		scope = "local"
	}
	payload.Scope = scope
	payload.GeneratedAt = exported.GeneratedAt
	payload.TopologyRedacted = exported.TopologyRedactedDefault
	payload.IncludeTopology = includeTopology && !exported.TopologyRedactedDefault
	if payload.Summary != nil {
		payload.Summary = exported.InventorySummary
	}
	if payload.Assets != nil {
		payload.Assets = exported.Assets
	}
	if payload.Connections != nil || includeTopology || interactive {
		if opt.IncludeTopology || opt.Interactive {
			payload.Connections = exported.Connections
		} else {
			payload.Connections = nil
		}
	}
	if payload.Segments != nil {
		payload.Segments = exported.Segments
	}
	if payload.Relationships != nil || includeTopology || interactive {
		if opt.IncludeTopology || opt.Interactive {
			payload.Relationships = exported.Relationships
		} else {
			payload.Relationships = nil
		}
	}
	payload.SegmentationFindings = exported.SegmentationFindings
	if payload.SegmentationFindings == nil {
		payload.SegmentationFindings = []netsec.SegmentationFinding{}
	}
	if payload.MissingVisibility != nil {
		payload.MissingVisibility = exported.MissingVisibilityHints
	}
	if payload.Posture != nil {
		sum := netsec.SummarizePosture(exported, netsec.PostureFilter{})
		payload.Posture = &sum
	}
	if payload.Impact != nil {
		impact := netsec.ExportImpact(*payload.Impact, env, opt)
		payload.Impact = &impact
	}
	if payload.Counterfactual != nil {
		cf := netsec.ExportCounterfactual(*payload.Counterfactual, env, opt)
		payload.Counterfactual = &cf
	}
	raw, err := json.MarshalIndent(payload, "", "  ")
	if err != nil {
		return nil, err
	}
	if err := rejectSensitiveExport(raw, "network JSON"); err != nil {
		return nil, err
	}
	return raw, nil
}

// RenderNetworkSARIF exports segmentation findings without topology identifiers
// unless detailed topology is explicitly included.
func RenderNetworkSARIF(env netsec.Environment, includeTopology bool) ([]byte, error) {
	exported := netsec.ExportEnvironment(env, netsec.ExportOptions{IncludeTopology: includeTopology})
	type result struct {
		RuleID  string `json:"ruleId"`
		Level   string `json:"level"`
		Message struct {
			Text string `json:"text"`
		} `json:"message"`
	}
	results := make([]result, 0, len(exported.SegmentationFindings))
	for _, f := range exported.SegmentationFindings {
		r := result{RuleID: f.RuleID, Level: sarifLevel(f.Severity)}
		r.Message.Text = domain.ScrubText(f.Title + ": " + f.Detail)
		results = append(results, r)
	}
	doc := map[string]any{
		"version": "2.1.0",
		"$schema": "https://json.schemastore.org/sarif-2.1.0.json",
		"runs": []any{map[string]any{
			"tool":    map[string]any{"driver": map[string]any{"name": "LASA", "informationUri": "https://lasa.secureobs.com"}},
			"results": results,
		}},
	}
	raw, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		return nil, err
	}
	if err := rejectSensitiveExport(raw, "network SARIF"); err != nil {
		return nil, err
	}
	return raw, nil
}

// RenderNetworkTerminal produces a sanitized operator or shareable summary.
func RenderNetworkTerminal(lines []string, opt netsec.ExportOptions) []byte {
	var b strings.Builder
	for _, line := range lines {
		text := domain.ScrubText(line)
		if !opt.Interactive && !opt.IncludeTopology {
			text = redactTerminalIdentifiers(text)
		}
		b.WriteString(Safe(text))
		b.WriteByte('\n')
	}
	return []byte(b.String())
}

func redactTerminalIdentifiers(s string) string {
	fields := strings.Fields(s)
	for i, f := range fields {
		trim := strings.Trim(f, ".,;:()[]\"'<>")
		switch {
		case netsec.SensitiveShareableToken(trim):
			fields[i] = strings.ReplaceAll(f, trim, "redacted-address")
		case strings.Contains(trim, "/") && netsec.SensitiveShareableToken(strings.SplitN(trim, "/", 2)[0]):
			fields[i] = strings.ReplaceAll(f, trim, "redacted-range")
		}
	}
	return strings.Join(fields, " ")
}

// RenderSecureObsNetworkJSON exports a field-allowlisted network summary.
// Detailed topology is omitted unless includeTopology is explicitly true.
func RenderSecureObsNetworkJSON(env netsec.Environment, includeTopology bool) ([]byte, error) {
	exported := netsec.ExportEnvironment(env, netsec.ExportOptions{IncludeTopology: includeTopology})
	sum := netsec.SummarizePosture(exported, netsec.PostureFilter{})
	// Keep the v1 SecureObs posture closed to newly added local fields.
	// Coverage has already been calculated with all unresolved outcomes.
	sum.Errors, sum.NotAssessed, sum.NotApplicable = 0, 0, 0
	scope := strings.TrimSpace(exported.Scope)
	if scope == "" {
		scope = "local"
	}
	assets := make([]map[string]any, 0, len(exported.Assets))
	for _, a := range exported.Assets {
		assets = append(assets, map[string]any{
			"id":                   a.ID,
			"class":                a.Class,
			"classification_state": a.ClassificationState,
			"enrollment":           a.Enrollment,
			"stale":                a.Stale,
			"evidence_source":      a.EvidenceSource,
		})
	}
	doc := map[string]any{
		"schema":                    SecureObsNetworkSchema,
		"mode":                      exported.Mode,
		"generated_at":              exported.GeneratedAt,
		"scope":                     scope,
		"topology_redacted_default": exported.TopologyRedactedDefault,
		"inventory":                 exported.InventorySummary,
		"posture":                   sum,
		"assets":                    assets,
		"segments":                  exported.Segments,
		"segmentation_findings":     exported.SegmentationFindings,
		"missing_visibility_hints":  exported.MissingVisibilityHints,
	}
	// Additive to v1: older SecureObs CLIs ignore it.
	if results := secureObsCrossAsset(exported.CrossAssetResults); len(results) > 0 {
		doc["cross_asset_results"] = results
	}
	if includeTopology {
		doc["connections"] = exported.Connections
		doc["relationships"] = exported.Relationships
	}
	raw, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		return nil, err
	}
	if err := rejectSensitiveExport(raw, "SecureObs network"); err != nil {
		return nil, err
	}
	return raw, nil
}

// secureObsCrossAsset adds the catalog's title, severity and remediation to each
// redacted outcome, so SecureObs can raise a finding without its own catalog.
func secureObsCrossAsset(results []netsec.CrossAssetResult) []map[string]any {
	specs := make(map[string]controlspec.CrossAssetControlSpec, len(controlspec.CrossAssetControls))
	for _, spec := range controlspec.CrossAssetControls {
		specs[spec.ID] = spec
	}
	out := make([]map[string]any, 0, len(results))
	for _, r := range results {
		spec, ok := specs[r.ControlID]
		if !ok {
			continue
		}
		out = append(out, map[string]any{
			"control_id": r.ControlID, "status": r.Status, "reason": r.Reason, "asset_ids": r.AssetIDs,
			"severity": spec.Severity, "title": spec.Title, "remediation": spec.Remediation,
		})
	}
	return out
}

func sarifLevel(severity string) string {
	switch strings.ToLower(severity) {
	case "critical", "high":
		return "error"
	case "medium":
		return "warning"
	default:
		return "note"
	}
}

func containsSecretCanary(raw []byte) bool {
	return domain.ContainsSensitivePattern(string(raw))
}

func rejectSensitiveExport(raw []byte, kind string) error {
	if containsSecretCanary(raw) {
		return fmt.Errorf("%s export failed secret redaction", kind)
	}
	return nil
}

// ValidateNetworkFormat rejects unsupported formats instead of falling back.
func ValidateNetworkFormat(format string) error {
	switch format {
	case "terminal", "json", "html", "sarif", "secureobs":
		return nil
	default:
		return fmt.Errorf("unsupported format. Choose terminal, json, html, sarif or secureobs")
	}
}
