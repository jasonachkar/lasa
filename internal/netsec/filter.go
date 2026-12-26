package netsec

import (
	"strings"
	"time"
)

// FilterEnvironment returns a copy restricted to assets matching filter.
// Statistics, findings and risk inputs derived from the result stay consistent.
func FilterEnvironment(env Environment, filter PostureFilter) Environment {
	if filter.Class == "" && filter.OSFamily == "" && filter.SegmentID == "" && filter.Enrollment == "" && filter.Owner == "" && !filter.OnlyStale && filter.Severity == "" && filter.Outcome == "" && filter.EvidenceStatus == "" {
		return env
	}
	out := env
	allowed := map[string]bool{}
	var assets []Asset
	for _, a := range env.Assets {
		if matchesFilter(a, filter) {
			assets = append(assets, a)
			allowed[a.ID] = true
		}
	}
	out.Assets = assets
	var conns []ConnectionRecord
	for _, c := range env.Connections {
		if (c.SourceAssetID == "" || allowed[c.SourceAssetID]) && (c.DestAssetID == "" || allowed[c.DestAssetID]) {
			if c.SourceAssetID == "" && c.DestAssetID == "" {
				continue
			}
			if allowed[c.SourceAssetID] || allowed[c.DestAssetID] {
				conns = append(conns, c)
			}
		}
	}
	out.Connections = conns
	var rels []TrustRelationship
	for _, r := range env.Relationships {
		if allowed[r.FromAssetID] && allowed[r.ToAssetID] {
			rels = append(rels, r)
		}
	}
	out.Relationships = rels
	var results []DeviceControlResult
	for _, r := range env.DeviceResults {
		if !allowed[r.AssetID] {
			continue
		}
		if filter.Severity != "" && !strings.EqualFold(r.Severity, filter.Severity) {
			continue
		}
		if filter.Outcome != "" && !strings.EqualFold(string(r.Status), filter.Outcome) {
			continue
		}
		if filter.EvidenceStatus != "" && !strings.EqualFold(string(r.Verification), filter.EvidenceStatus) {
			continue
		}
		results = append(results, r)
	}
	out.DeviceResults = results
	var findings []SegmentationFinding
	for _, f := range env.SegmentationFindings {
		if filter.Severity != "" && !strings.EqualFold(f.Severity, filter.Severity) {
			continue
		}
		if len(f.AssetIDs) == 0 {
			findings = append(findings, f)
			continue
		}
		keep := false
		for _, id := range f.AssetIDs {
			if allowed[id] {
				keep = true
				break
			}
		}
		if keep {
			findings = append(findings, f)
		}
	}
	out.SegmentationFindings = findings
	out.InventorySummary = SummarizeInventory(out.Assets, 72*time.Hour, env.GeneratedAt)
	out.HostControls = HostControlTotals{}
	if env.hostControlsByAsset != nil {
		out.hostControlsByAsset = map[string]HostControlTotals{}
		for id, tot := range env.hostControlsByAsset {
			if allowed[id] {
				out.hostControlsByAsset[id] = tot
				out.HostControls.Passed += tot.Passed
				out.HostControls.Failed += tot.Failed
				out.HostControls.Unknown += tot.Unknown
				out.HostControls.NotApplicable += tot.NotApplicable
				out.HostControls.Errors += tot.Errors
			}
		}
	}
	return out
}
