package netsec

import (
	"strings"
	"time"

	"github.com/jasonachkar/lasa/internal/domain"
)

type hostOutcome struct {
	status   domain.ControlStatus
	severity string
}

func filteredHostTotals(rows []hostOutcome, f PostureFilter) HostControlTotals {
	var t HostControlTotals
	for _, row := range rows {
		if f.Outcome != "" && !strings.EqualFold(f.Outcome, string(row.status)) || f.Severity != "" && !strings.EqualFold(f.Severity, row.severity) || f.EvidenceStatus != "" {
			continue
		}
		switch row.status {
		case domain.ControlPass:
			t.Passed++
		case domain.ControlFail:
			t.Failed++
		case domain.ControlUnknown:
			t.Unknown++
		case domain.ControlError:
			t.Errors++
		case domain.ControlNotApplicable:
			t.NotApplicable++
		default:
			t.NotAssessed++
		}
	}
	return t
}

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
		if filter.Outcome != "" && !strings.EqualFold(filter.Outcome, string(domain.ControlFail)) || filter.EvidenceStatus != "" {
			continue
		}
		if filter.Severity != "" && !strings.EqualFold(f.Severity, filter.Severity) {
			continue
		}
		if len(f.AssetIDs) == 0 {
			findings = append(findings, f)
			continue
		}
		keep := true
		for _, id := range f.AssetIDs {
			if !allowed[id] {
				keep = false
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
				if filter.Severity != "" || filter.Outcome != "" || filter.EvidenceStatus != "" {
					tot = filteredHostTotals(env.hostOutcomes[id], filter)
				}
				out.hostControlsByAsset[id] = tot
				out.HostControls.NotAssessed += tot.NotAssessed
				out.HostControls.Passed += tot.Passed
				out.HostControls.Failed += tot.Failed
				out.HostControls.Unknown += tot.Unknown
				out.HostControls.NotApplicable += tot.NotApplicable
				out.HostControls.Errors += tot.Errors
			}
		}
	}
	if len(assets) != len(env.Assets) {
		out.receipt = nil
		used := map[string]bool{}
		for _, a := range assets {
			for _, id := range a.Segments {
				used[id] = true
			}
		}
		out.Segments = nil
		for _, s := range env.Segments {
			if used[s.ID] {
				out.Segments = append(out.Segments, s)
			}
		}
		attachCrossAssetResults(&out)
	}
	if filter.Outcome != "" || filter.Severity != "" || filter.EvidenceStatus != "" {
		var visible []CrossAssetResult
		for _, r := range out.CrossAssetResults {
			if filter.Outcome != "" && !strings.EqualFold(filter.Outcome, string(r.Status)) || filter.Severity != "" && !strings.EqualFold(filter.Severity, exportCrossSpecs[r.ControlID].Severity) || filter.EvidenceStatus != "" {
				continue
			}
			visible = append(visible, r)
		}
		out.CrossAssetResults = visible
	}
	return out
}
