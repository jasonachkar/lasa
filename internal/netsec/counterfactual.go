package netsec

import (
	"fmt"
	"slices"
)

// ChangeKind enumerates read-only counterfactual defensive improvements.
type ChangeKind string

const (
	ChangeSegmentZone         ChangeKind = "segment_zone"
	ChangeRestrictAdminTrust  ChangeKind = "restrict_admin_trust"
	ChangeIsolateUnmanaged    ChangeKind = "isolate_unmanaged"
	ChangeRequireStrongCrypto ChangeKind = "require_strong_crypto"
)

// CounterfactualChange describes one hypothetical defensive change to simulate.
type CounterfactualChange struct {
	Kind      ChangeKind `json:"kind"`
	AssetID   string     `json:"asset_id,omitempty"`
	TargetID  string     `json:"target_id,omitempty"`
	SegmentID string     `json:"segment_id,omitempty"`
	Note      string     `json:"note,omitempty"`
}

// CounterfactualResult reports before/after hypothetical exposure deltas.
// It NEVER modifies any live host, firewall, or device configuration.
type CounterfactualResult struct {
	Simulated                bool                   `json:"simulated"` // Always true
	AppliedChanges           []CounterfactualChange `json:"applied_changes"`
	BeforeFindingsCount      int                    `json:"before_findings_count"`
	AfterFindingsCount       int                    `json:"after_findings_count"`
	FindingsReduced          int                    `json:"findings_reduced"`
	BeforeStrongImpactAssets int                    `json:"before_strong_impact_assets,omitempty"`
	AfterStrongImpactAssets  int                    `json:"after_strong_impact_assets,omitempty"`
	Summary                  string                 `json:"summary"`
}

// SimulateCounterfactual applies changes solely to an in-memory clone of env
// and computes before/after segmentation finding and hypothetical blast-radius deltas.
func SimulateCounterfactual(env Environment, sourceAssetID string, changes []CounterfactualChange) CounterfactualResult {
	beforeEnv := cloneEnvironment(env)
	beforeFindings := AnalyzeSegmentation(&beforeEnv)
	beforeStrong := 0
	if sourceAssetID != "" {
		if r, err := AnalyzeCompromiseImpact(beforeEnv, sourceAssetID, ImpactOptions{}); err == nil {
			beforeStrong = r.StrongCount
		}
	}

	afterEnv := applyChanges(cloneEnvironment(env), changes)

	afterFindings := AnalyzeSegmentation(&afterEnv)
	afterStrong := 0
	if sourceAssetID != "" {
		if r, err := AnalyzeCompromiseImpact(afterEnv, sourceAssetID, ImpactOptions{}); err == nil {
			afterStrong = r.StrongCount
		}
	}

	reduced := len(beforeFindings) - len(afterFindings)
	if reduced < 0 {
		reduced = 0
	}
	return CounterfactualResult{
		Simulated:                true,
		AppliedChanges:           changes,
		BeforeFindingsCount:      len(beforeFindings),
		AfterFindingsCount:       len(afterFindings),
		FindingsReduced:          reduced,
		BeforeStrongImpactAssets: beforeStrong,
		AfterStrongImpactAssets:  afterStrong,
		Summary: fmt.Sprintf(
			"SIMULATION ONLY (no live changes made): %d change(s) reduced segmentation findings from %d to %d (-%d) and strong hypothetical impact targets from %d to %d.",
			len(changes), len(beforeFindings), len(afterFindings), reduced, beforeStrong, afterStrong,
		),
	}
}

// applyChanges edits the supplied clone and returns it.
func applyChanges(afterEnv Environment, changes []CounterfactualChange) Environment {
	for _, ch := range changes {
		switch ch.Kind {
		case ChangeSegmentZone:
			// Block traffic involving the asset, or every asset in the segment.
			moved := map[string]bool{}
			for _, a := range afterEnv.Assets {
				if a.ID == ch.AssetID || ch.SegmentID != "" && slices.Contains(a.Segments, ch.SegmentID) {
					moved[a.ID] = true
				}
			}
			for i := range afterEnv.Connections {
				c := &afterEnv.Connections[i]
				if moved[c.SourceAssetID] || moved[c.DestAssetID] {
					c.State = ConnBlockedByPolicy
					c.Isolation = EvVerifiedStrong
				}
			}
			for i := range afterEnv.Assets {
				if moved[afterEnv.Assets[i].ID] {
					afterEnv.Assets[i].Segments = []string{"isolated-vlan"}
				}
			}
		case ChangeRestrictAdminTrust:
			for i := range afterEnv.Relationships {
				r := &afterEnv.Relationships[i]
				if adminRelationship(r.Type) && (ch.AssetID == "" || r.FromAssetID == ch.AssetID) && (ch.TargetID == "" || r.ToAssetID == ch.TargetID) {
					r.Mitigated = true
					r.MitigationNote = "counterfactual: restricted admin trust boundary"
				}
			}
			for i := range afterEnv.Connections {
				c := &afterEnv.Connections[i]
				if c.IsAdminPlane && (ch.AssetID == "" || c.SourceAssetID == ch.AssetID) && (ch.TargetID == "" || c.DestAssetID == ch.TargetID) {
					c.State = ConnBlockedByPolicy
				}
			}
		case ChangeIsolateUnmanaged:
			for i := range afterEnv.Assets {
				if afterEnv.Assets[i].Enrollment == EnrollmentUnverified || afterEnv.Assets[i].Class == AssetUnmanaged || afterEnv.Assets[i].Class == AssetIoTDevice {
					afterEnv.Assets[i].Segments = []string{"isolated-iot"}
				}
			}
		case ChangeRequireStrongCrypto:
			for i := range afterEnv.Connections {
				c := &afterEnv.Connections[i]
				if (ch.AssetID == "" || c.SourceAssetID == ch.AssetID) && (ch.TargetID == "" || c.DestAssetID == ch.TargetID) {
					c.TransportSecurity = EvVerifiedStrong
					c.EndpointAuth = EvVerifiedStrong
				}
			}
		}
	}
	return afterEnv
}
