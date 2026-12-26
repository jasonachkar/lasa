package netsec

import "fmt"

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

	afterEnv := cloneEnvironment(env)
	for _, ch := range changes {
		switch ch.Kind {
		case ChangeSegmentZone:
			// Block cross-zone traffic involving SegmentID or AssetID.
			for i := range afterEnv.Connections {
				c := &afterEnv.Connections[i]
				if c.SourceAssetID == ch.AssetID || c.DestAssetID == ch.AssetID {
					c.State = ConnBlockedByPolicy
					c.Isolation = EvVerifiedStrong
				}
			}
			if ch.AssetID != "" {
				for i := range afterEnv.Assets {
					if afterEnv.Assets[i].ID == ch.AssetID {
						afterEnv.Assets[i].Segments = []string{"isolated-vlan"}
					}
				}
			}
		case ChangeRestrictAdminTrust:
			for i := range afterEnv.Relationships {
				r := &afterEnv.Relationships[i]
				if (ch.AssetID == "" || r.FromAssetID == ch.AssetID) && (ch.TargetID == "" || r.ToAssetID == ch.TargetID) {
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
				if ch.AssetID == "" || c.SourceAssetID == ch.AssetID || c.DestAssetID == ch.TargetID {
					c.TransportSecurity = EvVerifiedStrong
					c.EndpointAuth = EvVerifiedStrong
				}
			}
		}
	}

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

func cloneEnvironment(env Environment) Environment {
	cp := env
	cp.Assets = make([]Asset, len(env.Assets))
	for i, a := range env.Assets {
		a.Segments = append([]string(nil), a.Segments...)
		a.Interfaces = append([]NetworkInterface(nil), a.Interfaces...)
		cp.Assets[i] = a
	}
	cp.Segments = append([]NetworkSegment(nil), env.Segments...)
	cp.Connections = append([]ConnectionRecord(nil), env.Connections...)
	cp.Relationships = append([]TrustRelationship(nil), env.Relationships...)
	return cp
}
