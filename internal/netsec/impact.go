package netsec

import (
	"fmt"
	"sort"
)

// ImpactTier classifies defensive hypothetical compromise impact conservatively.
// It NEVER claims actual compromise or produces exploit steps/payloads.
type ImpactTier string

const (
	ImpactStrongTrustDependency ImpactTier = "strong_trust_dependency"
	ImpactConditionalExposure   ImpactTier = "conditional_exposure"
	ImpactProtectedByControls   ImpactTier = "protected_by_controls"
	ImpactInsufficientEvidence  ImpactTier = "insufficient_evidence"
)

// ImpactOptions bounds cycle-safe read-only graph traversal.
type ImpactOptions struct {
	MaxDepth  int
	MaxAssets int
}

// AffectedAsset describes one authorized asset potentially affected under the
// hypothetical scenario, preserving distinct evidence dimensions.
type AffectedAsset struct {
	AssetID          string     `json:"asset_id"`
	Class            AssetClass `json:"class"`
	Tier             ImpactTier `json:"tier"`
	HopDepth         int        `json:"hop_depth"`
	RelationshipPath []string   `json:"relationship_path"`
	Reachability     string     `json:"reachability"`
	AuthStatus       string     `json:"auth_status"`
	Containment      string     `json:"containment"`
	Explanation      string     `json:"explanation"`
	DefensiveAction  string     `json:"defensive_action"`
}

// CompromiseImpactReport answers the read-only defensive question:
// "If this asset were hypothetically compromised, which other authorized assets
// might be affected, and which controls reduce that exposure?"
type CompromiseImpactReport struct {
	SourceAssetID  string          `json:"source_asset_id"`
	Hypothetical   bool            `json:"hypothetical"` // Always true
	Disclaimer     string          `json:"disclaimer"`
	Affected       []AffectedAsset `json:"affected"`
	StrongCount    int             `json:"strong_count"`
	ConditionalCnt int             `json:"conditional_count"`
	ProtectedCount int             `json:"protected_count"`
	UnknownCount   int             `json:"unknown_count"`
	Truncated      bool            `json:"truncated,omitempty"`
}

// AnalyzeCompromiseImpact performs bounded, cycle-safe, strictly read-only
// defensive blast-radius analysis. It never executes actions against any asset
// and never generates exploit sequences, payloads, or intrusion commands.
func AnalyzeCompromiseImpact(env Environment, sourceAssetID string, opts ImpactOptions) (CompromiseImpactReport, error) {
	if opts.MaxDepth <= 0 {
		opts.MaxDepth = 4
	}
	if opts.MaxAssets <= 0 {
		opts.MaxAssets = 200
	}
	assetByID := make(map[string]Asset, len(env.Assets))
	for _, a := range env.Assets {
		assetByID[a.ID] = a
	}
	if _, ok := assetByID[sourceAssetID]; !ok {
		return CompromiseImpactReport{}, fmt.Errorf("source asset %q not found in environment", sourceAssetID)
	}

	type edge struct {
		to      string
		label   string
		tier    ImpactTier
		reach   string
		auth    string
		contain string
		action  string
	}
	adj := map[string][]edge{}

	// 1. Add trust relationships (admin, storage, hosting, dependencies).
	for _, r := range env.Relationships {
		e := edge{
			to:    r.ToAssetID,
			label: r.Type,
			reach: r.EvidenceSource,
			auth:  "unverified",
		}
		if r.Mitigated {
			e.tier = ImpactProtectedByControls
			e.contain = "mitigated: " + r.MitigationNote
			e.action = "Maintain and periodically verify existing boundary control."
		} else {
			switch r.Type {
			case "managed_by", "authorized_to_access", "runs_as":
				e.tier = ImpactStrongTrustDependency
				e.contain = "no verified boundary restricting cross-asset trust"
				e.action = "Review cross-asset trust scope; require phishing-resistant MFA and per-resource authorization."
			case "depends_on", "hosted_by", "backup_target":
				e.tier = ImpactConditionalExposure
				e.contain = "dependent on upstream access controls"
				e.action = "Enforce network segmentation and immutable/isolated backup controls."
			default:
				e.tier = ImpactInsufficientEvidence
				e.contain = "relationship observed without verified authz policy"
				e.action = "Collect authorized policy evidence for this boundary."
			}
		}
		adj[r.FromAssetID] = append(adj[r.FromAssetID], e)
	}

	// 2. Add connections conservatively (connectivity alone != guaranteed compromise).
	for _, c := range env.Connections {
		e := edge{
			to:    c.DestAssetID,
			label: string(c.Kind) + ":" + c.Service,
			reach: string(c.State),
			auth:  string(c.EndpointAuth),
		}
		switch {
		case c.State == ConnBlockedByPolicy:
			e.tier = ImpactProtectedByControls
			e.contain = "blocked by verified firewall/segmentation policy"
			e.action = "Preserve verified deny policy."
		case c.IsAdminPlane && (c.TransportSecurity == EvVerifiedWeak || c.EndpointAuth == EvVerifiedWeak):
			e.tier = ImpactStrongTrustDependency
			e.contain = "weak admin-plane transport/auth boundary"
			e.action = "Isolate management plane and enforce encrypted authenticated access."
		case c.State == ConnObserved || c.State == ConnVerifiedPolicyReachable:
			if c.Isolation == EvVerifiedStrong && c.EndpointAuth == EvVerifiedStrong {
				e.tier = ImpactProtectedByControls
				e.contain = "isolated with verified strong endpoint authentication"
				e.action = "Continue monitoring authz and endpoint posture."
			} else {
				e.tier = ImpactConditionalExposure
				e.contain = "conditional on endpoint authentication and service authorization"
				e.action = "Verify per-resource authorization and restrict lateral network reachability."
			}
		default:
			e.tier = ImpactInsufficientEvidence
			e.contain = "insufficient reachability/policy evidence"
			e.action = "Import authorized firewall/router policy to establish reachability."
		}
		adj[c.SourceAssetID] = append(adj[c.SourceAssetID], e)
	}

	report := CompromiseImpactReport{
		SourceAssetID: sourceAssetID,
		Hypothetical:  true,
		Disclaimer:    "HYPOTHETICAL DEFENSIVE ANALYSIS: This report does NOT assert that the selected asset is compromised or that reachable assets will be compromised. It models potential impact across documented trust and connection boundaries only.",
	}

	type queueItem struct {
		id    string
		depth int
		tier  ImpactTier
		path  []string
		edge  edge
	}
	visited := map[string]bool{sourceAssetID: true}
	queue := []queueItem{{id: sourceAssetID, depth: 0, tier: ImpactStrongTrustDependency, path: []string{sourceAssetID}}}

	for len(queue) > 0 {
		cur := queue[0]
		queue = queue[1:]
		if cur.depth >= opts.MaxDepth {
			continue
		}
		edges := adj[cur.id]
		sort.Slice(edges, func(i, j int) bool { return edges[i].to < edges[j].to })
		for _, e := range edges {
			if visited[e.to] {
				continue
			}
			dst, ok := assetByID[e.to]
			if !ok {
				continue
			}
			if len(report.Affected) >= opts.MaxAssets {
				report.Truncated = true
				break
			}
			visited[e.to] = true
			effTier := weakestImpact(cur.tier, e.tier)
			nextPath := append(append([]string(nil), cur.path...), e.label, e.to)
			aff := AffectedAsset{
				AssetID:          dst.ID,
				Class:            dst.Class,
				Tier:             effTier,
				HopDepth:         cur.depth + 1,
				RelationshipPath: nextPath,
				Reachability:     e.reach,
				AuthStatus:       e.auth,
				Containment:      e.contain,
				Explanation:      fmt.Sprintf("If %s were hypothetically compromised, %s is %d hop(s) away via %s (%s).", sourceAssetID, dst.ID, cur.depth+1, e.label, effTier),
				DefensiveAction:  e.action,
			}
			report.Affected = append(report.Affected, aff)
			switch effTier {
			case ImpactStrongTrustDependency:
				report.StrongCount++
			case ImpactConditionalExposure:
				report.ConditionalCnt++
			case ImpactProtectedByControls:
				report.ProtectedCount++
			default:
				report.UnknownCount++
			}
			if effTier != ImpactProtectedByControls {
				queue = append(queue, queueItem{id: dst.ID, depth: cur.depth + 1, tier: effTier, path: nextPath, edge: e})
			}
		}
	}
	return report, nil
}

func tierSeverity(t ImpactTier) int {
	switch t {
	case ImpactStrongTrustDependency:
		return 3
	case ImpactConditionalExposure:
		return 2
	case ImpactInsufficientEvidence:
		return 1
	default: // Protected
		return 0
	}
}

func weakestImpact(parent, edgeTier ImpactTier) ImpactTier {
	if tierSeverity(edgeTier) < tierSeverity(parent) {
		return edgeTier
	}
	return parent
}
