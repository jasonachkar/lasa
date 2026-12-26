package netsec

import (
	"context"
	"fmt"
	"sort"
	"time"
)

const (
	DefaultImpactDepth  = 4
	HardImpactDepth     = 10
	DefaultImpactAssets = 200
	HardImpactAssets    = 2000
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
	SourceAssetID    string          `json:"source_asset_id"`
	Hypothetical     bool            `json:"hypothetical"` // Always true
	Disclaimer       string          `json:"disclaimer"`
	Affected         []AffectedAsset `json:"affected"`
	StrongCount      int             `json:"strong_count"`
	ConditionalCnt   int             `json:"conditional_count"`
	ProtectedCount   int             `json:"protected_count"`
	UnknownCount     int             `json:"unknown_count"`
	Truncated        bool            `json:"truncated,omitempty"`
	TruncationReason string          `json:"truncation_reason,omitempty"`
}

type impactEdge struct {
	to      string
	label   string
	tier    ImpactTier
	reach   string
	auth    string
	contain string
	action  string
}

// AnalyzeCompromiseImpact performs bounded, cycle-safe, strictly read-only
// defensive blast-radius analysis. It never executes actions against any asset
// and never generates exploit sequences, payloads, or intrusion commands.
func AnalyzeCompromiseImpact(env Environment, sourceAssetID string, opts ImpactOptions) (CompromiseImpactReport, error) {
	return AnalyzeCompromiseImpactContext(context.Background(), env, sourceAssetID, opts)
}

// AnalyzeCompromiseImpactContext evaluates alternative paths and keeps the
// strongest supported defensive exposure for each asset.
func AnalyzeCompromiseImpactContext(ctx context.Context, env Environment, sourceAssetID string, opts ImpactOptions) (CompromiseImpactReport, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if opts.MaxDepth <= 0 {
		opts.MaxDepth = DefaultImpactDepth
	}
	if opts.MaxDepth > HardImpactDepth {
		opts.MaxDepth = HardImpactDepth
	}
	if opts.MaxAssets <= 0 {
		opts.MaxAssets = DefaultImpactAssets
	}
	if opts.MaxAssets > HardImpactAssets {
		opts.MaxAssets = HardImpactAssets
	}
	assetByID := make(map[string]Asset, len(env.Assets))
	for _, a := range env.Assets {
		assetByID[a.ID] = a
	}
	if _, ok := assetByID[sourceAssetID]; !ok {
		return CompromiseImpactReport{}, fmt.Errorf("source asset %q not found in environment", sourceAssetID)
	}

	now := env.GeneratedAt
	if now.IsZero() {
		now = time.Now().UTC()
	}
	adj := buildImpactGraph(env, now)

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
	}
	best := map[string]AffectedAsset{}
	queue := []queueItem{{id: sourceAssetID, depth: 0, tier: ImpactStrongTrustDependency, path: []string{sourceAssetID}}}
	expansions := 0
	maxExpansions := opts.MaxAssets * opts.MaxDepth * 4
	if maxExpansions < 64 {
		maxExpansions = 64
	}

	for len(queue) > 0 {
		if err := ctx.Err(); err != nil {
			report.Truncated = true
			report.TruncationReason = "analysis canceled"
			break
		}
		cur := queue[0]
		queue = queue[1:]
		if cur.depth >= opts.MaxDepth {
			continue
		}
		for _, e := range adj[cur.id] {
			expansions++
			if expansions > maxExpansions {
				report.Truncated = true
				report.TruncationReason = "graph expansion budget exceeded"
				queue = nil
				break
			}
			dst, ok := assetByID[e.to]
			if !ok {
				report.Truncated = true
				if report.TruncationReason == "" {
					report.TruncationReason = "relationship referenced a missing asset"
				}
				continue
			}
			if dst.Enrollment == EnrollmentRevoked {
				continue
			}
			effTier := pathImpact(cur.tier, e.tier)
			if dst.Stale && tierSeverity(effTier) > tierSeverity(ImpactInsufficientEvidence) {
				effTier = ImpactInsufficientEvidence
			}
			nextPath := append(append([]string(nil), cur.path...), e.label, e.to)
			candidate := AffectedAsset{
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
			prev, seen := best[dst.ID]
			if seen && (tierSeverity(candidate.Tier) < tierSeverity(prev.Tier) || (tierSeverity(candidate.Tier) == tierSeverity(prev.Tier) && candidate.HopDepth >= prev.HopDepth)) {
				continue
			}
			if !seen && len(best) >= opts.MaxAssets {
				report.Truncated = true
				report.TruncationReason = "affected-asset budget exceeded"
				continue
			}
			best[dst.ID] = candidate
			queue = append(queue, queueItem{id: dst.ID, depth: cur.depth + 1, tier: effTier, path: nextPath})
		}
	}

	ids := make([]string, 0, len(best))
	for id := range best {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	for _, id := range ids {
		aff := best[id]
		report.Affected = append(report.Affected, aff)
		switch aff.Tier {
		case ImpactStrongTrustDependency:
			report.StrongCount++
		case ImpactConditionalExposure:
			report.ConditionalCnt++
		case ImpactProtectedByControls:
			report.ProtectedCount++
		default:
			report.UnknownCount++
		}
	}
	return report, nil
}

func buildImpactGraph(env Environment, now time.Time) map[string][]impactEdge {
	adj := map[string][]impactEdge{}
	for _, r := range env.Relationships {
		e := impactEdge{to: r.ToAssetID, label: r.Type, reach: r.EvidenceSource, auth: "unverified"}
		stale := !r.ExpiresAt.IsZero() && now.After(r.ExpiresAt)
		switch {
		case stale:
			e.tier = ImpactInsufficientEvidence
			e.contain = "relationship evidence is stale"
			e.action = "Refresh authorized relationship evidence before treating this boundary as current."
		case r.Mitigated:
			e.tier = ImpactInsufficientEvidence
			e.contain = "imported mitigated flag is not verified protection"
			e.action = "Collect verified boundary-control evidence; do not treat a manual mitigated flag as protection."
		default:
			switch r.Type {
			case "managed_by", "authorized_to_access", "runs_as", "admin_trust", "identity_provider":
				e.tier = ImpactStrongTrustDependency
				e.contain = "no verified boundary restricting cross-asset trust"
				e.action = "Review cross-asset trust scope; require phishing-resistant MFA and per-resource authorization."
			case "depends_on", "hosted_by", "backup_target", "shared_storage", "hypervisor", "container_host", "vpn", "shared_management":
				e.tier = ImpactConditionalExposure
				e.contain = "dependent on upstream access controls"
				e.action = "Enforce network segmentation and immutable/isolated backup controls."
			case "protected_by", "restricted_by":
				e.tier = ImpactInsufficientEvidence
				e.contain = "boundary control is declared without verified enforcement evidence"
				e.action = "Verify the declared boundary control with authorized policy evidence."
			default:
				e.tier = ImpactInsufficientEvidence
				e.contain = "relationship observed without verified authz policy"
				e.action = "Collect authorized policy evidence for this boundary."
			}
		}
		adj[r.FromAssetID] = append(adj[r.FromAssetID], e)
	}
	for _, c := range env.Connections {
		e := impactEdge{
			to:    c.DestAssetID,
			label: string(c.Kind) + ":" + c.Service,
			reach: string(c.State),
			auth:  string(c.EndpointAuth),
		}
		switch {
		case c.State == ConnBlockedByPolicy && c.Isolation == EvVerifiedStrong:
			e.tier = ImpactProtectedByControls
			e.contain = "blocked by verified firewall/segmentation policy"
			e.action = "Preserve verified deny policy."
		case c.State == ConnBlockedByPolicy:
			e.tier = ImpactInsufficientEvidence
			e.contain = "blocked state lacks verified isolation evidence"
			e.action = "Collect verified firewall or segmentation evidence before treating this path as blocked."
		case c.IsAdminPlane && (c.TransportSecurity == EvVerifiedWeak || c.EndpointAuth == EvVerifiedWeak):
			e.tier = ImpactStrongTrustDependency
			e.contain = "weak admin-plane transport/auth boundary"
			e.action = "Isolate management plane and enforce encrypted authenticated access."
		case c.State == ConnObserved || c.State == ConnVerifiedPolicyReachable || c.State == ConnConfigured:
			if c.Isolation == EvVerifiedStrong && c.EndpointAuth == EvVerifiedStrong && c.Authorization == EvVerifiedStrong && c.TransportSecurity == EvVerifiedStrong {
				e.tier = ImpactProtectedByControls
				e.contain = "verified isolation, authorization, authentication and transport controls"
				e.action = "Continue monitoring authz and endpoint posture."
			} else if c.TransportSecurity == EvVerifiedStrong && c.EndpointAuth == EvVerifiedStrong {
				e.tier = ImpactConditionalExposure
				e.contain = "authentication and encryption are insufficient without verified authorization and boundary policy"
				e.action = "Verify per-resource authorization and restrict lateral network reachability."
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
	for from, edges := range adj {
		sort.Slice(edges, func(i, j int) bool {
			if edges[i].to != edges[j].to {
				return edges[i].to < edges[j].to
			}
			return edges[i].label < edges[j].label
		})
		adj[from] = dedupeImpactEdges(edges)
	}
	return adj
}

func dedupeImpactEdges(edges []impactEdge) []impactEdge {
	seen := map[string]bool{}
	var out []impactEdge
	for _, e := range edges {
		key := e.to + "|" + e.label
		if seen[key] {
			continue
		}
		seen[key] = true
		out = append(out, e)
	}
	return out
}

func tierSeverity(t ImpactTier) int {
	switch t {
	case ImpactStrongTrustDependency:
		return 3
	case ImpactConditionalExposure:
		return 2
	case ImpactInsufficientEvidence:
		return 1
	default:
		return 0
	}
}

func pathImpact(parent, edgeTier ImpactTier) ImpactTier {
	if parent == ImpactProtectedByControls {
		return ImpactProtectedByControls
	}
	return edgeTier
}
