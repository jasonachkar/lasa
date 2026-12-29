package netsec

import (
	"sort"
	"time"

	"github.com/jasonachkar/lasa/internal/controlspec"
	"github.com/jasonachkar/lasa/internal/domain"
)

// CrossAssetResult is the explicit outcome of one declared cross-asset control.
type CrossAssetResult struct {
	ControlID string               `json:"control_id"`
	Status    domain.ControlStatus `json:"status"`
	Reason    string               `json:"reason"`
	AssetIDs  []string             `json:"asset_ids,omitempty"`
}

// EvaluateCrossAssetControls returns an explicit outcome for every declared
// cross-asset control. Absence of findings is never treated as PASS.
func EvaluateCrossAssetControls(env Environment) []CrossAssetResult {
	now := env.GeneratedAt
	if now.IsZero() {
		now = time.Now().UTC()
	}
	coverage := env.verifiedCoverage(now)
	findings := map[string][]SegmentationFinding{}
	for _, f := range AnalyzeSegmentation(&env) {
		findings[f.RuleID] = append(findings[f.RuleID], f)
	}
	assets := make(map[string]Asset, len(env.Assets))
	segments := make(map[string]NetworkSegment, len(env.Segments))
	for _, a := range env.Assets {
		assets[a.ID] = a
	}
	for _, s := range env.Segments {
		segments[s.ID] = s
	}
	var out []CrossAssetResult
	for _, spec := range controlspec.CrossAssetControls {
		id := spec.ID
		r := CrossAssetResult{ControlID: id, Status: domain.ControlUnknown, Reason: "Current signed inventory coverage is required."}
		switch id {
		case "LASA-XNET-SEG-0001", "LASA-XNET-SEG-0003", "LASA-XNET-VIS-0001", "LASA-XNET-ID-0001":
			if !coverage.Inventory {
				break
			}
			if id == "LASA-XNET-ID-0001" {
				r = identityControl(r, env.Assets)
				break
			}
			if id != "LASA-XNET-VIS-0001" && !coverage.Segments {
				r.Reason = "Segment membership is incomplete."
				break
			}
			if len(findings[id]) > 0 {
				r = failFromFindings(id, findings[id])
				break
			}
			r.Status = domain.ControlPass
			r.Reason = "The complete signed inventory meets the requirement."
		case "LASA-XNET-SEG-0002", "LASA-XNET-SEG-0004", "LASA-XNET-TRUST-0001", "LASA-XNET-TRUST-0002", "LASA-XNET-TRUST-0003", "LASA-XNET-EXP-0001":
			r = connectionControl(r, env, assets, segments, coverage, now)
		case "LASA-XNET-VIS-0002":
			r = freshnessControl(env, now)
		case "LASA-XNET-RANS-0001":
			r = backupControl(r, env, coverage, now)
		default:
			r.Status = domain.ControlError
			r.Reason = "Missing cross-asset evaluator."
		}
		out = append(out, r)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ControlID < out[j].ControlID })
	return out
}

func identityControl(r CrossAssetResult, assets []Asset) CrossAssetResult {
	seen := map[string]string{}
	missing := false
	for _, a := range assets {
		if a.StableHostID == "" {
			// Network and embedded devices have no host identity to collide.
			missing = missing || carriesHostIdentity(a.Class)
			continue
		}
		if other, ok := seen[a.StableHostID]; ok {
			r.AssetIDs = []string{other, a.ID}
			r.Status = domain.ControlFail
			r.Reason = "Two documented assets share one host identity."
			return r
		}
		seen[a.StableHostID] = a.ID
	}
	if missing {
		r.Reason = "A stable identity was missing from the signed inventory."
		return r
	}
	switch {
	case len(seen) > 0:
		r.Status = domain.ControlPass
		r.Reason = "All supplied host identities are distinct."
	case len(assets) > 0:
		r.Status = domain.ControlNotApplicable
		r.Reason = "The signed inventory holds no asset with a host identity."
	}
	return r
}

// An unclassified asset could be a cloned host, so it still needs an identity.
func carriesHostIdentity(class AssetClass) bool {
	switch class {
	case AssetRouter, AssetFirewall, AssetNetworkSwitch, AssetWirelessAP, AssetPrinter, AssetNAS, AssetNetworkStorage, AssetSecurityCamera, AssetIoTDevice, AssetMobileDevice:
		return false
	}
	return true
}

func untrustedZone(a Asset, segments map[string]NetworkSegment) bool {
	for _, id := range a.Segments {
		if s := segments[id]; s.Guest || s.Untrusted {
			return true
		}
	}
	return false
}

// Evaluate only the relationships relevant to this predicate. A strong
// storage connection is not evidence for management or guest isolation.
func connectionControl(r CrossAssetResult, env Environment, assets map[string]Asset, segments map[string]NetworkSegment, coverage PolicyCoverage, now time.Time) CrossAssetResult {
	if !coverage.Inventory {
		return r
	}
	boundary := r.ControlID == "LASA-XNET-SEG-0002" || r.ControlID == "LASA-XNET-SEG-0004"
	if boundary && !coverage.Segments {
		r.Reason = "Verified zone membership is missing."
		return r
	}
	applicable, unknown := 0, false
	for _, c := range env.Connections {
		src, dst := assets[c.SourceAssetID], assets[c.DestAssetID]
		relevant := relevantConnection(r.ControlID, c, src, dst, segments)
		if !relevant {
			continue
		}
		applicable++
		if !c.verified(now) {
			unknown = true
			continue
		}
		if c.State == ConnBlockedByPolicy && c.Isolation == EvVerifiedStrong {
			continue
		}
		if c.State != ConnVerifiedPolicyReachable && c.State != ConnObserved {
			unknown = true
			continue
		}
		violation := boundary || r.ControlID == "LASA-XNET-TRUST-0003"
		dimensions := []EvidenceState{c.TransportSecurity, c.EndpointAuth, c.Authorization, c.Isolation}
		if r.ControlID == "LASA-XNET-EXP-0001" {
			dimensions = dimensions[:1]
		}
		for _, prop := range dimensions {
			if prop == EvVerifiedWeak {
				violation = true
			} else if prop != EvVerifiedStrong {
				unknown = true
			}
		}
		if violation {
			r.Status = domain.ControlFail
			r.Reason = "A verified relationship violates the required boundary or connection policy."
			r.AssetIDs = []string{src.ID, dst.ID}
			return r
		}
	}
	if !coverage.Connections || unknown {
		r.Reason = "Coverage or security evidence for relevant connections is incomplete."
		return r
	}
	if applicable == 0 {
		if boundary {
			for _, s := range segments {
				if s.Guest || s.Untrusted {
					r.Reason = "No explicit isolation evidence for the guest or untrusted zone."
					return r
				}
			}
		}
		r.Status = domain.ControlNotApplicable
		r.Reason = "The signed inventory establishes no relevant connection class."
		return r
	}
	r.Status = domain.ControlPass
	r.Reason = "Every applicable connection has verified boundary evidence."
	return r
}

func guestToInternal(src, dst Asset, segs map[string]NetworkSegment) bool {
	srcGuest, dstInternal := false, false
	for _, id := range src.Segments {
		if seg, ok := segs[id]; ok && (seg.Guest || seg.Untrusted) {
			srcGuest = true
		}
	}
	for _, id := range dst.Segments {
		if seg, ok := segs[id]; ok && IsSensitiveSegment(seg) {
			dstInternal = true
		}
	}
	return srcGuest && dstInternal
}

// FleetMember projects only enrollment metadata from the verified coordinator.
// The private marker cannot be deserialized from a report or topology file.
type fleetReceipt struct {
	id          string
	at, expires time.Time
}

func FleetMember(id string, class AssetClass, assessed, expires time.Time) Asset {
	return Asset{ID: id, Class: class, LastAssessed: assessed, Enrollment: EnrollmentEnrolled, ClassificationState: ClassUnknown, EvidenceSource: "enrolled_fleet_registry", fleet: &fleetReceipt{id, assessed, expires}}
}

func freshnessControl(env Environment, now time.Time) CrossAssetResult {
	r := CrossAssetResult{ControlID: "LASA-XNET-VIS-0002", Status: domain.ControlUnknown, Reason: "An authenticated assessment time is required for every enrolled asset."}
	count := 0
	gap := env.Truncated
	for _, a := range env.Assets {
		if a.Enrollment != EnrollmentEnrolled {
			continue
		}
		count++
		f := a.fleet
		if f == nil || f.id != a.ID || !f.at.Equal(a.LastAssessed) || !now.Before(f.expires) || f.at.IsZero() || now.Before(f.at) {
			gap = true
			continue
		}
		if now.Sub(f.at) >= DefaultEvidenceAge {
			r.AssetIDs = append(r.AssetIDs, a.ID)
		}
	}
	if len(r.AssetIDs) > 0 {
		r.Status = domain.ControlFail
		r.Reason = "An enrolled asset has stale assessment evidence."
	} else if count > 0 && !gap {
		r.Status = domain.ControlPass
		r.Reason = "Enrolled assessment evidence is current."
	}
	return r
}

func backupControl(r CrossAssetResult, env Environment, coverage PolicyCoverage, now time.Time) CrossAssetResult {
	if !coverage.Inventory || !coverage.Backups {
		return r
	}
	proved := map[string]bool{}
	unknown := map[string]bool{}
	mutable := map[string]bool{}
	for _, rel := range env.Relationships {
		if rel.Type != "backup_target" {
			continue
		}
		id := rel.FromAssetID
		if id == rel.ToAssetID || !rel.verified(now) || rel.Evidence.Key != "backup.immutable_or_isolated" || !rel.ExpiresAt.IsZero() && !now.Before(rel.ExpiresAt) {
			unknown[id] = true
			continue
		}
		if *rel.Evidence.Boolean {
			proved[id] = true
		} else {
			mutable[id] = true
		}
	}
	count := 0
	gap := false
	for _, a := range env.Assets {
		if a.Criticality != "critical" && a.Class != AssetLinuxServer && a.Class != AssetWindowsServer {
			continue
		}
		count++
		if proved[a.ID] {
			continue
		}
		if unknown[a.ID] || !mutable[a.ID] {
			gap = true
			continue
		}
		r.AssetIDs = append(r.AssetIDs, a.ID)
	}
	switch {
	case len(r.AssetIDs) > 0:
		r.Status = domain.ControlFail
		r.Reason = "At least one critical host has only verified mutable, non-isolated backups."
	case count == 0:
		r.Status = domain.ControlNotApplicable
		r.Reason = "No critical hosts are in the complete signed scope."
	case gap:
		r.Reason = "Immutability or isolation has not been verified for every critical host."
	default:
		r.Status = domain.ControlPass
		r.Reason = "Every critical host has a verified immutable or isolated backup."
	}
	return r
}

func failFromFindings(id string, findings []SegmentationFinding) CrossAssetResult {
	res := CrossAssetResult{ControlID: id, Status: domain.ControlFail, Reason: findings[0].Detail}
	for _, f := range findings {
		res.AssetIDs = append(res.AssetIDs, f.AssetIDs...)
	}
	return res
}

func attachCrossAssetResults(env *Environment) {
	env.CrossAssetResults = EvaluateCrossAssetControls(*env)
}

// relevantConnection selects the relationships one predicate is about.
func relevantConnection(id string, c ConnectionRecord, src, dst Asset, segments map[string]NetworkSegment) bool {
	switch id {
	case "LASA-XNET-SEG-0002":
		return c.IsAdminPlane && (untrustedZone(src, segments) || c.Direction == "bidirectional" && untrustedZone(dst, segments))
	case "LASA-XNET-SEG-0004":
		return guestToInternal(src, dst, segments) || c.Direction == "bidirectional" && guestToInternal(dst, src, segments)
	case "LASA-XNET-TRUST-0001":
		return c.IsAdminPlane
	case "LASA-XNET-TRUST-0002":
		return c.Kind == ConnHostToStorage
	case "LASA-XNET-TRUST-0003":
		return c.Kind == ConnGuestToHost && c.IsAdminPlane
	case "LASA-XNET-EXP-0001":
		return IsLegacyCleartextService(c.DestPort, c.Service)
	}
	return false
}

// RelevantConnection is a connection one cross-asset control considered, with
// whether its record carries current verification.
type RelevantConnection struct {
	Connection ConnectionRecord
	Verified   bool
}

// RelevantConnections lists what EvaluateCrossAssetControls considered for a
// connection control. It decides nothing.
func RelevantConnections(env Environment, controlID string) []RelevantConnection {
	now := env.GeneratedAt
	if now.IsZero() {
		now = time.Now().UTC()
	}
	assets := make(map[string]Asset, len(env.Assets))
	segments := make(map[string]NetworkSegment, len(env.Segments))
	for _, a := range env.Assets {
		assets[a.ID] = a
	}
	for _, s := range env.Segments {
		segments[s.ID] = s
	}
	var out []RelevantConnection
	for _, c := range env.Connections {
		if relevantConnection(controlID, c, assets[c.SourceAssetID], assets[c.DestAssetID], segments) {
			out = append(out, RelevantConnection{c, c.verified(now)})
		}
	}
	return out
}
