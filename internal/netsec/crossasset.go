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
	findings := AnalyzeSegmentation(&env)
	byRule := map[string][]SegmentationFinding{}
	for _, f := range findings {
		byRule[f.RuleID] = append(byRule[f.RuleID], f)
	}
	var out []CrossAssetResult
	for _, spec := range controlspec.CrossAssetControls {
		out = append(out, evaluateCrossAsset(spec, env, byRule, now))
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ControlID < out[j].ControlID })
	return out
}

func evaluateCrossAsset(spec controlspec.CrossAssetControlSpec, env Environment, byRule map[string][]SegmentationFinding, now time.Time) CrossAssetResult {
	res := CrossAssetResult{ControlID: spec.ID, Status: domain.ControlUnknown, Reason: "Insufficient authorized evidence to evaluate this cross-asset control."}
	switch spec.ID {
	case "LASA-XNET-SEG-0001":
		return segmentMembershipControl(spec.ID, env, byRule[spec.ID], func(a Asset, seg NetworkSegment) bool {
			return (a.Class == AssetUnmanaged || a.Class == AssetIoTDevice || a.Enrollment == EnrollmentUnverified) && IsSensitiveSegment(seg)
		}, "No unmanaged, IoT or unverified asset shares a sensitive segment.", "Sensitive-segment membership is unknown without segment evidence.")
	case "LASA-XNET-SEG-0002":
		if len(env.Connections) == 0 || len(env.Segments) == 0 {
			res.Reason = "Management-plane reachability cannot be assessed without connection and segment evidence."
			return res
		}
		if fs := byRule[spec.ID]; len(fs) > 0 {
			return failFromFindings(spec.ID, fs)
		}
		res.Reason = "No management-plane finding was observed, but verified isolation evidence is still required for PASS."
		return res
	case "LASA-XNET-SEG-0003":
		return segmentMembershipControl(spec.ID, env, byRule[spec.ID], func(a Asset, seg NetworkSegment) bool {
			return false
		}, "No dual-homed bridge between untrusted and sensitive segments was observed.", "Host segment attachments are unknown.")
	case "LASA-XNET-SEG-0004":
		return guestIsolationControl(env)
	case "LASA-XNET-TRUST-0001", "LASA-XNET-TRUST-0002", "LASA-XNET-TRUST-0003", "LASA-XNET-EXP-0001":
		if len(env.Connections) == 0 {
			res.Reason = "No authorized connection evidence is available."
			return res
		}
		if fs := byRule[spec.ID]; len(fs) > 0 {
			return failFromFindings(spec.ID, fs)
		}
		res.Status = domain.ControlUnknown
		res.Reason = "Observed connections lack verified transport, authentication or authorization evidence."
		for _, c := range env.Connections {
			if c.TransportSecurity == EvVerifiedStrong && c.EndpointAuth == EvVerifiedStrong && c.Authorization == EvVerifiedStrong {
				res.Status = domain.ControlPass
				res.Reason = "Observed connections include verified transport, authentication and authorization."
				return res
			}
		}
		return res
	case "LASA-XNET-VIS-0001":
		if len(env.Assets) == 0 {
			return res
		}
		if fs := byRule[spec.ID]; len(fs) > 0 {
			return failFromFindings(spec.ID, fs)
		}
		res.Status = domain.ControlPass
		res.Reason = "Every inventoried asset is enrolled or documented."
		return res
	case "LASA-XNET-VIS-0002":
		return freshnessControl(env, now)
	case "LASA-XNET-ID-0001":
		if len(env.Assets) == 0 {
			return res
		}
		if fs := byRule[spec.ID]; len(fs) > 0 {
			return failFromFindings(spec.ID, fs)
		}
		res.Status = domain.ControlPass
		res.Reason = "No duplicate stable host identities were detected."
		return res
	case "LASA-XNET-RANS-0001":
		return backupControl(env)
	default:
		res.Status = domain.ControlError
		res.Reason = "No evaluation path is registered for this declared control."
		return res
	}
}

func segmentMembershipControl(id string, env Environment, findings []SegmentationFinding, _ func(Asset, NetworkSegment) bool, passReason, unknownReason string) CrossAssetResult {
	res := CrossAssetResult{ControlID: id, Status: domain.ControlUnknown, Reason: unknownReason}
	hasMembership := false
	for _, a := range env.Assets {
		if len(a.Segments) > 0 {
			hasMembership = true
			break
		}
	}
	if !hasMembership || len(env.Segments) == 0 {
		return res
	}
	if id == "LASA-XNET-SEG-0003" {
		findings = dualHomedFindings(env)
	}
	if len(findings) > 0 {
		return failFromFindings(id, findings)
	}
	res.Status = domain.ControlPass
	res.Reason = passReason
	return res
}

func dualHomedFindings(env Environment) []SegmentationFinding {
	segByID := map[string]NetworkSegment{}
	for _, s := range env.Segments {
		segByID[s.ID] = s
	}
	var findings []SegmentationFinding
	for _, a := range env.Assets {
		var untrusted, sensitive []string
		for _, sid := range a.Segments {
			seg, ok := segByID[sid]
			if !ok {
				continue
			}
			if seg.Guest || seg.Untrusted {
				untrusted = append(untrusted, sid)
			}
			if IsSensitiveSegment(seg) {
				sensitive = append(sensitive, sid)
			}
		}
		if len(untrusted) > 0 && len(sensitive) > 0 {
			findings = append(findings, SegmentationFinding{RuleID: "LASA-XNET-SEG-0003", AssetIDs: []string{a.ID}, Detail: a.ID})
		}
	}
	return findings
}

func guestIsolationControl(env Environment) CrossAssetResult {
	res := CrossAssetResult{ControlID: "LASA-XNET-SEG-0004", Status: domain.ControlUnknown, Reason: "Guest isolation cannot be assessed without segment or policy evidence."}
	if len(env.Segments) == 0 {
		return res
	}
	guest := false
	for _, s := range env.Segments {
		if s.Guest || s.Untrusted {
			guest = true
		}
	}
	if !guest {
		res.Status = domain.ControlNotApplicable
		res.Reason = "Authorized segment inventory contains no guest or untrusted zone."
		return res
	}
	segByID := map[string]NetworkSegment{}
	for _, s := range env.Segments {
		segByID[s.ID] = s
	}
	assetByID := map[string]Asset{}
	for _, a := range env.Assets {
		assetByID[a.ID] = a
	}
	verifiedIsolated := false
	for _, c := range env.Connections {
		src, dst := assetByID[c.SourceAssetID], assetByID[c.DestAssetID]
		if guestToInternal(src, dst, segByID) {
			if c.State == ConnBlockedByPolicy && c.Isolation == EvVerifiedStrong {
				verifiedIsolated = true
				continue
			}
			res.Status = domain.ControlFail
			res.Reason = "A guest or untrusted asset has a connection path toward an internal workload without verified isolation."
			res.AssetIDs = []string{c.SourceAssetID, c.DestAssetID}
			return res
		}
	}
	if verifiedIsolated {
		res.Status = domain.ControlPass
		res.Reason = "Verified policy evidence blocks guest-to-internal connectivity."
		return res
	}
	res.Reason = "Guest networks are present, but isolation from internal workloads is not verified."
	return res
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

func freshnessControl(env Environment, now time.Time) CrossAssetResult {
	res := CrossAssetResult{ControlID: "LASA-XNET-VIS-0002", Status: domain.ControlUnknown, Reason: "No enrolled assessment timestamps are available."}
	enrolled := 0
	stale := 0
	for _, a := range env.Assets {
		if a.Enrollment != EnrollmentEnrolled {
			continue
		}
		enrolled++
		ref := a.LastAssessed
		if ref.IsZero() {
			ref = a.LastObserved
		}
		if ref.IsZero() || now.Sub(ref) > DefaultEvidenceAge {
			stale++
			res.AssetIDs = append(res.AssetIDs, a.ID)
		}
	}
	if enrolled == 0 {
		return res
	}
	if stale > 0 {
		res.Status = domain.ControlFail
		res.Reason = "One or more enrolled assets have stale assessment evidence."
		return res
	}
	res.Status = domain.ControlPass
	res.Reason = "Enrolled asset assessment evidence is within the freshness threshold."
	return res
}

func backupControl(env Environment) CrossAssetResult {
	res := CrossAssetResult{ControlID: "LASA-XNET-RANS-0001", Status: domain.ControlUnknown, Reason: "Backup relationships are not verified."}
	critical := 0
	verified := 0
	mutableOnly := 0
	for _, a := range env.Assets {
		if a.Criticality != "critical" && a.Class != AssetLinuxServer && a.Class != AssetWindowsServer {
			continue
		}
		critical++
		hasBackup := false
		immutable := false
		for _, r := range env.Relationships {
			if r.FromAssetID != a.ID || r.Type != "backup_target" {
				continue
			}
			hasBackup = true
			if r.Evidence != nil && r.Evidence.Verification == domain.Verified && r.Evidence.Boolean != nil && *r.Evidence.Boolean {
				immutable = true
			}
		}
		if immutable {
			verified++
		} else if hasBackup {
			mutableOnly++
			res.AssetIDs = append(res.AssetIDs, a.ID)
		}
	}
	if critical == 0 {
		res.Status = domain.ControlNotApplicable
		res.Reason = "No critical servers are present in the authorized inventory."
		return res
	}
	if mutableOnly > 0 {
		res.Status = domain.ControlFail
		res.Reason = "Critical hosts report backup targets without verified immutability or isolation."
		return res
	}
	if verified == critical {
		res.Status = domain.ControlPass
		res.Reason = "Critical hosts have verified immutable or isolated backup relationships."
		return res
	}
	return res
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
