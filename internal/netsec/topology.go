package netsec

import (
	"fmt"
	"github.com/jasonachkar/lasa/internal/domain"
	"sort"
	"strings"
	"time"
)

const (
	MaxTopologyAssets        = 10000
	MaxTopologySegments      = 1024
	MaxTopologyRelationships = 20000
	MaxTopologyEvidence      = 50000
	MaxTopologyConnections   = 20000
)

// NetworkSegment models a VLAN, subnet, VPN, DMZ, or security zone.
type NetworkSegment struct {
	ID         string   `json:"id"`
	Name       string   `json:"name"`
	CIDR       string   `json:"cidr,omitempty"`
	VLAN       int      `json:"vlan,omitempty"`
	Zone       string   `json:"zone"` // corp, server, management, dmz, guest, iot, peripheral, storage, cloud, unknown
	Sensitive  bool     `json:"sensitive,omitempty"`
	Guest      bool     `json:"guest,omitempty"`
	Untrusted  bool     `json:"untrusted,omitempty"`
	PolicyRefs []string `json:"policy_refs,omitempty"`
}

// TrustRelationship captures a typed, provenance-backed cross-asset relationship
// beyond raw network connectivity (e.g., managed_by, hosted_by, authorized_to_access).
type TrustRelationship struct {
	Evidence       *domain.EvidenceRecord `json:"evidence,omitempty"`
	proof          *boundaryProof
	ID             string    `json:"id"`
	FromAssetID    string    `json:"from_asset_id"`
	ToAssetID      string    `json:"to_asset_id"`
	Type           string    `json:"type"` // connected_to, managed_by, runs_as, authorized_to_access, depends_on, hosted_by, exposed_through, protected_by, restricted_by, shares_zone_with, backup_target
	Confidence     string    `json:"confidence"`
	EvidenceSource string    `json:"evidence_source"`
	ObservedAt     time.Time `json:"observed_at"`
	ExpiresAt      time.Time `json:"expires_at,omitempty"`
	Mitigated      bool      `json:"mitigated,omitempty"`
	MitigationNote string    `json:"mitigation_note,omitempty"`
}

// SegmentationFinding records a defensible cross-asset segmentation or exposure risk.
type SegmentationFinding struct {
	RuleID      string   `json:"rule_id"`
	Severity    string   `json:"severity"`
	Title       string   `json:"title"`
	Detail      string   `json:"detail"`
	AssetIDs    []string `json:"asset_ids,omitempty"`
	SegmentIDs  []string `json:"segment_ids,omitempty"`
	Remediation string   `json:"remediation"`
	Evidence    string   `json:"evidence"`
}

// Environment represents a bounded, provenance-aware multi-asset defensive model.
type Environment struct {
	receipt                 *policyReceipt
	Schema                  string                `json:"schema"`
	Mode                    OperatingMode         `json:"mode"`
	GeneratedAt             time.Time             `json:"generated_at"`
	Scope                   string                `json:"scope"`
	Assets                  []Asset               `json:"assets"`
	Segments                []NetworkSegment      `json:"segments"`
	Connections             []ConnectionRecord    `json:"connections"`
	Relationships           []TrustRelationship   `json:"relationships"`
	DeviceResults           []DeviceControlResult `json:"device_results,omitempty"`
	SegmentationFindings    []SegmentationFinding `json:"segmentation_findings,omitempty"`
	CrossAssetResults       []CrossAssetResult    `json:"cross_asset_results,omitempty"`
	MissingVisibilityHints  []string              `json:"missing_visibility_hints,omitempty"`
	Truncated               bool                  `json:"truncated,omitempty"`
	TruncationReason        string                `json:"truncation_reason,omitempty"`
	InventorySummary        InventorySummary      `json:"inventory_summary"`
	HostControls            HostControlTotals     `json:"host_controls,omitempty"`
	hostControlsByAsset     map[string]HostControlTotals
	hostOutcomes            map[string][]hostOutcome
	TopologyRedactedDefault bool `json:"topology_redacted_default,omitempty"`
}

// HostControlTotals aggregates native host control outcomes from included reports.
type HostControlTotals struct {
	NotAssessed   int `json:"not_assessed,omitempty"`
	Passed        int `json:"passed"`
	Failed        int `json:"failed"`
	Unknown       int `json:"unknown"`
	NotApplicable int `json:"not_applicable"`
	Errors        int `json:"errors"`
}

// AnalyzeSegmentation evaluates cross-asset segmentation, dual-homed hosts,
// management-plane reachability, unmanaged neighbors in sensitive zones,
// guest isolation gaps, and missing upstream visibility hints.
func AnalyzeSegmentation(env *Environment) []SegmentationFinding {
	segByID := make(map[string]NetworkSegment, len(env.Segments))
	for _, s := range env.Segments {
		segByID[s.ID] = s
	}
	assetByID := make(map[string]*Asset, len(env.Assets))
	for i := range env.Assets {
		assetByID[env.Assets[i].ID] = &env.Assets[i]
	}

	var findings []SegmentationFinding
	hasUpstreamFW := false
	for _, a := range env.Assets {
		if a.Class == AssetFirewall || a.Class == AssetRouter {
			if a.hasPolicyEvidence(env.GeneratedAt) {
				hasUpstreamFW = true
			}
		}
		// 1. Unmanaged/IoT sharing a sensitive segment.
		if a.Class == AssetUnmanaged || a.Class == AssetIoTDevice || a.Enrollment == EnrollmentUnverified {
			for _, sid := range a.Segments {
				if seg, ok := segByID[sid]; ok && IsSensitiveSegment(seg) {
					findings = append(findings, SegmentationFinding{
						RuleID:      "LASA-XNET-SEG-0001",
						Severity:    "high",
						Title:       "Unverified or IoT asset shares a sensitive network segment",
						Detail:      fmt.Sprintf("asset %s (%s, enrollment=%s) resides in sensitive segment %s (%s)", a.ID, a.Class, a.Enrollment, seg.ID, seg.Zone),
						AssetIDs:    []string{a.ID},
						SegmentIDs:  []string{seg.ID},
						Remediation: "Move unmanaged and IoT devices into an isolated VLAN with explicit deny rules to sensitive zones.",
						Evidence:    a.EvidenceSource,
					})
				}
			}
		}
		// 2. Dual-homed bridging untrusted/guest and sensitive segments.
		var untrustedSegs, sensitiveSegs []string
		for _, sid := range a.Segments {
			seg, ok := segByID[sid]
			if !ok {
				continue
			}
			if seg.Guest || seg.Untrusted {
				untrustedSegs = append(untrustedSegs, sid)
			}
			if IsSensitiveSegment(seg) {
				sensitiveSegs = append(sensitiveSegs, sid)
			}
		}
		if len(untrustedSegs) > 0 && len(sensitiveSegs) > 0 {
			findings = append(findings, SegmentationFinding{
				RuleID:      "LASA-XNET-SEG-0003",
				Severity:    "high",
				Title:       "Dual-homed asset bridges untrusted and sensitive segments",
				Detail:      fmt.Sprintf("asset %s attaches to both untrusted (%s) and sensitive (%s) segments", a.ID, strings.Join(untrustedSegs, ","), strings.Join(sensitiveSegs, ",")),
				AssetIDs:    []string{a.ID},
				SegmentIDs:  append(untrustedSegs, sensitiveSegs...),
				Remediation: "Remove unnecessary bridging interfaces or enforce strict host firewall rules with IP forwarding disabled.",
				Evidence:    a.EvidenceSource,
			})
		}
		// 3. Unverified neighbor visibility gap.
		if a.Enrollment == EnrollmentUnverified && a.EvidenceSource != "local_authenticated_collector" && a.ID != "local:observer" {
			findings = append(findings, SegmentationFinding{
				RuleID:      "LASA-XNET-VIS-0001",
				Severity:    "medium",
				Title:       "Discovered neighbor device is unverified and unenrolled",
				Detail:      fmt.Sprintf("asset %s (%s) was observed without enrollment or authorized assessment evidence", a.ID, a.Class),
				AssetIDs:    []string{a.ID},
				Remediation: "Verify ownership; enroll authorized devices or isolate unknown hardware.",
				Evidence:    a.EvidenceSource,
			})
		}
	}

	// 4. Connection-level management exposure, legacy cleartext, and unencrypted storage checks.
	for _, conn := range env.Connections {
		src, srcOK := assetByID[conn.SourceAssetID]
		dst, dstOK := assetByID[conn.DestAssetID]
		if !srcOK || !dstOK || conn.State == ConnBlockedByPolicy {
			continue
		}
		if conn.IsAdminPlane {
			type segEnd struct {
				id    string
				asset string
			}
			var ends []segEnd
			for _, sid := range src.Segments {
				ends = append(ends, segEnd{id: sid, asset: src.ID})
			}
			if conn.Direction == "bidirectional" {
				for _, sid := range dst.Segments {
					ends = append(ends, segEnd{id: sid, asset: dst.ID})
				}
			}
			seenSeg := map[string]bool{}
			for _, end := range ends {
				if seenSeg[end.id] {
					continue
				}
				seenSeg[end.id] = true
				if seg, ok := segByID[end.id]; ok && (seg.Guest || seg.Untrusted) {
					detail := fmt.Sprintf("%s in %s has %s admin-plane connection to %s", src.ID, seg.ID, conn.State, dst.ID)
					if end.asset == dst.ID {
						detail = fmt.Sprintf("bidirectional admin-plane connection %s <-> %s touches untrusted segment %s", src.ID, dst.ID, seg.ID)
					}
					findings = append(findings, SegmentationFinding{
						RuleID:      "LASA-XNET-SEG-0002",
						Severity:    "critical",
						Title:       "Management interface appears reachable from untrusted/guest segment",
						Detail:      detail,
						AssetIDs:    []string{src.ID, dst.ID},
						SegmentIDs:  []string{seg.ID},
						Remediation: "Restrict management interfaces strictly to an authenticated management VLAN/VPN.",
						Evidence:    conn.EvidenceSource,
					})
				}
			}
			if conn.TransportSecurity == EvVerifiedWeak || conn.EndpointAuth == EvVerifiedWeak {
				findings = append(findings, SegmentationFinding{
					RuleID:      "LASA-XNET-TRUST-0001",
					Severity:    "high",
					Title:       "Remote administration connection lacks verified strong encryption or authentication",
					Detail:      fmt.Sprintf("admin connection %s -> %s (%s) has transport=%s auth=%s", src.ID, dst.ID, conn.Service, conn.TransportSecurity, conn.EndpointAuth),
					AssetIDs:    []string{src.ID, dst.ID},
					Remediation: "Enforce SSHv2, WinRM HTTPS, RDP with NLA, or TLS 1.2+ with per-resource identity verification.",
					Evidence:    conn.EvidenceSource,
				})
			}
		}
		if conn.Kind == ConnHostToStorage && (conn.TransportSecurity == EvVerifiedWeak || conn.EndpointAuth == EvVerifiedWeak) {
			findings = append(findings, SegmentationFinding{
				RuleID:      "LASA-XNET-TRUST-0002",
				Severity:    "high",
				Title:       "Shared storage connection lacks verified encryption or strong authentication",
				Detail:      fmt.Sprintf("storage connection %s -> %s has transport=%s auth=%s", src.ID, dst.ID, conn.TransportSecurity, conn.EndpointAuth),
				AssetIDs:    []string{src.ID, dst.ID},
				Remediation: "Enforce SMB3 encryption / Kerberized NFS and disable anonymous/guest share access.",
				Evidence:    conn.EvidenceSource,
			})
		}
		if conn.Kind == ConnGuestToHost && dst.Class == AssetHypervisor && conn.IsAdminPlane {
			findings = append(findings, SegmentationFinding{
				RuleID:      "LASA-XNET-TRUST-0003",
				Severity:    "medium",
				Title:       "Guest VM appears connected to hypervisor management plane",
				Detail:      fmt.Sprintf("guest %s has %s connection to hypervisor %s admin interface", src.ID, conn.State, dst.ID),
				AssetIDs:    []string{src.ID, dst.ID},
				Remediation: "Isolate guest VM networks from hypervisor management VLANs.",
				Evidence:    conn.EvidenceSource,
			})
		}
		if IsLegacyCleartextService(conn.DestPort, conn.Service) && conn.TransportSecurity == EvVerifiedWeak && conn.State == ConnObserved && conn.verified(env.GeneratedAt) {
			findings = append(findings, SegmentationFinding{
				RuleID:      "LASA-XNET-EXP-0001",
				Severity:    "high",
				Title:       "Unencrypted legacy protocol connection observed",
				Detail:      fmt.Sprintf("%s -> %s uses legacy service %s (port %d)", src.ID, dst.ID, conn.Service, conn.DestPort),
				AssetIDs:    []string{src.ID, dst.ID},
				Remediation: "Disable Telnet/FTP/HTTP/SNMPv1-v2c and migrate to encrypted equivalents.",
				Evidence:    conn.EvidenceSource,
			})
		}
	}

	// 5. Duplicate host identity conflicts.
	for _, conf := range env.InventorySummary.Conflicts {
		if conf.Kind == "duplicate_host_id" {
			findings = append(findings, SegmentationFinding{
				RuleID:      "LASA-XNET-ID-0001",
				Severity:    "high",
				Title:       "Duplicate stable host identity detected across assets",
				Detail:      conf.Detail + " (" + conf.Value + ")",
				AssetIDs:    conf.AssetIDs,
				Remediation: "Regenerate machine/host identities for cloned VMs and reissue enrollment credentials.",
				Evidence:    "inventory_conflict_check",
			})
		}
	}

	// 6. Explicit missing visibility guidance — never pretend single-endpoint view sees the whole LAN.
	if env.Mode == ModeLocalPassive {
		env.MissingVisibilityHints = append(env.MissingVisibilityHints,
			"Single-host passive view cannot observe upstream firewall rules, switch VLANs, or uncontacted LAN neighbors. Import authorized router/firewall/switch configs or enroll fleet hosts for cross-asset visibility.",
		)
	}
	if !hasUpstreamFW {
		env.MissingVisibilityHints = append(env.MissingVisibilityHints,
			"No authorized router or firewall policy export supplied; upstream reachability and public internet exposure remain unverified.",
		)
	}
	sort.Slice(findings, func(i, j int) bool {
		if findings[i].Severity != findings[j].Severity {
			return severityRank(findings[i].Severity) < severityRank(findings[j].Severity)
		}
		if findings[i].RuleID != findings[j].RuleID {
			return findings[i].RuleID < findings[j].RuleID
		}
		return findings[i].Detail < findings[j].Detail
	})
	return findings
}

func severityRank(s string) int {
	switch strings.ToLower(s) {
	case "critical":
		return 0
	case "high":
		return 1
	case "medium":
		return 2
	case "low":
		return 3
	default:
		return 4
	}
}
