package netsec

import (
	"fmt"
	"net"
	"net/netip"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/jasonachkar/lasa/internal/controlspec"
	"github.com/jasonachkar/lasa/internal/domain"
)

// ExportOptions has one disclosure boundary for every network renderer. An
// interactive destination must be a real operator terminal, never a pipe.
type ExportOptions struct {
	IncludeTopology bool
	Interactive     bool
}

func (o ExportOptions) Shareable() bool { return !o.Interactive }
func (o ExportOptions) detailed() bool  { return o.Interactive || o.IncludeTopology }

const redactedIdentity = "redacted-identity"

var localInventoryLabel = regexp.MustCompile(`^[a-z]{2,12}-[0-9]{1,6}$`)

type exportPolicy struct {
	opt              ExportOptions
	assets, segments map[string]string
}

func exportPolicyFor(env Environment, opt ExportOptions) exportPolicy {
	p := exportPolicy{opt: opt, assets: make(map[string]string, len(env.Assets)), segments: make(map[string]string, len(env.Segments))}
	for i, a := range env.Assets {
		name := redactedIdentity + "-" + strconv.Itoa(i+1)
		if opt.detailed() {
			switch {
			case a.ID == "local:observer":
				name = a.ID
			case strings.HasPrefix(a.ID, "neigh:") && colonlessMAC(a.ID):
				name = a.ID
			case opt.Interactive && localInventoryLabel.MatchString(a.ID):
				name = a.ID
			default:
				if addr, err := netip.ParseAddr(a.ID); err == nil && addr.Zone() == "" {
					name = addr.String()
				}
			}
		}
		p.assets[a.ID] = name
	}
	for i, s := range env.Segments {
		p.segments[s.ID] = "segment-" + strconv.Itoa(i+1)
	}
	return p
}

// ViewLabels maps each asset ID to the label this disclosure boundary shows.
func ViewLabels(env Environment, opt ExportOptions) map[string]string {
	return exportPolicyFor(env, opt).assets
}

// ResolveViewAsset accepts an original ID or the disclosure-safe label from
// this inventory view. Labels are local to a filtered snapshot, never identity
// evidence. Refuse ambiguity even if a supplied ID exactly matches a label.
func ResolveViewAsset(env Environment, id string) (string, error) {
	labels := exportPolicyFor(env, ExportOptions{}).assets
	detailed := exportPolicyFor(env, ExportOptions{IncludeTopology: true}).assets
	var match string
	for _, a := range env.Assets {
		if id == "" || (id != a.ID && id != labels[a.ID] && id != detailed[a.ID]) {
			continue
		}
		if match != "" {
			return "", fmt.Errorf("ambiguous asset selection in this inventory")
		}
		match = a.ID
	}
	if match == "" {
		return "", fmt.Errorf("source asset not found in this inventory")
	}
	return match, nil
}

func allowed[T ~string](v, fallback T, valid ...T) T {
	if slices.Contains(valid, v) {
		return v
	}
	return fallback
}

func mapped(id string, keys map[string]string) string {
	if id == "" {
		return ""
	}
	if label, ok := keys[id]; ok {
		return label
	}
	return redactedIdentity
}
func mappedIDs(ids []string, keys map[string]string) []string {
	if len(ids) == 0 {
		return nil
	}
	out := make([]string, len(ids))
	for i, id := range ids {
		out[i] = mapped(id, keys)
	}
	return out
}

func sourceLabel(s string) string {
	if domain.EvidenceSource(s).Valid() {
		return s
	}
	if strings.HasPrefix(s, "lasa_host_report:") {
		return "lasa_host_report"
	}
	return allowed(s, "unverified", "passive_neighbor", "passive_local_socket", "passive_local_listener", "lasa_host_report")
}

func exportNow(env Environment) time.Time {
	if env.GeneratedAt.IsZero() {
		return time.Now().UTC()
	}
	return env.GeneratedAt
}

// ExportEnvironment constructs a new, field-allowlisted view. Never copy free
// text from imports, raw observations, grants, tags, notes or credentials, even
// for an operator who requested addresses and edges.
func ExportEnvironment(env Environment, opt ExportOptions) Environment {
	p := exportPolicyFor(env, opt)
	mode := allowed(env.Mode, ModeOfflineCombined, ModeLocalPassive, ModeOfflineCombined, ModeAuthorizedFleet)
	out := Environment{Schema: NetworkReportSchema, Mode: mode, GeneratedAt: env.GeneratedAt, Scope: string(mode),
		HostControls: env.HostControls, TopologyRedactedDefault: !opt.detailed(), Truncated: env.Truncated}
	if env.Scope == "local_passive_discovery" && mode == ModeLocalPassive {
		out.Scope = env.Scope
	}
	if env.Truncated {
		out.TruncationReason = "Network evidence is incomplete. Review the local collection limits."
	}
	out.Assets = make([]Asset, 0, len(env.Assets))
	for _, a := range env.Assets {
		out.Assets = append(out.Assets, p.asset(a))
	}
	out.InventorySummary = SummarizeInventory(out.Assets, DefaultEvidenceAge, exportNow(env))
	// Compare identities before hiding them. Surrogate identifiers must not
	// create or erase a conflict in the displayed counts.
	conflicts := DetectIdentityConflicts(env.Assets)
	for _, c := range conflicts {
		out.InventorySummary.Conflicts = append(out.InventorySummary.Conflicts, IdentityConflict{Kind: c.Kind, AssetIDs: mappedIDs(c.AssetIDs, p.assets), Detail: "Review overlapping identities before correlating devices."})
	}
	out.InventorySummary.ConflictCount = len(conflicts)
	out.InventorySummary.Truncated = env.Truncated
	for _, s := range env.Segments {
		seg := NetworkSegment{ID: mapped(s.ID, p.segments), Zone: "unknown"}
		if opt.detailed() {
			seg.Name = seg.ID
			seg.VLAN = s.VLAN
			seg.Zone = exportZone(s.Zone)
			seg.Guest = s.Guest
			seg.Untrusted = s.Untrusted
			seg.Sensitive = IsSensitiveSegment(s)
			if prefix, err := netip.ParsePrefix(s.CIDR); err == nil {
				seg.CIDR = prefix.String()
			}
		}
		out.Segments = append(out.Segments, seg)
	}
	if opt.detailed() {
		for i, c := range env.Connections {
			out.Connections = append(out.Connections, p.connection(c, i, exportNow(env)))
		}
		for i, r := range env.Relationships {
			out.Relationships = append(out.Relationships, p.relationship(r, i, exportNow(env)))
		}
	}
	for _, f := range env.SegmentationFindings {
		out.SegmentationFindings = append(out.SegmentationFindings, p.finding(f))
	}
	for _, d := range env.DeviceResults {
		if dr, ok := p.device(d); ok {
			out.DeviceResults = append(out.DeviceResults, dr)
		}
	}
	for _, r := range env.CrossAssetResults {
		if _, ok := exportCrossSpecs[r.ControlID]; !ok {
			continue
		}
		out.CrossAssetResults = append(out.CrossAssetResults, CrossAssetResult{ControlID: r.ControlID, Status: exportStatus(r.Status), Reason: exportOutcomeReason(r.Status), AssetIDs: mappedIDs(r.AssetIDs, p.assets)})
	}
	out.MissingVisibilityHints = visibilityNotes(env)
	return out
}

func visibilityNotes(env Environment) []string {
	var notes []string
	if env.Mode == ModeLocalPassive {
		notes = append(notes, "Local observations cannot establish upstream policy, internet reachability or device authorization.",
			"A missing neighbor entry does not establish that a device left the network.")
	}
	if len(env.MissingVisibilityHints) > 0 {
		notes = append(notes, "Visibility is incomplete. Check local permissions and supply fresh authorized policy evidence.")
	}
	if env.Truncated {
		notes = append(notes, "Collection reached a limit. Review the scope before relying on these results.")
	}
	return notes
}

func (p exportPolicy) asset(a Asset) Asset {
	out := Asset{
		ID: mapped(a.ID, p.assets), Class: allowed(a.Class, AssetUnmanaged, AllAssetClasses...),
		ClassificationState: allowed(a.ClassificationState, ClassUnknown, ClassVerified, ClassHighConfidence, ClassLowConfidence, ClassInferred, ClassAmbiguous, ClassConflicting, ClassUnknown),
		Enrollment:          allowed(a.Enrollment, EnrollmentUnverified, EnrollmentEnrolled, EnrollmentUnverified, EnrollmentRevoked, EnrollmentImported),
		AssessmentCapable:   a.AssessmentCapable, EvidenceSource: sourceLabel(a.EvidenceSource), Stale: a.Stale,
		FirstObserved: a.FirstObserved, LastObserved: a.LastObserved, LastAssessed: a.LastAssessed,
		OSFamily: allowed(a.OSFamily, "", "linux", "windows", "darwin", "macos"),
	}
	if a.PostureSummary != nil {
		summary := *a.PostureSummary
		summary.Verdict = allowed(summary.Verdict, "INCONCLUSIVE", "PASS", "FAIL", "INCONCLUSIVE")
		out.PostureSummary = &summary
	}
	if p.opt.detailed() {
		out.ObservedAddresses = normalizedAddresses(a.ObservedAddresses)
		out.Segments = mappedIDs(a.Segments, p.segments)
		out.ManagedBy = mapped(a.ManagedBy, p.assets)
		out.HostedBy = mapped(a.HostedBy, p.assets)
		out.Criticality = allowed(a.Criticality, "", "critical", "high", "medium", "low")
	}
	for i, iface := range a.Interfaces {
		ni := NetworkInterface{Name: "interface-" + strconv.Itoa(i+1)}
		if p.opt.detailed() {
			ni.Addresses = normalizedAddresses(iface.Addresses)
			ni.SegmentID = mapped(iface.SegmentID, p.segments)
			ni.VLAN = iface.VLAN
			ni.IsVPN, ni.IsNAT = iface.IsVPN, iface.IsNAT
			if mac, err := net.ParseMAC(iface.MAC); err == nil {
				ni.MAC = mac.String()
			}
		}
		out.Interfaces = append(out.Interfaces, ni)
	}
	return out
}

func normalizedAddresses(addrs []string) []string {
	var result []string
	for _, s := range addrs {
		if a, err := netip.ParseAddr(s); err == nil {
			result = append(result, a.WithZone("").String())
			continue
		}
		if p, err := netip.ParsePrefix(s); err == nil {
			result = append(result, p.String())
		}
	}
	return result
}

func exportZone(s string) string {
	return allowed(s, "unknown", "corp", "server", "servers", "management", "mgmt", "admin", "dmz", "guest", "iot", "peripheral", "storage", "cloud", "production", "prod", "vpn", "internal", "untrusted")
}

func exportEvidenceState(v EvidenceState) EvidenceState {
	return allowed(v, EvUnknown, EvVerifiedStrong, EvVerifiedWeak, EvPartial, EvNotApplicable)
}

func (p exportPolicy) connection(c ConnectionRecord, i int, now time.Time) ConnectionRecord {
	if !c.verified(now) {
		source := c.EvidenceSource
		c = untrustedConnection(c)
		c.EvidenceSource = source
	}
	return ConnectionRecord{ID: "connection-" + strconv.Itoa(i+1),
		SourceAssetID: mapped(c.SourceAssetID, p.assets), DestAssetID: mapped(c.DestAssetID, p.assets),
		Kind:      allowed(c.Kind, "", ConnHostToHost, ConnHostToRouter, ConnHostToPrinter, ConnHostToStorage, ConnHostToCloud, ConnGuestToHost, ConnWorkloadToSvc, ConnIdentityToRes),
		Direction: allowed(c.Direction, "unknown", "inbound", "outbound", "bidirectional"),
		Transport: allowed(c.Transport, "unknown", "tcp", "udp", "tcp6", "udp6", "tls", "ssh", "smb3", "ipps", "quic"),
		DestPort:  c.DestPort, Zone: exportZone(c.Zone), IsAdminPlane: c.IsAdminPlane, ObservedAt: c.ObservedAt,
		Service:           allowed(strings.ToLower(c.Service), "unknown", "ssh", "smb", "smb3", "nfs", "http", "https", "telnet", "rdp", "winrm", "snmp", "dns", "ipps", "ipp", "ftp", "smtp", "ntp", "vpn", "ldap", "ldaps"),
		State:             allowed(c.State, ConnUnknown, ConnObserved, ConnConfigured, ConnPotential, ConnVerifiedPolicyReachable, ConnBlockedByPolicy),
		TransportSecurity: exportEvidenceState(c.TransportSecurity), EndpointAuth: exportEvidenceState(c.EndpointAuth), Authorization: exportEvidenceState(c.Authorization),
		Isolation: exportEvidenceState(c.Isolation), HostPosture: exportEvidenceState(c.HostPosture), EvidenceSource: sourceLabel(c.EvidenceSource)}
}

func relationLabel(kind string) string {
	return allowed(kind, "unknown", "connected_to", "managed_by", "runs_as", "authorized_to_access", "depends_on", "hosted_by", "exposed_through", "protected_by", "restricted_by", "shares_zone_with", "backup_target", "admin_trust", "shared_storage", "identity_provider", "vpn", "certificate_trust", "management", "container_host", "hypervisor")
}

func (p exportPolicy) relationship(r TrustRelationship, i int, now time.Time) TrustRelationship {
	if !r.verified(now) {
		r = untrustedRelationship(r)
	}
	return TrustRelationship{ID: "relationship-" + strconv.Itoa(i+1), FromAssetID: mapped(r.FromAssetID, p.assets), ToAssetID: mapped(r.ToAssetID, p.assets), Type: relationLabel(r.Type),
		Confidence: allowed(r.Confidence, "unknown", "high", "medium", "low", "verified"), EvidenceSource: sourceLabel(r.EvidenceSource),
		ObservedAt: r.ObservedAt, ExpiresAt: r.ExpiresAt, Mitigated: r.Mitigated}
}

var exportCrossSpecs = func() map[string]controlspec.CrossAssetControlSpec {
	m := make(map[string]controlspec.CrossAssetControlSpec)
	for _, s := range controlspec.CrossAssetControls {
		m[s.ID] = s
	}
	return m
}()
var exportDeviceSpecs = func() map[string]controlspec.DeviceControlSpec {
	m := make(map[string]controlspec.DeviceControlSpec)
	for _, s := range controlspec.NetworkDeviceControls {
		m[s.ID] = s
	}
	return m
}()

func (p exportPolicy) finding(f SegmentationFinding) SegmentationFinding {
	spec, ok := exportCrossSpecs[f.RuleID]
	if !ok {
		return SegmentationFinding{RuleID: "UNCLASSIFIED", Title: "Network evidence needs review", Severity: "medium"}
	}
	ids := mappedIDs(f.AssetIDs, p.assets)
	result := SegmentationFinding{RuleID: spec.ID, Severity: allowed(f.Severity, spec.Severity, "critical", "high", "medium", "low", "informational"), Title: spec.Title, AssetIDs: ids, Detail: spec.Description, Remediation: spec.Remediation}
	if len(ids) > 0 {
		result.Detail += " Review " + strings.Join(ids[:min(len(ids), 4)], ", ") + "."
	}
	if p.opt.detailed() {
		result.SegmentIDs = mappedIDs(f.SegmentIDs, p.segments)
	}
	return result
}
func exportStatus(s domain.ControlStatus) domain.ControlStatus {
	return allowed(s, domain.ControlUnknown, domain.ControlPass, domain.ControlFail, domain.ControlError, domain.ControlNotAssessed, domain.ControlNotApplicable)
}
func exportOutcomeReason(s domain.ControlStatus) string {
	switch s {
	case domain.ControlPass:
		return "The verified evidence meets the control requirements."
	case domain.ControlFail:
		return "The evidence shows a condition that needs correction."
	case domain.ControlNotApplicable:
		return "The control does not apply in this scope."
	case domain.ControlError:
		return "Evaluation failed. Check collection diagnostics."
	case domain.ControlNotAssessed:
		return "The selected policy excluded this control."
	default:
		return "Fresh authorized evidence is missing or incomplete."
	}
}

func (p exportPolicy) device(r DeviceControlResult) (DeviceControlResult, bool) {
	spec, ok := exportDeviceSpecs[r.ControlID]
	if !ok {
		return DeviceControlResult{}, false
	}
	d := DeviceControlResult{ControlID: spec.ID, AssetID: mapped(r.AssetID, p.assets), Category: string(spec.Category), Domain: spec.Domain, Severity: spec.Severity,
		Title: spec.Title, Remediation: spec.Remediation, Status: exportStatus(r.Status), Verification: domain.Unverified, Reason: exportOutcomeReason(r.Status)}
	if r.Verification.Valid() {
		d.Verification = r.Verification
	}
	d.ReasonCode = allowed(r.ReasonCode, domain.ReasonMissingEvidence, "", domain.ReasonOK, domain.ReasonMissingEvidence, domain.ReasonScopeMismatch, domain.ReasonIncomplete, domain.ReasonUnauthenticated, domain.ReasonAuthorizationRevoked, domain.ReasonIntegrityInvalid, domain.ReasonStaleEvidence, domain.ReasonConflictingEvidence, domain.ReasonParseError)
	if d.Status == domain.ControlUnknown && d.ReasonCode != domain.ReasonMissingEvidence {
		d.incomplete(d.ReasonCode)
	}
	return d, true
}

// ExportImpact never releases a raw path, impact explanation or asset label
// from an imported report. Default output contains aggregate tiers only.
func ExportImpact(rep CompromiseImpactReport, env Environment, opt ExportOptions) CompromiseImpactReport {
	p := exportPolicyFor(env, opt)
	out := CompromiseImpactReport{Hypothetical: true, SourceAssetID: mapped(rep.SourceAssetID, p.assets), StrongCount: rep.StrongCount, ConditionalCnt: rep.ConditionalCnt, ProtectedCount: rep.ProtectedCount, UnknownCount: rep.UnknownCount, Truncated: rep.Truncated, Disclaimer: "This hypothetical analysis describes defensive dependencies. It cannot establish compromise or predict exploitation."}
	if rep.Truncated {
		out.TruncationReason = "Analysis incomplete. Check the graph limits and available evidence."
	}
	if !opt.detailed() {
		return out
	}
	for _, a := range rep.Affected {
		next := AffectedAsset{AssetID: mapped(a.AssetID, p.assets), Class: allowed(a.Class, AssetUnmanaged, AllAssetClasses...), HopDepth: a.HopDepth,
			Tier: allowed(a.Tier, ImpactInsufficientEvidence, ImpactStrongTrustDependency, ImpactConditionalExposure, ImpactProtectedByControls)}
		for i, part := range a.RelationshipPath {
			label := mapped(part, p.assets)
			if i%2 == 1 {
				label = relationLabel(part)
			}
			next.RelationshipPath = append(next.RelationshipPath, label)
		}
		next.Explanation = fmt.Sprintf("The hypothetical dependency crosses %d boundaries.", a.HopDepth)
		switch next.Tier {
		case ImpactProtectedByControls:
			next.DefensiveAction = "Keep monitoring the verified boundary controls."
		case ImpactStrongTrustDependency:
			next.DefensiveAction = "Prioritize review of access rights and isolation."
		case ImpactConditionalExposure:
			next.DefensiveAction = "Verify authentication, authorization and boundary policy."
		default:
			next.DefensiveAction = "Collect fresh authorized evidence for this dependency."
		}
		out.Affected = append(out.Affected, next)
	}
	return out
}

// ExportCounterfactual emits typed simulated changes and recomputed text.
func ExportCounterfactual(res CounterfactualResult, env Environment, opt ExportOptions) CounterfactualResult {
	p := exportPolicyFor(env, opt)
	out := res
	out.AppliedChanges = nil
	for _, ch := range res.AppliedChanges {
		change := CounterfactualChange{Kind: allowed(ch.Kind, "unknown", ChangeSegmentZone, ChangeRestrictAdminTrust, ChangeIsolateUnmanaged, ChangeRequireStrongCrypto)}
		if opt.detailed() {
			change.AssetID = mapped(ch.AssetID, p.assets)
			change.TargetID = mapped(ch.TargetID, p.assets)
			change.SegmentID = mapped(ch.SegmentID, p.segments)
		}
		out.AppliedChanges = append(out.AppliedChanges, change)
	}
	out.Summary = fmt.Sprintf("Simulation only. Segmentation findings change from %d to %d. Strong trust dependencies change from %d to %d.", out.BeforeFindingsCount, out.AfterFindingsCount, out.BeforeStrongImpactAssets, out.AfterStrongImpactAssets)
	return out
}
