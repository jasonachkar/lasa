package netsec

import (
	"encoding/json"
	"fmt"
	"os"
	"sort"
	"strings"
	"time"

	"github.com/jasonachkar/lasa/internal/domain"
)

const (
	// NetworkReportSchema versions offline/passive network environment reports.
	NetworkReportSchema = "lasa.network.report/v1"
	// FleetReportSchema versions enrolled fleet posture reports.
	FleetReportSchema = "lasa.fleet.report/v1"

	maxImportBytes = 16 << 20 // 16 MiB bound for untrusted topology imports
)

// OperatingMode separates passive local, offline combined, and authorized fleet assessment.
type OperatingMode string

const (
	ModeLocalPassive    OperatingMode = "local_passive"
	ModeOfflineCombined OperatingMode = "offline_combined"
	ModeAuthorizedFleet OperatingMode = "authorized_fleet"
)

// TopologyImport represents an explicitly supplied, offline infrastructure or
// device-management evidence bundle.
type TopologyImport struct {
	Schema        string              `json:"schema"`
	Source        string              `json:"source"`
	CollectedAt   time.Time           `json:"collected_at"`
	Scope         string              `json:"scope"`
	Assets        []Asset             `json:"assets,omitempty"`
	Segments      []NetworkSegment    `json:"segments,omitempty"`
	Connections   []ConnectionRecord  `json:"connections,omitempty"`
	Relationships []TrustRelationship `json:"relationships,omitempty"`
}

// ParseTopologyImport strictly parses and bounds an untrusted topology JSON document.
func ParseTopologyImport(raw []byte) (TopologyImport, error) {
	var imp TopologyImport
	if len(raw) == 0 {
		return imp, fmt.Errorf("empty topology import")
	}
	if len(raw) > maxImportBytes {
		return imp, fmt.Errorf("topology import exceeds %d-byte limit", maxImportBytes)
	}
	if err := json.Unmarshal(raw, &imp); err != nil {
		return imp, fmt.Errorf("invalid topology import JSON: %w", err)
	}
	if imp.Source == "" {
		return imp, fmt.Errorf("topology import requires non-empty source provenance")
	}
	if len(imp.Assets) > MaxTopologyAssets || len(imp.Connections) > MaxTopologyConnections {
		return imp, fmt.Errorf("topology import exceeds structural budget (assets=%d, connections=%d)", len(imp.Assets), len(imp.Connections))
	}
	// Strip any sensitive patterns embedded in imported metadata strings.
	for i := range imp.Assets {
		imp.Assets[i].Hostname = domain.ScrubText(imp.Assets[i].Hostname)
		imp.Assets[i].Vendor = domain.ScrubText(imp.Assets[i].Vendor)
		imp.Assets[i].Model = domain.ScrubText(imp.Assets[i].Model)
		if imp.Assets[i].DeviceEvidence != nil {
			for k, v := range imp.Assets[i].DeviceEvidence {
				if domain.IsSensitiveKey(k) {
					imp.Assets[i].DeviceEvidence[k] = domain.PresenceState(strings.TrimSpace(v) != "")
				} else {
					imp.Assets[i].DeviceEvidence[k] = domain.ScrubText(v)
				}
			}
		}
	}
	return imp, nil
}

// LoadTopologyImportFile reads a bounded offline topology JSON file.
func LoadTopologyImportFile(path string) (TopologyImport, error) {
	fi, err := os.Lstat(path)
	if err != nil {
		return TopologyImport{}, err
	}
	if !fi.Mode().IsRegular() {
		return TopologyImport{}, fmt.Errorf("topology import must be a regular file")
	}
	if fi.Size() > maxImportBytes {
		return TopologyImport{}, fmt.Errorf("topology import exceeds %d-byte limit", maxImportBytes)
	}
	raw, err := os.ReadFile(path) // #nosec G304 -- explicitly supplied by user via --import
	if err != nil {
		return TopologyImport{}, err
	}
	return ParseTopologyImport(raw)
}

// BuildLocalPassiveEnvironment extracts Mode A (strictly passive, zero network
// calls) asset, interface, listening-service, and connection posture from a single
// host Snapshot. It never probes neighbors or assumes upstream visibility.
func BuildLocalPassiveEnvironment(snap domain.Snapshot, now time.Time) Environment {
	if now.IsZero() {
		now = time.Now().UTC()
	}
	env := Environment{
		Schema:                  NetworkReportSchema,
		Mode:                    ModeLocalPassive,
		GeneratedAt:             now,
		Scope:                   "local_host_passive:" + snap.Host.ID,
		TopologyRedactedDefault: true,
	}
	hostAsset := assetFromSnapshot(snap, EnrollmentEnrolled)
	env.Assets = append(env.Assets, hostAsset)

	// Extract passive listening socket hints as local-only exposure posture.
	// Never infer remote peer identities or internet reachability from wildcard binds.
	seen := map[string]bool{}
	for _, sock := range snap.Sockets {
		if sock.Address == "" || strings.EqualFold(sock.State, "CLOSE") {
			continue
		}
		key := fmt.Sprintf("%s|%s:%d|%s", sock.Protocol, sock.Address, sock.Port, sock.State)
		if seen[key] {
			continue
		}
		seen[key] = true
		if len(env.Connections) >= MaxTopologyConnections {
			env.Truncated = true
			env.TruncationReason = "passive socket connection limit reached"
			break
		}
		scopePeer := "scope:unknown_upstream"
		if !hasAsset(env.Assets, scopePeer) && len(env.Assets) < MaxTopologyAssets {
			env.Assets = append(env.Assets, Asset{
				ID:                  scopePeer,
				Class:               AssetUnmanaged,
				ClassificationState: ClassUnknown,
				Enrollment:          EnrollmentUnverified,
				AssessmentCapable:   false,
				EvidenceSource:      "passive_local_listener",
				LastObserved:        snap.Completed,
			})
		}
		transportSec := EvUnknown
		if IsLegacyCleartextService(sock.Port, "") {
			transportSec = EvVerifiedWeak
		}
		env.Connections = append(env.Connections, ConnectionRecord{
			ID:                fmt.Sprintf("conn-%d", len(env.Connections)+1),
			Kind:              ConnWorkloadToSvc,
			SourceAssetID:     scopePeer,
			DestAssetID:       hostAsset.ID,
			Direction:         "inbound",
			Transport:         strings.ToLower(sock.Protocol),
			DestPort:          sock.Port,
			State:             ConnPotential,
			TransportSecurity: transportSec,
			EndpointAuth:      EvUnknown,
			Authorization:     EvUnknown,
			Isolation:         EvUnknown,
			HostPosture:       EvPartial,
			EvidenceSource:    "passive_local_listener",
			ObservedAt:        snap.Completed,
			Notes:             []string{"Wildcard or local listening socket does not prove internet reachability, peer identity, or authorization."},
		})
	}

	env.InventorySummary = SummarizeInventory(env.Assets, 72*time.Hour, now)
	env.SegmentationFindings = AnalyzeSegmentation(&env)
	return env
}

// CombineOfflineReports builds Mode B (offline multi-host + imported topology)
// strictly without network access, preserving provenance and flagging conflicts.
func CombineOfflineReports(snaps []domain.Snapshot, imports []TopologyImport, now time.Time) Environment {
	if now.IsZero() {
		now = time.Now().UTC()
	}
	env := Environment{
		Schema:                  NetworkReportSchema,
		Mode:                    ModeOfflineCombined,
		GeneratedAt:             now,
		Scope:                   fmt.Sprintf("offline_combined:%d_hosts_%d_imports", len(snaps), len(imports)),
		TopologyRedactedDefault: true,
	}
	for _, s := range snaps {
		if len(env.Assets) >= MaxTopologyAssets {
			env.Truncated = true
			env.TruncationReason = "asset budget exceeded"
			break
		}
		env.Assets = append(env.Assets, assetFromSnapshot(s, EnrollmentImported))
	}
	for _, imp := range imports {
		env.Segments = append(env.Segments, imp.Segments...)
		for _, a := range imp.Assets {
			if len(env.Assets) >= MaxTopologyAssets {
				env.Truncated = true
				env.TruncationReason = "asset budget exceeded"
				break
			}
			if a.EvidenceSource == "" {
				a.EvidenceSource = imp.Source
			}
			if a.LastObserved.IsZero() {
				a.LastObserved = imp.CollectedAt
			}
			env.Assets = append(env.Assets, a)
		}
		for _, c := range imp.Connections {
			if len(env.Connections) >= MaxTopologyConnections {
				env.Truncated = true
				env.TruncationReason = "connection budget exceeded"
				break
			}
			if c.EvidenceSource == "" {
				c.EvidenceSource = imp.Source
			}
			env.Connections = append(env.Connections, c)
		}
		env.Relationships = append(env.Relationships, imp.Relationships...)
	}

	// Evaluate device-specific controls strictly for assets carrying authorized evidence.
	for _, a := range env.Assets {
		env.DeviceResults = append(env.DeviceResults, AssessDeviceControls(a)...)
	}
	sort.Slice(env.Assets, func(i, j int) bool { return env.Assets[i].ID < env.Assets[j].ID })
	env.InventorySummary = SummarizeInventory(env.Assets, 72*time.Hour, now)
	env.SegmentationFindings = AnalyzeSegmentation(&env)
	return env
}

func assetFromSnapshot(snap domain.Snapshot, enroll EnrollmentStatus) Asset {
	class := AssetLinuxServer
	switch strings.ToLower(snap.Host.OS) {
	case "darwin", "macos":
		class = AssetMacOSWorkstation
	case "windows":
		class = AssetWindowsWorkstation
		if strings.Contains(strings.ToLower(snap.Host.Distribution), "server") {
			class = AssetWindowsServer
		}
	default:
		if strings.Contains(strings.ToLower(snap.Profile), "desktop") {
			class = AssetLinuxWorkstation
		}
	}
	var addrs []string
	var ifaces []NetworkInterface
	for _, ni := range snap.Interfaces {
		ifaces = append(ifaces, NetworkInterface{
			Name:      ni.Name,
			Addresses: ni.Addresses,
		})
		addrs = append(addrs, ni.Addresses...)
	}
	a := Asset{
		ID:                  "host:" + snap.Host.ID,
		StableHostID:        snap.Host.ID,
		BootID:              snap.Host.BootID,
		Class:               class,
		ClassificationState: ClassVerified,
		OSFamily:            snap.Host.OS,
		SoftwareVersion:     snap.Host.Distribution,
		Interfaces:          ifaces,
		ObservedAddresses:   addrs,
		Enrollment:          enroll,
		AssessmentCapable:   true,
		EvidenceSource:      "lasa_host_report:" + snap.ScanID,
		LastObserved:        snap.Completed,
		LastAssessed:        snap.Completed,
	}
	if snap.Assessment != nil {
		a.PostureSummary = &AssetPostureBrief{
			Verdict:           string(snap.Assessment.Verdict),
			Passed:            snap.Assessment.Passed,
			Failed:            snap.Assessment.Failed,
			Unknown:           snap.Assessment.Unknown,
			NotApplicable:     snap.Assessment.NotApplicable,
			ConclusivePercent: snap.Assessment.ConclusivePercent(),
		}
	}
	return a
}

func peerAddrBucket(remote string) string {
	// Strip port without failing on bracketed IPv6.
	if strings.HasPrefix(remote, "[") {
		if idx := strings.IndexByte(remote, ']'); idx > 1 {
			return remote[1:idx]
		}
	}
	if idx := strings.LastIndexByte(remote, ':'); idx > 0 {
		return remote[:idx]
	}
	return remote
}

func hasAsset(assets []Asset, id string) bool {
	for _, a := range assets {
		if a.ID == id {
			return true
		}
	}
	return false
}
