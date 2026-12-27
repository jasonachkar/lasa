package netsec

import (
	jsonv2 "encoding/json/v2"
	"fmt"
	"net/netip"
	"sort"
	"strings"
	"time"

	"github.com/jasonachkar/lasa/internal/domain"
	"github.com/jasonachkar/lasa/internal/storage"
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
	signedPolicy  bool
	receipt       *policyReceipt
	Coverage      *PolicyCoverage     `json:"coverage,omitempty"`
	ExpiresAt     time.Time           `json:"expires_at,omitzero"`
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
	if err := jsonv2.Unmarshal(raw, &imp, jsonv2.RejectUnknownMembers(true)); err != nil {
		return TopologyImport{}, fmt.Errorf("invalid topology JSON or unsupported field")
	}
	if err := validateTopology(imp); err != nil {
		return TopologyImport{}, err
	}
	for i, a := range imp.Assets {
		imp.Assets[i] = offlineAsset(a)
	}
	for i, c := range imp.Connections {
		imp.Connections[i] = untrustedConnection(c)
	}
	for i, r := range imp.Relationships {
		imp.Relationships[i] = untrustedRelationship(r)
	}
	return imp, nil
}

// LoadTopologyImportFile reads a bounded offline topology JSON file.
func LoadTopologyImportFile(path string) (TopologyImport, error) {
	imp, _, err := ReadTopology(path, maxImportBytes)
	return imp, err
}

// ReadTopology charges the bytes actually read against the caller's remaining
// budget. The size check and bounded read refer to the same open regular file.
func ReadTopology(path string, remaining int64) (TopologyImport, int64, error) {
	raw, err := readTopologyBytes(path, remaining)
	if err != nil {
		return TopologyImport{}, 0, err
	}
	imp, err := ParseTopologyImport(raw)
	return imp, int64(len(raw)), err
}

func readTopologyBytes(path string, remaining int64) ([]byte, error) {
	if remaining <= 0 {
		return nil, fmt.Errorf("network input budget exhausted")
	}
	raw, err := storage.Read(path, min(remaining, maxImportBytes))
	if err != nil {
		return nil, fmt.Errorf("cannot read a bounded regular topology file")
	}
	return raw, nil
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
	hostAsset := assetFromSnapshot(snap, EnrollmentImported)
	env.Assets = append(env.Assets, hostAsset)

	// Extract passive listening socket hints as local-only exposure posture.
	// Never infer remote peer identities or internet reachability from wildcard binds.
	seen := map[string]bool{}
	for _, sock := range snap.Sockets {
		ip, parseErr := netip.ParseAddr(strings.Trim(sock.Address, "[]"))
		loopback := parseErr == nil && ip.Unmap().IsLoopback()
		if sock.Address == "" || loopback || strings.EqualFold(sock.State, "CLOSE") {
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
	attachCrossAssetResults(&env)
	addHostControlTotals(&env, []domain.Snapshot{snap})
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
	if len(imports) == 1 {
		env.receipt = imports[0].receipt
	}
	count := 0
	for _, imp := range imports {
		if len(imp.Assets) > MaxTopologyAssets-len(env.Assets) || len(imp.Connections) > MaxTopologyConnections-len(env.Connections) || len(imp.Relationships) > MaxTopologyRelationships-len(env.Relationships) || len(imp.Segments) > MaxTopologySegments-len(env.Segments) {
			env.Truncated = true
			env.TruncationReason = "aggregate topology budget exceeded"
			break
		}
		env.Segments = append(env.Segments, imp.Segments...)
		for _, a := range imp.Assets {
			count += len(a.Evidence) + len(a.DeviceEvidence)
			if count > MaxTopologyEvidence {
				env.Truncated = true
				env.TruncationReason = "aggregate device evidence budget exceeded"
				break
			}
			// Only the package's authenticating providers issue receipts.
			// Never accept verification fields deserialized from an asset.
			if len(a.receipts) == 0 {
				a = offlineAsset(a)
			}
			if a.LastObserved.IsZero() {
				a.LastObserved = imp.CollectedAt
			}
			env.Assets = append(env.Assets, a)
		}
		if env.Truncated {
			break
		}
		for _, c := range imp.Connections {
			if !c.verified(now) {
				c = untrustedConnection(c)
			}
			env.Connections = append(env.Connections, c)
		}
		for _, r := range imp.Relationships {
			if !r.verified(now) {
				r = untrustedRelationship(r)
			}
			env.Relationships = append(env.Relationships, r)
		}
	}
	sort.SliceStable(env.Assets, func(i, j int) bool { return env.Assets[i].ID < env.Assets[j].ID })
	env.InventorySummary = SummarizeInventory(env.Assets, DefaultEvidenceAge, now)
	for _, a := range env.Assets {
		env.DeviceResults = append(env.DeviceResults, AssessDeviceControlsAt(a, now)...)
	}
	env.SegmentationFindings = AnalyzeSegmentation(&env)
	attachCrossAssetResults(&env)
	addHostControlTotals(&env, snaps)
	return env
}

func addHostControlTotals(env *Environment, snaps []domain.Snapshot) {
	if env.hostControlsByAsset == nil {
		env.hostControlsByAsset = map[string]HostControlTotals{}
		env.hostOutcomes = map[string][]hostOutcome{}
	}
	for _, snap := range snaps {
		id := "host:" + snap.Host.ID
		var tot HostControlTotals
		if snap.Assessment != nil && len(snap.ControlResults) == 0 {
			tot.NotAssessed = snap.Assessment.NotAssessed
			tot.Passed = snap.Assessment.Passed
			tot.Failed = snap.Assessment.Failed
			tot.Unknown = snap.Assessment.Unknown
			tot.NotApplicable = snap.Assessment.NotApplicable
			tot.Errors = snap.Assessment.Errors
		} else {
			for _, r := range snap.ControlResults {
				env.hostOutcomes[id] = append(env.hostOutcomes[id], hostOutcome{r.Status, r.Severity})
				switch r.Status {
				case domain.ControlPass:
					tot.Passed++
				case domain.ControlFail:
					tot.Failed++
				case domain.ControlUnknown:
					tot.Unknown++
				case domain.ControlNotApplicable:
					tot.NotApplicable++
				case domain.ControlError:
					tot.Errors++
				default:
					tot.NotAssessed++
				}
			}
		}
		env.hostControlsByAsset[id] = tot
		env.HostControls.Passed += tot.Passed
		env.HostControls.Failed += tot.Failed
		env.HostControls.Unknown += tot.Unknown
		env.HostControls.NotApplicable += tot.NotApplicable
		env.HostControls.Errors += tot.Errors
		env.HostControls.NotAssessed += tot.NotAssessed
	}
}

func assetFromSnapshot(snap domain.Snapshot, enroll EnrollmentStatus) Asset {
	// A scan profile is an operator choice, not proof of the device role.
	class, state := AssetUnmanaged, ClassUnknown
	edition := strings.ToLower(snap.Host.Distribution)
	switch strings.ToLower(snap.Host.OS) {
	case "darwin", "macos":
		class, state = AssetMacOSWorkstation, ClassLowConfidence
	case "linux":
		if strings.Contains(edition, "server") {
			class, state = AssetLinuxServer, ClassLowConfidence
		} else if strings.Contains(edition, "workstation") || strings.Contains(edition, "desktop") {
			class, state = AssetLinuxWorkstation, ClassLowConfidence
		}
	case "windows":
		if strings.Contains(edition, "server") {
			class, state = AssetWindowsServer, ClassLowConfidence
		} else if strings.Contains(edition, "windows 11") || strings.Contains(edition, "windows 10") {
			class, state = AssetWindowsWorkstation, ClassLowConfidence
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
		ClassificationState: state,
		OSFamily:            snap.Host.OS,
		SoftwareVersion:     snap.Host.Distribution,
		Interfaces:          ifaces,
		ObservedAddresses:   addrs,
		Enrollment:          enroll,
		AssessmentCapable:   false,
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

func hasAsset(assets []Asset, id string) bool {
	for _, a := range assets {
		if a.ID == id {
			return true
		}
	}
	return false
}
