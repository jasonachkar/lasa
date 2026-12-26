package netsec

import (
	"fmt"
	"net"
	"runtime"
	"sort"
	"strings"
	"time"

	"github.com/jasonachkar/lasa/internal/discovery"
)

// EnvironmentFromDiscovery converts a passive local snapshot into an inventory.
// Neighbors remain unverified and unauthorized. Classification is inference only.
func EnvironmentFromDiscovery(snap discovery.Snapshot, now time.Time) Environment {
	if now.IsZero() {
		now = snap.CollectedAt
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}
	env := Environment{
		Schema:                  NetworkReportSchema,
		Mode:                    ModeLocalPassive,
		GeneratedAt:             now,
		Scope:                   "local_passive_discovery",
		TopologyRedactedDefault: true,
		MissingVisibilityHints: append([]string{
			"Passive discovery never authorizes assessment of a neighbor.",
			"Absence from a neighbor table is not evidence that a device left the environment.",
		}, snap.Limitations...),
	}
	localClass := ClassifyAsset([]ClassificationSignal{{Kind: "os_family", Value: runtime.GOOS, Weight: 4}}, true)
	local := Asset{
		ID:                  "local:observer",
		Class:               localClass.Class,
		ClassificationState: ClassVerified,
		OSFamily:            runtime.GOOS,
		Enrollment:          EnrollmentUnverified,
		AssessmentCapable:   true,
		EvidenceSource:      "local_authenticated_collector",
		FirstObserved:       now,
		LastObserved:        now,
	}
	for _, iface := range snap.Interfaces {
		local.Interfaces = append(local.Interfaces, NetworkInterface{Name: iface.Name, MAC: iface.MAC, Addresses: iface.Addresses, IsVPN: iface.VPN})
		local.ObservedAddresses = append(local.ObservedAddresses, iface.Addresses...)
	}
	env.Assets = append(env.Assets, local)

	gateways := map[string]bool{}
	for _, r := range snap.Routes {
		if r.Gateway != "" && r.Gateway != "0.0.0.0" && r.Gateway != "::" {
			gateways[r.Gateway] = true
		}
	}
	addrToID := map[string]string{}
	merged := map[string]int{}
	gatewayMAC := map[string]bool{}
	for _, n := range snap.Neighbors {
		if !deviceNeighbor(n) {
			continue
		}
		if gateways[n.Address] {
			if mac := normalizeMAC(n.MAC); mac != "" {
				gatewayMAC[mac] = true
			}
		}
		key := neighborKey(n)
		if idx, ok := merged[key]; ok {
			asset := &env.Assets[idx]
			asset.ObservedAddresses = appendUnique(asset.ObservedAddresses, n.Address)
			asset.Interfaces = mergeNeighborInterface(asset.Interfaces, n)
			addrToID[n.Address] = asset.ID
			if gatewayMAC[normalizeMAC(n.MAC)] || gateways[n.Address] {
				class := ClassifyAsset(neighborSignals(n, true), false)
				asset.Class = class.Class
				asset.ClassificationState = class.State
				asset.Conflicts = class.Conflicts
			}
			continue
		}
		if len(env.Assets) >= MaxTopologyAssets {
			env.Truncated = true
			env.TruncationReason = "discovery neighbor budget exceeded"
			break
		}
		class := ClassifyAsset(neighborSignals(n, gateways[n.Address] || gatewayMAC[normalizeMAC(n.MAC)]), false)
		id := discoveryAssetID(n)
		addrToID[n.Address] = id
		merged[key] = len(env.Assets)
		env.Assets = append(env.Assets, Asset{
			ID:                  id,
			Class:               class.Class,
			ClassificationState: class.State,
			ObservedAddresses:   []string{n.Address},
			Interfaces:          []NetworkInterface{{Name: n.Interface, MAC: n.MAC, Addresses: []string{n.Address}}},
			Enrollment:          EnrollmentUnverified,
			AssessmentCapable:   false,
			EvidenceSource:      "passive_neighbor",
			FirstObserved:       now,
			LastObserved:        now,
			Conflicts:           class.Conflicts,
		})
	}
	for _, sock := range snap.Sockets {
		remoteHost, _, err := net.SplitHostPort(sock.Remote)
		if err != nil || remoteHost == "" || remoteHost == "0.0.0.0" || remoteHost == "::" || remoteHost == "127.0.0.1" || remoteHost == "::1" {
			continue
		}
		destID, ok := addrToID[remoteHost]
		if !ok {
			continue
		}
		if len(env.Connections) >= MaxTopologyConnections {
			env.Truncated = true
			env.TruncationReason = "discovery connection budget exceeded"
			break
		}
		env.Connections = append(env.Connections, ConnectionRecord{
			ID:                fmt.Sprintf("obs:%s:%s", sock.Protocol, sock.Remote),
			Kind:              ConnHostToHost,
			SourceAssetID:     local.ID,
			DestAssetID:       destID,
			Direction:         "outbound",
			Transport:         sock.Protocol,
			State:             ConnObserved,
			TransportSecurity: EvUnknown,
			EndpointAuth:      EvUnknown,
			Authorization:     EvUnknown,
			Isolation:         EvUnknown,
			HostPosture:       EvUnknown,
			EvidenceSource:    "passive_local_socket",
			ObservedAt:        now,
			Notes:             []string{"Observed local socket metadata is not verified reachability or authorization."},
		})
	}
	sort.Slice(env.Assets, func(i, j int) bool { return env.Assets[i].ID < env.Assets[j].ID })
	sort.Slice(env.Connections, func(i, j int) bool { return env.Connections[i].ID < env.Connections[j].ID })
	env.InventorySummary = SummarizeInventory(env.Assets, DefaultEvidenceAge, now)
	env.SegmentationFindings = AnalyzeSegmentation(&env)
	attachCrossAssetResults(&env)
	return env
}

// MergeDiscovery retains previously observed assets when a later neighbor table
// omits them. Omission is recorded as reduced visibility, not departure.
func MergeDiscovery(previous, next Environment, now time.Time) Environment {
	if now.IsZero() {
		now = time.Now().UTC()
	}
	out := cloneEnvironment(next)
	seen := map[string]int{}
	for i, a := range out.Assets {
		seen[discoveryKey(a)] = i
		if a.FirstObserved.IsZero() {
			out.Assets[i].FirstObserved = a.LastObserved
		}
	}
	for _, prev := range previous.Assets {
		key := discoveryKey(prev)
		if idx, ok := seen[key]; ok {
			if !prev.FirstObserved.IsZero() && (out.Assets[idx].FirstObserved.IsZero() || prev.FirstObserved.Before(out.Assets[idx].FirstObserved)) {
				out.Assets[idx].FirstObserved = prev.FirstObserved
			}
			continue
		}
		kept := prev
		kept.Stale = true
		kept.Conflicts = append(append([]string(nil), prev.Conflicts...), "not present in the latest neighbor table; absence is not proof the device left")
		out.Assets = append(out.Assets, kept)
	}
	out.GeneratedAt = now
	out.InventorySummary = SummarizeInventory(cloneAssets(out.Assets), DefaultEvidenceAge, now)
	out.MissingVisibilityHints = append(out.MissingVisibilityHints, "Devices missing from the latest neighbor table remain inventoried until verified otherwise.")
	return out
}

func discoveryAssetID(n discovery.Neighbor) string {
	if mac := normalizeMAC(n.MAC); mac != "" {
		return "neigh:" + mac
	}
	return "neigh:" + strings.ReplaceAll(n.Address, ":", "-")
}

func neighborKey(n discovery.Neighbor) string {
	if mac := normalizeMAC(n.MAC); mac != "" {
		return "mac:" + mac
	}
	return "ip:" + strings.TrimSpace(n.Address)
}

func neighborSignals(n discovery.Neighbor, gateway bool) []ClassificationSignal {
	var signals []ClassificationSignal
	if gateway {
		signals = append(signals, ClassificationSignal{Kind: "gateway", Value: "default-gateway", Weight: 3})
	}
	if n.MAC != "" {
		signals = append(signals, ClassificationSignal{Kind: "mac_vendor", Value: vendorHint(n.MAC), Weight: 1})
	}
	return signals
}

func deviceNeighbor(n discovery.Neighbor) bool {
	addr := strings.TrimSpace(n.Address)
	if addr == "" {
		return false
	}
	host := addr
	if i := strings.IndexByte(host, '%'); i >= 0 {
		host = host[:i]
	}
	if ip := net.ParseIP(host); ip != nil {
		if ip.IsLoopback() || ip.IsUnspecified() || ip.IsMulticast() || ip.Equal(net.IPv4bcast) {
			return false
		}
	}
	mac := strings.TrimSpace(n.MAC)
	if mac == "" {
		return true
	}
	hw, err := net.ParseMAC(mac)
	if err != nil || len(hw) < 6 || hw[0]&1 == 1 {
		return false
	}
	for _, b := range hw {
		if b != 0 {
			return true
		}
	}
	return false
}

func normalizeMAC(mac string) string {
	hw, err := net.ParseMAC(strings.TrimSpace(mac))
	if err != nil || len(hw) < 6 {
		return ""
	}
	return strings.ReplaceAll(strings.ToLower(hw.String()), ":", "")
}

func appendUnique(in []string, value string) []string {
	for _, existing := range in {
		if existing == value {
			return in
		}
	}
	return append(in, value)
}

func mergeNeighborInterface(in []NetworkInterface, n discovery.Neighbor) []NetworkInterface {
	for i := range in {
		if in[i].Name == n.Interface && strings.EqualFold(in[i].MAC, n.MAC) {
			in[i].Addresses = appendUnique(in[i].Addresses, n.Address)
			return in
		}
	}
	return append(in, NetworkInterface{Name: n.Interface, MAC: n.MAC, Addresses: []string{n.Address}})
}

func discoveryKey(a Asset) string {
	if len(a.Interfaces) > 0 {
		if mac := normalizeMAC(a.Interfaces[0].MAC); mac != "" {
			return "mac:" + mac
		}
	}
	if len(a.ObservedAddresses) > 0 {
		return "ip:" + a.ObservedAddresses[0]
	}
	return "id:" + a.ID
}

func vendorHint(mac string) string {
	hw, err := net.ParseMAC(mac)
	if err != nil || len(hw) < 3 {
		return ""
	}
	prefix := fmt.Sprintf("%02x:%02x:%02x", hw[0], hw[1], hw[2])
	switch prefix {
	case "00:1b:21", "00:1c:b3", "3c:5a:b4", "f0:18:98":
		return "Apple"
	case "00:1a:a1", "00:0c:29", "00:50:56":
		return "VMware"
	default:
		return prefix
	}
}
