package netsec

import (
	"cmp"
	"net"
	"net/netip"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/jasonachkar/lasa/internal/discovery"
	"github.com/jasonachkar/lasa/internal/domain"
)

// Neighbor identities are local, interface-scoped correlations. They never
// act as proof of device identity, enrollment, authorization or assessment.
type neighborScope struct {
	iface   string
	address netip.Addr
}

type neighborGroup struct {
	id, iface, mac string
	addresses      map[netip.Addr]bool
	gateway        bool
	signals        []ClassificationSignal
}

type passiveIndex struct {
	names     map[string]string
	peers     map[neighborScope]*neighborGroup
	groups    map[string]*neighborGroup
	gateways  map[neighborScope]bool
	ambiguous bool
}

func (p *passiveIndex) scope(address netip.Addr, iface string) neighborScope {
	if address.Zone() != "" {
		iface = address.Zone()
	}
	if v := p.names[iface]; v != "" {
		iface = v
	}
	return neighborScope{iface, address.WithZone("").Unmap()}
}

// An unscoped remote address can be joined only when unique across all
// interfaces. A scoped address must have exactly one matching neighbor.
func (p *passiveIndex) register(key neighborScope, g *neighborGroup) {
	if other, ok := p.peers[key]; ok && other != g {
		p.peers[key] = nil
		p.ambiguous = true
		return
	}
	p.peers[key] = g
}

func (p *passiveIndex) observe(n discovery.Neighbor) {
	switch strings.ToLower(n.State) {
	case "failed", "incomplete", "unreachable":
		return
	}
	ip, err := netip.ParseAddr(strings.TrimSpace(n.Address))
	if err != nil {
		return
	}
	k := p.scope(ip, n.Interface)
	if !k.address.IsValid() || k.address.IsUnspecified() || k.address.IsLoopback() || k.address.IsMulticast() || k.address == netip.AddrFrom4([4]byte{255, 255, 255, 255}) {
		return
	}
	id := "address:" + k.address.String()
	mac := ""
	if n.MAC != "" {
		hw, err := net.ParseMAC(strings.TrimSpace(n.MAC))
		if err != nil || len(hw) != 6 && len(hw) != 8 || hw[0]&1 == 1 || allZero(hw) {
			return
		}
		mac = hw.String()
		id = strings.ReplaceAll(mac, ":", "")
	}
	groupKey := k.iface + "\x00" + id
	g := p.groups[groupKey]
	if g == nil {
		g = &neighborGroup{id: "neigh:" + id, iface: k.iface, mac: mac, addresses: map[netip.Addr]bool{}}
		p.groups[groupKey] = g
	}
	g.addresses[k.address] = true
	g.gateway = g.gateway || p.gateways[k]
	p.register(k, g)
	p.register(neighborScope{address: k.address}, g)
}

func allZero(b []byte) bool {
	for _, v := range b {
		if v != 0 {
			return false
		}
	}
	return true
}

func (p *passiveIndex) finalizeIDs() {
	counts := map[string]int{}
	for _, g := range p.groups {
		counts[g.id]++
	}
	for _, g := range p.groups {
		if counts[g.id] > 1 {
			g.id += ":" + domain.Hash(g.iface)[:12]
		}
		if !g.gateway {
			for addr := range g.addresses {
				k := neighborScope{address: addr}
				if p.gateways[k] && p.peers[k] == g {
					g.gateway = true
					break
				}
			}
		}
	}
}

func (g *neighborGroup) asset(at time.Time) Asset {
	var addresses []string
	for addr := range g.addresses {
		addresses = append(addresses, addr.String())
	}
	slices.Sort(addresses)
	signals := g.signals
	if g.gateway {
		signals = append(signals, ClassificationSignal{Kind: "gateway", Value: "gateway", Weight: 2})
	}
	// These documented virtual adapter prefixes suggest a guest adapter.
	// They cannot establish the operating system, hypervisor or publisher.
	if strings.HasPrefix(g.mac, "00:0c:29:") || strings.HasPrefix(g.mac, "00:50:56:") {
		signals = append(signals, ClassificationSignal{Kind: "mac_vendor", Value: "VMware", Weight: 1})
	}
	class := ClassifyAsset(signals, false)
	return Asset{ID: g.id, Class: class.Class, ClassificationState: class.State, Conflicts: class.Conflicts,
		ObservedAddresses: addresses, Interfaces: []NetworkInterface{{Name: g.iface, MAC: g.mac, Addresses: slices.Clone(addresses)}},
		Enrollment: EnrollmentUnverified, EvidenceSource: "passive_neighbor", FirstObserved: at, LastObserved: at}
}

func (p *passiveIndex) connections(sockets []discovery.Socket, at time.Time) []ConnectionRecord {
	seen := map[string]bool{}
	var out []ConnectionRecord
	for _, s := range sockets {
		state := strings.ToLower(s.State)
		proto := strings.ToLower(s.Protocol)
		switch proto {
		case "tcp", "tcp6":
			if state != "established" {
				continue
			}
		case "udp", "udp6":
		default:
			continue
		}
		remote, err := netip.ParseAddrPort(s.Remote)
		if err != nil || remote.Port() == 0 {
			continue
		}
		key := p.scope(remote.Addr(), "")
		peer := p.peers[key]
		if peer == nil {
			continue
		}
		// The socket table identifies two endpoints. It does not identify which
		// participant initiated the connection, nor the negotiated protocol.
		id := "obs:" + domain.Hash(peer.id, proto, s.Local, remote.String())
		if seen[id] {
			continue
		}
		seen[id] = true
		switch remote.Port() {
		case 631, 9100:
			peer.signals = append(peer.signals, ClassificationSignal{Kind: "service", Value: "ipp"})
		case 554:
			peer.signals = append(peer.signals, ClassificationSignal{Kind: "service", Value: "rtsp"})
		case 3260:
			peer.signals = append(peer.signals, ClassificationSignal{Kind: "service", Value: "iscsi"})
		}
		out = append(out, ConnectionRecord{ID: id, Kind: ConnHostToHost, SourceAssetID: "local:observer", DestAssetID: peer.id,
			Direction: "unknown", Transport: proto, DestPort: remote.Port(), State: ConnObserved,
			TransportSecurity: EvUnknown, EndpointAuth: EvUnknown, Authorization: EvUnknown, Isolation: EvUnknown, HostPosture: EvUnknown,
			EvidenceSource: "passive_local_socket", ObservedAt: at, Notes: []string{"Socket metadata alone does not verify reachability, direction or authorization."}})
	}
	slices.SortFunc(out, func(a, b ConnectionRecord) int { return cmp.Compare(a.ID, b.ID) })
	return out
}

// EnvironmentFromDiscovery converts a passive local snapshot into an inventory.
func EnvironmentFromDiscovery(snap discovery.Snapshot, now time.Time) Environment {
	at := snap.CollectedAt
	if now.IsZero() {
		now = at
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}
	if at.IsZero() {
		at = now
	}
	env := Environment{Schema: NetworkReportSchema, Mode: ModeLocalPassive, GeneratedAt: now, Scope: "local_passive_discovery", TopologyRedactedDefault: true,
		MissingVisibilityHints: slices.Clone(snap.Limitations), Truncated: snap.Truncated}
	for _, hint := range []string{"Passive discovery never authorizes assessment of a neighbor.", "Absence from a neighbor table is not evidence that a device left the environment."} {
		if !slices.Contains(env.MissingVisibilityHints, hint) {
			env.MissingVisibilityHints = append(env.MissingVisibilityHints, hint)
		}
	}
	local := Asset{ID: "local:observer", Class: AssetUnmanaged, ClassificationState: ClassUnknown, OSFamily: runtime.GOOS,
		Enrollment: EnrollmentUnverified, AssessmentCapable: true, EvidenceSource: "local_authenticated_collector", FirstObserved: at, LastObserved: at}
	p := passiveIndex{names: map[string]string{}, peers: map[neighborScope]*neighborGroup{}, groups: map[string]*neighborGroup{}, gateways: map[neighborScope]bool{}}
	for _, iface := range limitDiscovery(snap.Interfaces, discovery.MaxInterfaces, &env) {
		if iface.Index > 0 {
			p.names[strconv.Itoa(iface.Index)] = iface.Name
		}
		addresses := slices.Clone(limitDiscovery(iface.Addresses, 32, &env))
		local.Interfaces = append(local.Interfaces, NetworkInterface{Name: iface.Name, MAC: iface.MAC, Addresses: addresses, IsVPN: iface.VPN})
		local.ObservedAddresses = append(local.ObservedAddresses, addresses...)
	}
	env.Assets = append(env.Assets, local)
	for _, r := range limitDiscovery(snap.Routes, discovery.MaxRoutes, &env) {
		if addr, err := netip.ParseAddr(r.Gateway); err == nil && !addr.IsUnspecified() {
			p.gateways[p.scope(addr, r.Interface)] = true
		}
	}
	for _, n := range limitDiscovery(snap.Neighbors, discovery.MaxNeighbors, &env) {
		p.observe(n)
	}
	p.finalizeIDs()
	env.Connections = p.connections(limitDiscovery(snap.Sockets, discovery.MaxSockets, &env), at)
	for _, g := range p.groups {
		env.Assets = append(env.Assets, g.asset(at))
	}
	if p.ambiguous {
		env.MissingVisibilityHints = append(env.MissingVisibilityHints, "Overlapping neighbor addresses prevent unambiguous socket attribution.")
	}
	if env.Truncated {
		env.TruncationReason = "The passive collector reached a table limit or received an incomplete response."
	}
	finalizeDiscovery(&env)
	return env
}

func limitDiscovery[T any](values []T, limit int, env *Environment) []T {
	if len(values) > limit {
		env.Truncated = true
		return values[:limit]
	}
	return values
}

func finalizeDiscovery(env *Environment) {
	slices.SortFunc(env.Assets, func(a, b Asset) int { return cmp.Compare(a.ID, b.ID) })
	env.InventorySummary = SummarizeInventory(env.Assets, DefaultEvidenceAge, env.GeneratedAt)
	env.InventorySummary.Truncated = env.Truncated
	env.SegmentationFindings = AnalyzeSegmentation(env)
	attachCrossAssetResults(env)
}

// MergeDiscovery retains previously observed neighbors without inheriting
// any security results or authorization from a historical inventory.
func MergeDiscovery(previous, next Environment, now time.Time) Environment {
	if now.IsZero() {
		now = time.Now().UTC()
	}
	out := cloneEnvironment(next)
	out.GeneratedAt = now
	seen := map[string]int{}
	ids := map[string]bool{}
	for i, a := range out.Assets {
		seen[discoveryKey(a)] = i
		ids[a.ID] = true
	}
	for _, prev := range previous.Assets {
		if prev.EvidenceSource != "passive_neighbor" && prev.ID != "local:observer" {
			continue
		}
		key := discoveryKey(prev)
		if idx, ok := seen[key]; ok {
			current := &out.Assets[idx]
			if !prev.FirstObserved.IsZero() && prev.FirstObserved.Before(current.FirstObserved) && !prev.FirstObserved.After(prev.LastObserved) {
				current.FirstObserved = prev.FirstObserved
			}
			continue
		}
		if prev.ID == "local:observer" {
			continue
		}
		if len(out.Assets) >= MaxTopologyAssets {
			out.Truncated = true
			out.TruncationReason = "Passive inventory retention limit reached."
			break
		}
		id := prev.ID
		if ids[id] {
			id = "neigh:stale:" + domain.Hash(key)
		}
		ids[id] = true
		seen[key] = len(out.Assets)
		kept := Asset{ID: id, Class: prev.Class, ClassificationState: ClassUnknown, ObservedAddresses: prev.ObservedAddresses, Interfaces: prev.Interfaces,
			Enrollment: EnrollmentUnverified, EvidenceSource: "passive_neighbor", Stale: true, FirstObserved: prev.FirstObserved, LastObserved: prev.LastObserved}
		out.Assets = append(out.Assets, cloneAssets([]Asset{kept})[0])
	}
	finalizeDiscovery(&out)
	return out
}

func discoveryKey(a Asset) string {
	if a.ID == "local:observer" {
		return a.ID
	}
	if len(a.Interfaces) > 0 {
		iface := a.Interfaces[0]
		if iface.MAC != "" {
			return iface.Name + "\x00" + iface.MAC
		}
		if len(iface.Addresses) > 0 {
			return iface.Name + "\x00" + iface.Addresses[0]
		}
	}
	return a.ID
}
