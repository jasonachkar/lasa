package discovery

import (
	"context"
	"net"
	"strings"
	"time"
)

// Collect reads locally available networking state. It never sends probes,
// never captures packets, and never contacts discovered neighbors.
func Collect(ctx context.Context) (Snapshot, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	snap := Snapshot{CollectedAt: time.Now().UTC()}
	if err := ctx.Err(); err != nil {
		return snap, err
	}
	ifaces, err := collectInterfaces(ctx, &snap)
	if err != nil {
		snap.Limitations = append(snap.Limitations, "Interface enumeration was incomplete.")
	}
	snap.Interfaces = ifaces
	snap.Limitations = append(snap.Limitations, interfaceKindNotes(ifaces)...)
	if err := ctx.Err(); err != nil {
		return snap, err
	}
	platformCollect(ctx, &snap)
	boundSnapshot(&snap)
	snap.Limitations = append(snap.Limitations,
		"Passive discovery never authorizes assessment of a neighbor.",
		"Absence from a neighbor table is not evidence that a device left the environment.",
		"Packet capture and active discovery probes are disabled by default.",
	)
	return snap, ctx.Err()
}

func collectInterfaces(ctx context.Context, snap *Snapshot) ([]Interface, error) {
	ifs, err := net.Interfaces()
	if err != nil {
		return nil, err
	}
	var out []Interface
	for _, iface := range ifs {
		if ctx.Err() != nil {
			return out, ctx.Err()
		}
		if len(out) >= MaxInterfaces {
			break
		}
		item := Interface{Name: iface.Name, Index: iface.Index, Flags: iface.Flags.String()}
		if len(iface.HardwareAddr) > 0 {
			item.MAC = strings.ToLower(iface.HardwareAddr.String())
		}
		addrs, err := iface.Addrs()
		if err != nil {
			snap.Limitations = append(snap.Limitations, "Interface addresses could not be fully enumerated.")
		}
		if len(addrs) > 32 {
			snap.Truncated = true
		}
		for _, a := range addrs {
			item.Addresses = append(item.Addresses, a.String())
			if len(item.Addresses) >= 32 {
				break
			}
		}
		item.VPN, item.Bridge = classifyInterface(iface.Name, item.Flags)
		out = append(out, item)
	}
	return out, nil
}

func boundSnapshot(snap *Snapshot) {
	// Some native table readers stop at the exact limit. Treat reaching their
	// cap as potentially incomplete even when the total row count is unknown.
	if len(snap.Interfaces) >= MaxInterfaces || len(snap.Neighbors) >= MaxNeighbors || len(snap.Sockets) >= MaxSockets || len(snap.Routes) >= MaxRoutes {
		snap.Truncated = true
	}
	for i := 0; i < min(len(snap.Interfaces), MaxInterfaces); i++ {
		if len(snap.Interfaces[i].Addresses) > 32 {
			snap.Interfaces[i].Addresses = snap.Interfaces[i].Addresses[:32]
			snap.Truncated = true
		}
	}
	if len(snap.Neighbors) > MaxNeighbors {
		snap.Neighbors = snap.Neighbors[:MaxNeighbors]
		snap.Truncated = true
	}
	if len(snap.Routes) > MaxRoutes {
		snap.Routes = snap.Routes[:MaxRoutes]
		snap.Truncated = true
	}
	if len(snap.Sockets) > MaxSockets {
		snap.Sockets = snap.Sockets[:MaxSockets]
		snap.Truncated = true
	}
	if len(snap.Interfaces) > MaxInterfaces {
		snap.Interfaces = snap.Interfaces[:MaxInterfaces]
		snap.Truncated = true
	}
}
