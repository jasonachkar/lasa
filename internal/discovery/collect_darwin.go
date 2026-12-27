//go:build darwin

package discovery

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"strconv"

	"github.com/jasonachkar/lasa/internal/platform/darwin"
	"golang.org/x/net/route"
	"golang.org/x/sys/unix"
)

const maxRIBBytes = 8 << 20

func platformCollect(ctx context.Context, snap *Snapshot) {
	if neigh, err := dumpDarwinNeighbors(); err == nil {
		snap.Neighbors = neigh
	} else {
		snap.Limitations = append(snap.Limitations, "neighbor table unavailable: "+err.Error())
	}
	if routes, err := dumpDarwinRoutes(); err == nil {
		snap.Routes = routes
	} else {
		snap.Limitations = append(snap.Limitations, "routing table unavailable: "+err.Error())
	}
	if ctx.Err() != nil {
		return
	}
	host, err := darwin.NewLiveHost()
	if err != nil {
		snap.Limitations = append(snap.Limitations, "macOS socket metadata unavailable")
	} else if socks, truncated, sockErr := host.ListSockets(MaxSockets); sockErr == nil {
		for _, s := range socks {
			snap.Sockets = append(snap.Sockets, Socket{
				Protocol: s.Proto,
				Local:    net.JoinHostPort(s.LocalAddr, strconv.Itoa(int(s.LocalPort))),
				Remote:   net.JoinHostPort(s.RemoteAddr, strconv.Itoa(int(s.RemotePort))),
				State:    s.State,
			})
		}
		if truncated {
			snap.Truncated = true
			snap.Limitations = append(snap.Limitations, "macOS socket enumeration was truncated")
		}
	} else {
		snap.Limitations = append(snap.Limitations, "macOS socket metadata unavailable: "+sockErr.Error())
	}
	snap.Limitations = append(snap.Limitations, "macOS DNS cache is not used for default discovery")
	if _, err := unix.Sysctl("net.inet.ip.forwarding"); err != nil {
		snap.Limitations = append(snap.Limitations, "some macOS network sysctls were not readable")
	}
}

func dumpDarwinNeighbors() ([]Neighbor, error) {
	msgs, err := fetchDarwinRIB(route.RIBType(unix.NET_RT_FLAGS), unix.RTF_LLINFO)
	if err != nil {
		return nil, err
	}
	return darwinNeighbors(msgs), nil
}

func darwinNeighbors(msgs []route.Message) []Neighbor {
	var out []Neighbor
	for _, msg := range msgs {
		rm, ok := msg.(*route.RouteMessage)
		if !ok || len(rm.Addrs) <= unix.RTAX_DST {
			continue
		}
		addr := routeAddr(rm.Addrs[unix.RTAX_DST])
		mac, iface := "", ""
		if len(rm.Addrs) > unix.RTAX_GATEWAY {
			mac, iface = routeLink(rm.Addrs[unix.RTAX_GATEWAY])
		}
		// An entry without a link address was never answered. It is not a device.
		if addr == "" || mac == "" {
			continue
		}
		if iface == "" && rm.Index > 0 {
			iface = strconv.Itoa(rm.Index)
		}
		family := "ipv4"
		if ip := net.ParseIP(addr); ip != nil && ip.To4() == nil {
			family = "ipv6"
		}
		out = append(out, Neighbor{Address: addr, MAC: mac, Interface: iface, Family: family, State: "cached"})
		if len(out) >= MaxNeighbors {
			break
		}
	}
	return out
}

func dumpDarwinRoutes() ([]Route, error) {
	msgs, err := fetchDarwinRIB(route.RIBTypeRoute, 0)
	if err != nil {
		return nil, err
	}
	var out []Route
	for _, msg := range msgs {
		rm, ok := msg.(*route.RouteMessage)
		if !ok || len(rm.Addrs) <= unix.RTAX_DST {
			continue
		}
		dest := routeAddr(rm.Addrs[unix.RTAX_DST])
		gw, iface := "", ""
		if len(rm.Addrs) > unix.RTAX_GATEWAY {
			gw = routeAddr(rm.Addrs[unix.RTAX_GATEWAY])
			if gw == "" {
				_, iface = routeLink(rm.Addrs[unix.RTAX_GATEWAY])
			}
		}
		if dest == "" {
			continue
		}
		if iface == "" && rm.Index > 0 {
			iface = strconv.Itoa(rm.Index)
		}
		family := "ipv4"
		if ip := net.ParseIP(dest); ip != nil && ip.To4() == nil {
			family = "ipv6"
		}
		out = append(out, Route{Destination: dest, Gateway: gw, Interface: iface, Family: family})
		if len(out) >= MaxRoutes {
			break
		}
	}
	return out, nil
}

func fetchDarwinRIB(typ route.RIBType, arg int) ([]route.Message, error) {
	rib, err := route.FetchRIB(unix.AF_UNSPEC, typ, arg)
	if err != nil {
		return nil, err
	}
	if len(rib) > maxRIBBytes {
		return nil, fmt.Errorf("routing information base exceeds %d-byte bound", maxRIBBytes)
	}
	return route.ParseRIB(typ, rib)
}

func routeAddr(a route.Addr) string {
	switch v := a.(type) {
	case *route.Inet4Addr:
		return netip.AddrFrom4(v.IP).String()
	case *route.Inet6Addr:
		addr := netip.AddrFrom16(v.IP)
		if v.ZoneID != 0 {
			addr = addr.WithZone(fmt.Sprintf("%d", v.ZoneID))
		}
		return addr.String()
	default:
		return ""
	}
}

func routeLink(a route.Addr) (mac, iface string) {
	v, ok := a.(*route.LinkAddr)
	if !ok {
		return "", ""
	}
	if len(v.Addr) >= 6 {
		mac = net.HardwareAddr(v.Addr).String()
	}
	return mac, v.Name
}
