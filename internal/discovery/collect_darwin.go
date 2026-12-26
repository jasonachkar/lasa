//go:build darwin

package discovery

import (
	"context"
	"fmt"
	"net"
	"syscall"

	"github.com/jasonachkar/lasa/internal/platform/darwin"
	"golang.org/x/sys/unix"
)

func platformCollect(_ context.Context, snap *Snapshot) {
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
	host, err := darwin.NewLiveHost()
	if err != nil {
		snap.Limitations = append(snap.Limitations, "macOS socket metadata unavailable")
	} else if socks, truncated, sockErr := host.ListSockets(MaxSockets); sockErr == nil {
		for _, s := range socks {
			snap.Sockets = append(snap.Sockets, Socket{
				Protocol: s.Proto,
				Local:    fmt.Sprintf("%s:%d", s.LocalAddr, s.LocalPort),
				Remote:   fmt.Sprintf("%s:%d", s.RemoteAddr, s.RemotePort),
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
	rib, err := syscall.RouteRIB(syscall.NET_RT_FLAGS, syscall.RTF_LLINFO)
	if err != nil {
		return nil, err
	}
	msgs, err := syscall.ParseRoutingMessage(rib)
	if err != nil {
		return nil, err
	}
	var out []Neighbor
	for _, msg := range msgs {
		rm, ok := msg.(*syscall.RouteMessage)
		if !ok {
			continue
		}
		sas, err := syscall.ParseRoutingSockaddr(rm)
		if err != nil || len(sas) <= syscall.RTAX_DST {
			continue
		}
		addr := sockaddrIP(sas[syscall.RTAX_DST])
		mac := ""
		iface := ""
		if len(sas) > syscall.RTAX_GATEWAY {
			mac, iface = sockaddrLink(sas[syscall.RTAX_GATEWAY])
		}
		if addr == "" {
			continue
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
	return out, nil
}

func dumpDarwinRoutes() ([]Route, error) {
	rib, err := syscall.RouteRIB(syscall.NET_RT_DUMP, 0)
	if err != nil {
		return nil, err
	}
	msgs, err := syscall.ParseRoutingMessage(rib)
	if err != nil {
		return nil, err
	}
	var out []Route
	for _, msg := range msgs {
		rm, ok := msg.(*syscall.RouteMessage)
		if !ok {
			continue
		}
		sas, err := syscall.ParseRoutingSockaddr(rm)
		if err != nil || len(sas) <= syscall.RTAX_DST {
			continue
		}
		dest := sockaddrIP(sas[syscall.RTAX_DST])
		gw := ""
		iface := ""
		if len(sas) > syscall.RTAX_GATEWAY {
			gw = sockaddrIP(sas[syscall.RTAX_GATEWAY])
			if gw == "" {
				_, iface = sockaddrLink(sas[syscall.RTAX_GATEWAY])
			}
		}
		if dest == "" {
			continue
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

func sockaddrIP(sa syscall.Sockaddr) string {
	switch v := sa.(type) {
	case *syscall.SockaddrInet4:
		return net.IPv4(v.Addr[0], v.Addr[1], v.Addr[2], v.Addr[3]).String()
	case *syscall.SockaddrInet6:
		return net.IP(v.Addr[:]).String()
	default:
		return ""
	}
}

func sockaddrLink(sa syscall.Sockaddr) (mac, iface string) {
	v, ok := sa.(*syscall.SockaddrDatalink)
	if !ok {
		return "", ""
	}
	if v.Alen >= 6 {
		hw := make(net.HardwareAddr, v.Alen)
		for i := 0; i < int(v.Alen) && i < len(v.Data); i++ {
			hw[i] = byte(v.Data[i+int(v.Nlen)])
		}
		mac = hw.String()
	}
	if v.Nlen > 0 {
		name := make([]byte, v.Nlen)
		for i := 0; i < int(v.Nlen) && i < len(v.Data); i++ {
			name[i] = byte(v.Data[i])
		}
		iface = string(name)
	}
	return mac, iface
}
