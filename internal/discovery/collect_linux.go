//go:build linux

package discovery

import (
	"context"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"os"
	"strconv"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/unix"
)

func platformCollect(ctx context.Context, snap *Snapshot) {
	for i := range snap.Interfaces {
		name := snap.Interfaces[i].Name
		if _, err := os.Stat("/sys/class/net/" + name + "/bridge"); err == nil {
			snap.Interfaces[i].Bridge = true
		}
		if _, err := os.Stat("/sys/class/net/" + name + "/tun_flags"); err == nil {
			snap.Interfaces[i].VPN = true
		}
		if members, err := os.ReadDir("/sys/class/net/" + name + "/brif"); err == nil {
			snap.Interfaces[i].Bridge = true
			if len(members) > 0 {
				snap.Limitations = append(snap.Limitations, "Bridge member interfaces were observed locally; those members are not automatically authorized.")
			}
		}
	}
	if raw, err := readBounded("/proc/net/arp", 1<<20); err == nil {
		if neigh, perr := ParseLinuxARP(raw); perr == nil {
			snap.Neighbors = append(snap.Neighbors, neigh...)
		} else {
			snap.Limitations = append(snap.Limitations, "IPv4 neighbor table parse failed")
		}
	} else {
		snap.Limitations = append(snap.Limitations, "IPv4 neighbor table unavailable")
	}
	if raw, err := readBounded("/proc/net/route", 1<<20); err == nil {
		if routes, perr := ParseLinuxRoute(raw); perr == nil {
			snap.Routes = append(snap.Routes, routes...)
		} else {
			snap.Limitations = append(snap.Limitations, "IPv4 routing table parse failed")
		}
	} else {
		snap.Limitations = append(snap.Limitations, "IPv4 routing table unavailable")
	}
	if raw, err := readBounded("/proc/net/ipv6_route", 1<<20); err == nil {
		if routes, perr := ParseLinuxIPv6Route(raw); perr == nil {
			snap.Routes = append(snap.Routes, routes...)
		} else {
			snap.Limitations = append(snap.Limitations, "IPv6 routing table parse failed")
		}
	}
	if neigh, err := dumpLinuxNeighbors(ctx, snap.Interfaces); err == nil {
		snap.Neighbors = mergeNeighbors(snap.Neighbors, neigh)
	} else {
		snap.Limitations = append(snap.Limitations, "IPv6 neighbor dump unavailable")
	}
	for _, table := range []struct {
		path  string
		proto string
		v6    bool
	}{
		{"/proc/net/tcp", "tcp", false},
		{"/proc/net/tcp6", "tcp6", true},
		{"/proc/net/udp", "udp", false},
		{"/proc/net/udp6", "udp6", true},
	} {
		raw, err := readBounded(table.path, 1<<20)
		if err != nil {
			snap.Limitations = append(snap.Limitations, table.path+" unavailable")
			continue
		}
		socks, perr := ParseLinuxProcSockets(raw, table.proto, table.v6)
		if perr != nil {
			snap.Limitations = append(snap.Limitations, table.path+" parse failed")
			continue
		}
		snap.Sockets = append(snap.Sockets, socks...)
	}
	snap.Limitations = append(snap.Limitations, "local DNS cache is not read because no supported structured resolver interface is available without extra privileges")
	if _, err := os.Stat("/var/lib/docker/network"); err == nil {
		snap.Limitations = append(snap.Limitations, "Docker network metadata is present locally; container peers are inventoried only from local interface and neighbor state.")
	} else if _, err := os.Stat("/run/cni"); err == nil {
		snap.Limitations = append(snap.Limitations, "CNI network metadata is present locally; container peers are inventoried only from local interface and neighbor state.")
	}
}

func readBounded(path string, limit int64) ([]byte, error) {
	fd, err := unix.Open(path, unix.O_RDONLY|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0)
	if err != nil {
		return nil, err
	}
	f := os.NewFile(uintptr(fd), path)
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !st.Mode().IsRegular() {
		return nil, fmt.Errorf("%s is not a regular file", path)
	}
	raw, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(raw)) > limit {
		return nil, fmt.Errorf("%s exceeds bound", path)
	}
	return raw, nil
}

func interfaceNameByIndex(ifaces []Interface, index int) string {
	for _, iface := range ifaces {
		if iface.Index == index {
			return iface.Name
		}
	}
	return ""
}

func dumpLinuxNeighbors(ctx context.Context, ifaces []Interface) ([]Neighbor, error) {
	fd, err := unix.Socket(unix.AF_NETLINK, unix.SOCK_RAW|unix.SOCK_CLOEXEC, unix.NETLINK_ROUTE)
	if err != nil {
		return nil, err
	}
	defer unix.Close(fd)
	tv := unix.NsecToTimeval((2 * time.Second).Nanoseconds())
	_ = unix.SetsockoptTimeval(fd, unix.SOL_SOCKET, unix.SO_RCVTIMEO, &tv)
	if err := unix.Bind(fd, &unix.SockaddrNetlink{Family: unix.AF_NETLINK}); err != nil {
		return nil, err
	}
	const neighDumpLen = unix.NLMSG_HDRLEN + unix.SizeofNdMsg
	req := make([]byte, neighDumpLen)
	binary.LittleEndian.PutUint32(req[0:4], neighDumpLen)
	binary.LittleEndian.PutUint16(req[4:6], unix.RTM_GETNEIGH)
	binary.LittleEndian.PutUint16(req[6:8], unix.NLM_F_REQUEST|unix.NLM_F_DUMP)
	binary.LittleEndian.PutUint32(req[8:12], 1)
	req[unix.NLMSG_HDRLEN] = unix.AF_UNSPEC
	if err := unix.Sendto(fd, req, 0, &unix.SockaddrNetlink{Family: unix.AF_NETLINK}); err != nil {
		return nil, err
	}
	var out []Neighbor
	buf := make([]byte, 64<<10)
	for {
		if ctx.Err() != nil {
			return out, ctx.Err()
		}
		n, _, err := unix.Recvfrom(fd, buf, 0)
		if err != nil {
			if err == unix.EAGAIN || err == unix.EWOULDBLOCK || err == unix.ETIMEDOUT {
				break
			}
			return out, err
		}
		msgs, err := syscall.ParseNetlinkMessage(buf[:n])
		if err != nil {
			return out, err
		}
		done := false
		for _, msg := range msgs {
			if msg.Header.Type == unix.NLMSG_DONE {
				done = true
				break
			}
			if msg.Header.Type != unix.RTM_NEWNEIGH || len(msg.Data) < unix.SizeofNdMsg {
				continue
			}
			nd := *(*unix.NdMsg)(unsafe.Pointer(&msg.Data[0]))
			attrs, err := syscall.ParseNetlinkRouteAttr(&syscall.NetlinkMessage{Header: msg.Header, Data: msg.Data[unix.SizeofNdMsg:]})
			if err != nil {
				continue
			}
			var addr, mac string
			for _, attr := range attrs {
				switch attr.Attr.Type {
				case unix.NDA_DST:
					if ip := net.IP(attr.Value); ip != nil {
						addr = ip.String()
					}
				case unix.NDA_LLADDR:
					if hw := net.HardwareAddr(attr.Value); len(hw) >= 6 {
						mac = hw.String()
					}
				}
			}
			if addr == "" {
				continue
			}
			family := "ipv4"
			if nd.Family == unix.AF_INET6 {
				family = "ipv6"
			}
			iface := interfaceNameByIndex(ifaces, int(nd.Ifindex))
			if iface == "" {
				iface = strconv.Itoa(int(nd.Ifindex))
			}
			out = append(out, Neighbor{Address: addr, MAC: mac, Interface: iface, Family: family, State: "cached"})
			if len(out) >= MaxNeighbors {
				return out, nil
			}
		}
		if done {
			break
		}
	}
	return out, nil
}

func mergeNeighbors(base, extra []Neighbor) []Neighbor {
	seen := map[string]bool{}
	for _, n := range base {
		seen[n.Address+"|"+n.Interface] = true
	}
	for _, n := range extra {
		key := n.Address + "|" + n.Interface
		if seen[key] {
			continue
		}
		base = append(base, n)
		seen[key] = true
	}
	return base
}
