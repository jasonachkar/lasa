//go:build linux

package discovery

import (
	"context"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"
	"unicode"

	"golang.org/x/sys/unix"
)

func platformCollect(ctx context.Context, snap *Snapshot) {
	markLinuxSysfsKinds(snap)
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
	neigh, err := dumpLinuxNeighbors(ctx, snap.Interfaces)
	snap.Neighbors = mergeNeighbors(snap.Neighbors, neigh)
	if err != nil {
		snap.Truncated = true
		snap.Limitations = append(snap.Limitations, "Native IPv4 and IPv6 neighbor enumeration was incomplete.")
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

// Linux rejects interface names that are empty, longer than IFNAMSIZ-1, ".",
// "..", or that contain '/', ':' or whitespace. Discovery applies the same
// bound before reading sysfs attributes.
func safeLinuxInterfaceName(name string) bool {
	if name == "" || name == "." || name == ".." || len(name) >= 16 {
		return false
	}
	if filepath.Base(name) != name || strings.ContainsAny(name, `/\`+":") {
		return false
	}
	for _, r := range name {
		if r < 0x20 || r == 0x7f || unicode.IsSpace(r) {
			return false
		}
	}
	return true
}

func markLinuxSysfsKinds(snap *Snapshot) {
	root, err := os.OpenRoot("/sys")
	if err != nil {
		return
	}
	defer root.Close()
	for i := range snap.Interfaces {
		name := snap.Interfaces[i].Name
		if !safeLinuxInterfaceName(name) {
			continue
		}
		if _, err := root.Stat(filepath.Join("class", "net", name, "bridge")); err == nil {
			snap.Interfaces[i].Bridge = true
		}
		if _, err := root.Stat(filepath.Join("class", "net", name, "tun_flags")); err == nil {
			snap.Interfaces[i].VPN = true
		}
		members, err := root.Open(filepath.Join("class", "net", name, "brif"))
		if err != nil {
			continue
		}
		snap.Interfaces[i].Bridge = true
		names, _ := members.Readdirnames(1)
		members.Close()
		if len(names) > 0 {
			snap.Limitations = append(snap.Limitations, "Bridge member interfaces were observed locally; those members are not automatically authorized.")
		}
	}
}

func readBounded(path string, limit int64) ([]byte, error) {
	fd, err := unix.Open(path, unix.O_RDONLY|unix.O_CLOEXEC|unix.O_NOFOLLOW|unix.O_NONBLOCK, 0)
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
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}
	ctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	fd, err := unix.Socket(unix.AF_NETLINK, unix.SOCK_RAW|unix.SOCK_CLOEXEC, unix.NETLINK_ROUTE)
	if err != nil {
		return nil, err
	}
	defer unix.Close(fd)
	tv := unix.NsecToTimeval((100 * time.Millisecond).Nanoseconds())
	if err := unix.SetsockoptTimeval(fd, unix.SOL_SOCKET, unix.SO_RCVTIMEO, &tv); err != nil {
		return nil, err
	}
	if err := unix.Bind(fd, &unix.SockaddrNetlink{Family: unix.AF_NETLINK}); err != nil {
		return nil, err
	}
	const neighDumpLen = unix.NLMSG_HDRLEN + unix.SizeofNdMsg
	req := make([]byte, neighDumpLen)
	binary.NativeEndian.PutUint32(req[0:4], neighDumpLen)
	binary.NativeEndian.PutUint16(req[4:6], unix.RTM_GETNEIGH)
	binary.NativeEndian.PutUint16(req[6:8], unix.NLM_F_REQUEST|unix.NLM_F_DUMP)
	binary.NativeEndian.PutUint32(req[8:12], 1)
	req[unix.NLMSG_HDRLEN] = unix.AF_UNSPEC
	if err := unix.Sendto(fd, req, 0, &unix.SockaddrNetlink{Family: unix.AF_NETLINK}); err != nil {
		return nil, err
	}
	var out []Neighbor
	buf := make([]byte, 64<<10)
	for packets := 0; packets < 128; packets++ {
		if ctx.Err() != nil {
			return out, ctx.Err()
		}
		n, _, flags, peer, err := unix.Recvmsg(fd, buf, nil, 0)
		if err != nil {
			if err == unix.EAGAIN || err == unix.EWOULDBLOCK || err == unix.ETIMEDOUT || err == unix.EINTR {
				continue
			}
			return out, err
		}
		if from, ok := peer.(*unix.SockaddrNetlink); !ok || from.Pid != 0 || flags&unix.MSG_TRUNC != 0 || n == 0 {
			return out, fmt.Errorf("incomplete neighbor response")
		}
		msgs, err := syscall.ParseNetlinkMessage(buf[:n])
		if err != nil {
			return out, err
		}

		for _, msg := range msgs {
			if msg.Header.Seq != 1 || msg.Header.Flags&unix.NLM_F_DUMP_INTR != 0 || msg.Header.Type == unix.NLMSG_ERROR || msg.Header.Type == unix.NLMSG_OVERRUN {
				return out, fmt.Errorf("interrupted neighbor response")
			}
			if msg.Header.Type == unix.NLMSG_DONE {
				if len(msg.Data) > 0 && (len(msg.Data) < 4 || binary.NativeEndian.Uint32(msg.Data) != 0) {
					return out, fmt.Errorf("incomplete neighbor response")
				}
				return out, nil
			}
			if msg.Header.Type != unix.RTM_NEWNEIGH || len(msg.Data) < unix.SizeofNdMsg {
				continue
			}
			entry, ok := parseLinuxNeighbor(msg, ifaces)
			if !ok {
				continue
			}
			out = append(out, entry)
			if len(out) >= MaxNeighbors {
				return out, nil
			}
		}
	}
	return out, fmt.Errorf("neighbor response exceeded receive budget")
}

func mergeNeighbors(base, extra []Neighbor) []Neighbor {
	seen := map[string]bool{}
	for _, n := range base {
		seen[n.Address+"|"+n.Interface+"|"+n.MAC] = true
	}
	for _, n := range extra {
		key := n.Address + "|" + n.Interface + "|" + n.MAC
		if seen[key] {
			continue
		}
		base = append(base, n)
		seen[key] = true
	}
	return base
}

// RTM_NEWNEIGH uses ndmsg, not the route header consumed by
// syscall.ParseNetlinkRouteAttr. Parse only aligned destination and link
// address attributes, with the kernel's native byte order.
func parseLinuxNeighbor(msg syscall.NetlinkMessage, ifaces []Interface) (Neighbor, bool) {
	data := msg.Data
	if msg.Header.Type != unix.RTM_NEWNEIGH || len(data) < unix.SizeofNdMsg {
		return Neighbor{}, false
	}
	family, addrLen := "ipv4", net.IPv4len
	switch data[0] {
	case unix.AF_INET:
	case unix.AF_INET6:
		family, addrLen = "ipv6", net.IPv6len
	default:
		return Neighbor{}, false
	}
	state := binary.NativeEndian.Uint16(data[8:10])
	if state == 0 || state&(unix.NUD_FAILED|unix.NUD_INCOMPLETE) != 0 {
		return Neighbor{}, false
	}
	index := binary.NativeEndian.Uint32(data[4:8])
	if index == 0 || index > 1<<31-1 {
		return Neighbor{}, false
	}
	iface := interfaceNameByIndex(ifaces, int(index))
	if iface == "" {
		iface = strconv.Itoa(int(index))
	}
	n := Neighbor{Interface: iface, Family: family, State: "cached"}
	for raw := data[unix.SizeofNdMsg:]; len(raw) > 0; {
		if len(raw) < unix.SizeofRtAttr {
			return Neighbor{}, false
		}
		size := int(binary.NativeEndian.Uint16(raw))
		step := (size + 3) &^ 3
		if size < unix.SizeofRtAttr || step > len(raw) {
			return Neighbor{}, false
		}
		value := raw[unix.SizeofRtAttr:size]
		switch binary.NativeEndian.Uint16(raw[2:4]) {
		case unix.NDA_DST:
			addr, ok := netip.AddrFromSlice(value)
			if !ok || len(value) != addrLen || n.Address != "" {
				return Neighbor{}, false
			}
			n.Address = addr.String()
		case unix.NDA_LLADDR:
			if len(value) != 6 && len(value) != 8 || n.MAC != "" {
				return Neighbor{}, false
			}
			n.MAC = net.HardwareAddr(value).String()
		}
		raw = raw[step:]
	}
	return n, n.Address != "" && n.MAC != ""
}
