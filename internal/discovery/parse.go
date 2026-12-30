package discovery

import (
	"bufio"
	"bytes"
	"encoding/hex"
	"fmt"
	"net"
	"net/netip"
	"strconv"
	"strings"
)

// ParseLinuxARP parses /proc/net/arp without treating incomplete entries as devices.
func ParseLinuxARP(raw []byte) ([]Neighbor, error) {
	sc := bufio.NewScanner(bytes.NewReader(raw))
	var out []Neighbor
	lineNo := 0
	for sc.Scan() {
		lineNo++
		line := strings.TrimSpace(sc.Text())
		if line == "" {
			continue
		}
		if lineNo == 1 && strings.HasPrefix(strings.ToLower(line), "ip address") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 6 {
			return nil, fmt.Errorf("malformed ARP row")
		}
		ip := net.ParseIP(fields[0])
		if ip == nil {
			return nil, fmt.Errorf("malformed ARP address")
		}
		flags, err := strconv.ParseUint(strings.TrimPrefix(fields[2], "0x"), 16, 16)
		if err != nil {
			return nil, fmt.Errorf("malformed ARP flags")
		}
		mac := strings.ToLower(fields[3])
		if flags == 0 || mac == "00:00:00:00:00:00" {
			continue
		}
		if _, err := net.ParseMAC(mac); err != nil {
			return nil, fmt.Errorf("malformed ARP MAC")
		}
		out = append(out, Neighbor{Address: ip.String(), MAC: mac, Interface: fields[5], Family: "ipv4", State: "cached"})
		if len(out) >= MaxNeighbors {
			break
		}
	}
	return out, sc.Err()
}

// ParseLinuxRoute parses /proc/net/route.
func ParseLinuxRoute(raw []byte) ([]Route, error) {
	sc := bufio.NewScanner(bytes.NewReader(raw))
	var out []Route
	lineNo := 0
	for sc.Scan() {
		lineNo++
		if lineNo == 1 {
			continue
		}
		fields := strings.Fields(sc.Text())
		if len(fields) < 3 {
			continue
		}
		dest, err := parseLinuxHexIPv4(fields[1])
		if err != nil {
			return nil, err
		}
		gw, err := parseLinuxHexIPv4(fields[2])
		if err != nil {
			return nil, err
		}
		out = append(out, Route{Destination: dest, Gateway: gw, Interface: fields[0], Family: "ipv4"})
		if len(out) >= MaxRoutes {
			break
		}
	}
	return out, sc.Err()
}

// ParseLinuxIPv6Route parses /proc/net/ipv6_route.
func ParseLinuxIPv6Route(raw []byte) ([]Route, error) {
	sc := bufio.NewScanner(bytes.NewReader(raw))
	var out []Route
	for sc.Scan() {
		fields := strings.Fields(sc.Text())
		if len(fields) < 10 {
			continue
		}
		dest, err := parseLinuxHexIPv6(fields[0])
		if err != nil {
			return nil, err
		}
		gw, err := parseLinuxHexIPv6(fields[4])
		if err != nil {
			return nil, err
		}
		out = append(out, Route{Destination: dest, Gateway: gw, Interface: fields[9], Family: "ipv6"})
		if len(out) >= MaxRoutes {
			break
		}
	}
	return out, sc.Err()
}

// ParseLinuxProcSockets parses /proc/net/{tcp,tcp6,udp,udp6} connection metadata.
// Established and listening sockets are retained. This never opens a connection.
func ParseLinuxProcSockets(raw []byte, proto string, ipv6 bool) ([]Socket, error) {
	sc := bufio.NewScanner(bytes.NewReader(raw))
	if !sc.Scan() {
		return nil, fmt.Errorf("empty socket table")
	}
	if !strings.Contains(sc.Text(), "local_address") {
		return nil, fmt.Errorf("socket table missing header")
	}
	var out []Socket
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 4 {
			return nil, fmt.Errorf("malformed socket row")
		}
		local, err := parseLinuxSocketEndpoint(fields[1], ipv6)
		if err != nil {
			return nil, err
		}
		remote, err := parseLinuxSocketEndpoint(fields[2], ipv6)
		if err != nil {
			return nil, err
		}
		state, err := strconv.ParseUint(fields[3], 16, 8)
		if err != nil {
			return nil, fmt.Errorf("malformed socket state")
		}
		out = append(out, Socket{
			Protocol: proto,
			Local:    local,
			Remote:   remote,
			State:    linuxSocketState(proto, state),
		})
		if len(out) >= MaxSockets {
			break
		}
	}
	return out, sc.Err()
}

func parseLinuxHexIPv4(v string) (string, error) {
	if len(v) != 8 {
		return "", fmt.Errorf("malformed IPv4 route field")
	}
	b, err := hex.DecodeString(v)
	if err != nil || len(b) != 4 {
		return "", fmt.Errorf("malformed IPv4 route field")
	}
	return net.IPv4(b[3], b[2], b[1], b[0]).String(), nil
}

func parseLinuxHexIPv6(v string) (string, error) {
	if len(v) != 32 {
		return "", fmt.Errorf("malformed IPv6 route field")
	}
	b, err := hex.DecodeString(v)
	if err != nil || len(b) != 16 {
		return "", fmt.Errorf("malformed IPv6 route field")
	}
	ip, ok := netip.AddrFromSlice(b)
	if !ok {
		return "", fmt.Errorf("malformed IPv6 route field")
	}
	return ip.String(), nil
}

func parseLinuxSocketEndpoint(v string, ipv6 bool) (string, error) {
	addr, portHex, ok := strings.Cut(v, ":")
	if !ok {
		return "", fmt.Errorf("malformed socket endpoint")
	}
	want := 8
	if ipv6 {
		want = 32
	}
	if len(addr) != want || len(portHex) != 4 {
		return "", fmt.Errorf("malformed socket endpoint")
	}
	b, err := hex.DecodeString(addr)
	if err != nil {
		return "", fmt.Errorf("malformed socket address")
	}
	for i := 0; i < len(b); i += 4 {
		b[i], b[i+3] = b[i+3], b[i]
		b[i+1], b[i+2] = b[i+2], b[i+1]
	}
	ip, ok := netip.AddrFromSlice(b)
	if !ok {
		return "", fmt.Errorf("malformed socket address")
	}
	port, err := strconv.ParseUint(portHex, 16, 16)
	if err != nil {
		return "", fmt.Errorf("malformed socket port")
	}
	return net.JoinHostPort(ip.String(), strconv.Itoa(int(port))), nil
}

func linuxSocketState(proto string, state uint64) string {
	if proto == "udp" || proto == "udp6" {
		return "UNCONN"
	}
	switch state {
	case 0x01:
		return "ESTABLISHED"
	case 0x0A:
		return "LISTEN"
	default:
		return fmt.Sprintf("STATE_%02X", state)
	}
}

func classifyInterface(name, flags string) (vpn, bridge bool) {
	low := strings.ToLower(name)
	vpn = strings.HasPrefix(low, "utun") || strings.HasPrefix(low, "tun") || strings.HasPrefix(low, "wg") || strings.HasPrefix(low, "ppp") || strings.Contains(low, "vpn") || strings.Contains(low, "ipsec")
	bridge = strings.HasPrefix(low, "br") || strings.HasPrefix(low, "bridge") || strings.Contains(strings.ToLower(flags), "bridge") || strings.HasPrefix(low, "docker") || strings.HasPrefix(low, "cni") || strings.HasPrefix(low, "veth") || strings.HasPrefix(low, "vmnet") || strings.HasPrefix(low, "vmenet")
	return vpn, bridge
}

func interfaceKindNotes(ifaces []Interface) []string {
	var notes []string
	vpn, bridge, container := false, false, false
	for _, iface := range ifaces {
		if iface.VPN {
			vpn = true
		}
		if iface.Bridge {
			bridge = true
		}
		low := strings.ToLower(iface.Name)
		if strings.HasPrefix(low, "docker") || strings.HasPrefix(low, "cni") || strings.HasPrefix(low, "veth") || strings.Contains(low, "flannel") || strings.HasPrefix(low, "vethernet") || strings.HasPrefix(low, "vmnet") || strings.HasPrefix(low, "vmenet") {
			container = true
		}
	}
	if vpn {
		notes = append(notes, "VPN or tunnel interfaces were observed locally; their remote peers are not automatically authorized.")
	}
	if bridge {
		notes = append(notes, "Bridge or virtual-switch interfaces were observed locally.")
	}
	if container {
		notes = append(notes, "Local container or virtualization networking metadata was inferred from interface names only.")
	}
	return notes
}
