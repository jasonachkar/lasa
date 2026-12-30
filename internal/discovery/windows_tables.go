package discovery

import (
	"encoding/binary"
	"fmt"
	"net"
	"net/netip"
)

const (
	windowsAFInet                 = 2
	windowsAFInet6                = 23
	windowsSockaddrInetSize       = 28
	windowsIPNetRowSize           = 88
	windowsIPNetTableHeader       = 8
	windowsIPForwardRowSize       = 104
	windowsIPForwardTableHeader   = 8
	windowsIPNetPhysicalOffset    = 40
	windowsIPNetPhysicalLenOffset = 72
	windowsIPNetIfIndexOffset     = 28
	windowsIPForwardIfIndexOffset = 8
	windowsIPForwardPrefixOffset  = 12
	windowsIPForwardPrefixLen     = 40
	windowsIPForwardNextHopOffset = 44
	maxWindowsMIBEntries          = 8192
)

// ParseWindowsIPNetTable2 reads a MIB_IPNET_TABLE2 buffer, including IPv6 neighbors.
func ParseWindowsIPNetTable2(raw []byte) ([]Neighbor, error) {
	rows, err := windowsMIBRows(raw, windowsIPNetTableHeader, windowsIPNetRowSize)
	if err != nil {
		return nil, err
	}
	var out []Neighbor
	for _, row := range rows {
		addr, family, ok := parseWindowsSockaddrInet(row[:windowsSockaddrInetSize])
		if !ok || addr == "" || addr == "0.0.0.0" || addr == "::" {
			continue
		}
		// NlnsUnreachable and NlnsIncomplete are not resolved peers.
		state := binary.LittleEndian.Uint32(row[76:80])
		if state < 2 || state > 6 || row[80]&2 != 0 {
			continue
		}
		macLen := binary.LittleEndian.Uint32(row[windowsIPNetPhysicalLenOffset : windowsIPNetPhysicalLenOffset+4])
		if macLen != 6 && macLen != 8 {
			continue
		}
		mac := ""
		if macLen >= 6 {
			mac = net.HardwareAddr(row[windowsIPNetPhysicalOffset : windowsIPNetPhysicalOffset+int(macLen)]).String()
		}
		if mac == "" || mac == "00:00:00:00:00:00" {
			continue
		}
		out = append(out, Neighbor{
			Address:   addr,
			MAC:       mac,
			Interface: fmt.Sprintf("%d", binary.LittleEndian.Uint32(row[windowsIPNetIfIndexOffset:windowsIPNetIfIndexOffset+4])),
			Family:    family,
			State:     "cached",
		})
		if len(out) >= MaxNeighbors {
			break
		}
	}
	return out, nil
}

// ParseWindowsIPForwardTable2 reads a MIB_IPFORWARD_TABLE2 buffer, including IPv6 routes.
func ParseWindowsIPForwardTable2(raw []byte) ([]Route, error) {
	rows, err := windowsMIBRows(raw, windowsIPForwardTableHeader, windowsIPForwardRowSize)
	if err != nil {
		return nil, err
	}
	var out []Route
	for _, row := range rows {
		dest, family, ok := parseWindowsSockaddrInet(row[windowsIPForwardPrefixOffset : windowsIPForwardPrefixOffset+windowsSockaddrInetSize])
		if !ok {
			continue
		}
		prefix := int(row[windowsIPForwardPrefixLen])
		if family == "ipv4" && prefix > 32 {
			prefix = 32
		}
		if family == "ipv6" && prefix > 128 {
			prefix = 128
		}
		gw, _, _ := parseWindowsSockaddrInet(row[windowsIPForwardNextHopOffset : windowsIPForwardNextHopOffset+windowsSockaddrInetSize])
		out = append(out, Route{
			Destination: fmt.Sprintf("%s/%d", dest, prefix),
			Gateway:     gw,
			Interface:   fmt.Sprintf("%d", binary.LittleEndian.Uint32(row[windowsIPForwardIfIndexOffset:windowsIPForwardIfIndexOffset+4])),
			Family:      family,
		})
		if len(out) >= MaxRoutes {
			break
		}
	}
	return out, nil
}

func windowsMIBRows(raw []byte, header, rowSize int) ([][]byte, error) {
	if len(raw) < 4 {
		return nil, fmt.Errorf("truncated windows MIB table")
	}
	count := binary.LittleEndian.Uint32(raw[:4])
	if count > maxWindowsMIBEntries {
		return nil, fmt.Errorf("windows MIB table exceeds entry bound")
	}
	need := header + int(count)*rowSize
	if len(raw) < need {
		return nil, fmt.Errorf("truncated windows MIB table")
	}
	rows := make([][]byte, 0, count)
	for i := 0; i < int(count); i++ {
		off := header + i*rowSize
		rows = append(rows, raw[off:off+rowSize])
	}
	return rows, nil
}

func summarizeWindowsNetworkProfiles(categories []uint32) string {
	public, private, domain, other := 0, 0, 0, 0
	for _, category := range categories {
		switch category {
		case 0:
			public++
		case 1:
			private++
		case 2:
			domain++
		default:
			other++
		}
	}
	return fmt.Sprintf("Windows network profiles observed locally: public=%d private=%d domain=%d other=%d. Profile names and wireless identifiers are omitted.", public, private, domain, other)
}

func parseWindowsSockaddrInet(raw []byte) (string, string, bool) {
	if len(raw) < windowsSockaddrInetSize {
		return "", "", false
	}
	family := binary.LittleEndian.Uint16(raw[0:2])
	switch family {
	case windowsAFInet:
		addr := netip.AddrFrom4([4]byte{raw[4], raw[5], raw[6], raw[7]})
		return addr.String(), "ipv4", true
	case windowsAFInet6:
		var b [16]byte
		copy(b[:], raw[8:24])
		addr := netip.AddrFrom16(b)
		if scope := binary.LittleEndian.Uint32(raw[24:28]); scope != 0 && addr.IsLinkLocalUnicast() {
			addr = addr.WithZone(fmt.Sprintf("%d", scope))
		}
		return addr.String(), "ipv6", true
	default:
		return "", "", false
	}
}

// parseWindowsIPNetTable reads the IPv4-only MIB_IPNETTABLE fallback.
func parseWindowsIPNetTable(buf []byte) ([]Neighbor, error) {
	if len(buf) < 4 {
		return nil, fmt.Errorf("short neighbor table")
	}
	count := binary.LittleEndian.Uint32(buf[:4])
	if count > maxWindowsMIBEntries {
		return nil, fmt.Errorf("windows MIB table exceeds entry bound")
	}
	const rowSize = 24
	var out []Neighbor
	for i := uint32(0); i < count; i++ {
		off := 4 + int(i)*rowSize
		if off+rowSize > len(buf) {
			break
		}
		row := buf[off : off+rowSize]
		macLen := binary.LittleEndian.Uint32(row[4:8])
		// MIB_IPNET_TYPE_INVALID is 2. Unresolved rows carry no link address.
		if binary.LittleEndian.Uint32(row[20:24]) == 2 || macLen != 6 && macLen != 8 {
			continue
		}
		mac := net.HardwareAddr(row[8 : 8+macLen]).String()
		ip := net.IPv4(row[16], row[17], row[18], row[19]).String()
		if ip == "0.0.0.0" || mac == "" || mac == "00:00:00:00:00:00" {
			continue
		}
		out = append(out, Neighbor{Address: ip, MAC: mac, Interface: fmt.Sprintf("%d", binary.LittleEndian.Uint32(row[0:4])), Family: "ipv4", State: "cached"})
		if len(out) >= MaxNeighbors {
			break
		}
	}
	return out, nil
}
