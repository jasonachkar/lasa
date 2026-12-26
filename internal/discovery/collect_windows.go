//go:build windows

package discovery

import (
	"context"
	"encoding/binary"
	"fmt"
	"net"
	"strconv"
	"unsafe"

	winplat "github.com/jasonachkar/lasa/internal/platform/windows"
	"golang.org/x/sys/windows"
)

func platformCollect(_ context.Context, snap *Snapshot) {
	if neigh, err := dumpWindowsNeighbors(); err == nil {
		snap.Neighbors = neigh
	} else {
		snap.Limitations = append(snap.Limitations, "neighbor table unavailable: "+err.Error())
	}
	if routes, err := dumpWindowsRoutes(); err == nil {
		snap.Routes = routes
	} else {
		snap.Limitations = append(snap.Limitations, "routing table unavailable: "+err.Error())
	}
	provider := winplat.NewNativeProvider()
	if socks, err := provider.ListSockets(); err == nil {
		for _, s := range socks {
			snap.Sockets = append(snap.Sockets, Socket{
				Protocol: s.Protocol,
				Local:    net.JoinHostPort(s.LocalAddr, strconv.Itoa(int(s.LocalPort))),
				Remote:   net.JoinHostPort(s.RemoteAddr, strconv.Itoa(int(s.RemotePort))),
				State:    s.State,
			})
			if len(snap.Sockets) >= MaxSockets {
				snap.Truncated = true
				break
			}
		}
	} else {
		snap.Limitations = append(snap.Limitations, "Windows socket metadata unavailable")
	}
	snap.Limitations = append(snap.Limitations, "Windows discovery uses local adapter, neighbor, route and socket tables only; no probes are sent")
	snap.Limitations = append(snap.Limitations, "Windows network profile and VPN configuration metadata are recorded only when locally enumerable without contacting other devices")
}

func dumpWindowsNeighbors() ([]Neighbor, error) {
	buf, err := queryIPHelper("GetIpNetTable")
	if err != nil {
		return nil, err
	}
	if len(buf) < 4 {
		return nil, fmt.Errorf("short neighbor table")
	}
	count := binary.LittleEndian.Uint32(buf[:4])
	const rowSize = 24
	var out []Neighbor
	for i := uint32(0); i < count; i++ {
		off := 4 + int(i)*rowSize
		if off+rowSize > len(buf) {
			break
		}
		row := buf[off : off+rowSize]
		macLen := binary.LittleEndian.Uint32(row[4:8])
		if macLen > 8 {
			macLen = 8
		}
		mac := net.HardwareAddr(row[8 : 8+macLen]).String()
		ip := net.IPv4(row[16], row[17], row[18], row[19]).String()
		if ip == "0.0.0.0" {
			continue
		}
		out = append(out, Neighbor{Address: ip, MAC: mac, Interface: fmt.Sprintf("%d", binary.LittleEndian.Uint32(row[0:4])), Family: "ipv4", State: "cached"})
		if len(out) >= MaxNeighbors {
			break
		}
	}
	return out, nil
}

func dumpWindowsRoutes() ([]Route, error) {
	buf, err := queryIPHelper("GetIpForwardTable")
	if err != nil {
		return nil, err
	}
	if len(buf) < 4 {
		return nil, fmt.Errorf("short routing table")
	}
	count := binary.LittleEndian.Uint32(buf[:4])
	const rowSize = 56
	var out []Route
	for i := uint32(0); i < count; i++ {
		off := 4 + int(i)*rowSize
		if off+rowSize > len(buf) {
			break
		}
		row := buf[off : off+rowSize]
		dest := net.IPv4(row[0], row[1], row[2], row[3]).String()
		gw := net.IPv4(row[12], row[13], row[14], row[15]).String()
		iface := fmt.Sprintf("%d", binary.LittleEndian.Uint32(row[16:20]))
		out = append(out, Route{Destination: dest, Gateway: gw, Interface: iface, Family: "ipv4"})
		if len(out) >= MaxRoutes {
			break
		}
	}
	return out, nil
}

func queryIPHelper(procName string) ([]byte, error) {
	mod := windows.NewLazySystemDLL("iphlpapi.dll")
	proc := mod.NewProc(procName)
	var size uint32
	r, _, _ := proc.Call(0, uintptr(unsafe.Pointer(&size)), 0)
	if r != uintptr(windows.ERROR_INSUFFICIENT_BUFFER) && r != 0 {
		return nil, fmt.Errorf("%s size query failed", procName)
	}
	if size == 0 || size > 4<<20 {
		return nil, fmt.Errorf("%s size rejected", procName)
	}
	buf := make([]byte, size)
	r, _, err := proc.Call(uintptr(unsafe.Pointer(&buf[0])), uintptr(unsafe.Pointer(&size)), 1)
	if r != 0 {
		return nil, err
	}
	return buf, nil
}
