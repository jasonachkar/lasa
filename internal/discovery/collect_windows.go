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

const windowsErrorNotFound = 1168

type mibIPNetRow2 struct {
	Address               windows.RawSockaddrInet
	InterfaceIndex        uint32
	InterfaceLuid         uint64
	PhysicalAddress       [32]byte
	PhysicalAddressLength uint32
	State                 int32
	Flags                 uint8
	ReachabilityTime      uint32
}

type mibIPNetTable2 struct {
	NumEntries uint32
	Table      [1]mibIPNetRow2
}

const (
	_ = uint(unsafe.Sizeof(mibIPNetRow2{})) - windowsIPNetRowSize
	_ = windowsIPNetRowSize - uint(unsafe.Sizeof(mibIPNetRow2{}))
	_ = uint(unsafe.Offsetof(mibIPNetTable2{}.Table)) - windowsIPNetTableHeader
	_ = windowsIPNetTableHeader - uint(unsafe.Offsetof(mibIPNetTable2{}.Table))
	_ = uint(unsafe.Sizeof(windows.MibIpForwardRow2{})) - windowsIPForwardRowSize
	_ = windowsIPForwardRowSize - uint(unsafe.Sizeof(windows.MibIpForwardRow2{}))
	_ = uint(unsafe.Offsetof(windows.MibIpForwardTable2{}.Table)) - windowsIPForwardTableHeader
	_ = windowsIPForwardTableHeader - uint(unsafe.Offsetof(windows.MibIpForwardTable2{}.Table))
)

func platformCollect(ctx context.Context, snap *Snapshot) {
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
	if ctx.Err() != nil {
		return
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
	if cats, err := windowsNetworkProfileCategories(provider); err == nil {
		snap.Limitations = append(snap.Limitations, summarizeWindowsNetworkProfiles(cats))
	} else {
		snap.Limitations = append(snap.Limitations, "Windows network profile metadata unavailable")
	}
	if windowsVPNPhonebookPresent() {
		snap.Limitations = append(snap.Limitations, "A local Windows VPN phonebook is present. Profile names and credentials are omitted.")
	} else {
		snap.Limitations = append(snap.Limitations, "No local Windows VPN phonebook was readable.")
	}
}

func windowsNetworkProfileCategories(provider *winplat.NativeProvider) ([]uint32, error) {
	const profiles = `SOFTWARE\Microsoft\Windows NT\CurrentVersion\NetworkList\Profiles`
	keys, err := provider.EnumSubkeys(winplat.HKLM, profiles)
	if err != nil {
		return nil, err
	}
	var cats []uint32
	for _, key := range keys {
		if len(cats) >= 256 {
			break
		}
		val, err := provider.ReadValue(winplat.HKLM, profiles+`\`+key, "Category")
		if err != nil {
			continue
		}
		cats = append(cats, val.DWORD)
	}
	return cats, nil
}

func windowsVPNPhonebookPresent() bool {
	appData, ok := windows.Getenv("APPDATA")
	if !ok || appData == "" {
		return false
	}
	_, err := winplat.NewNativeProvider().StatFile(appData + `\Microsoft\Network\Connections\Pbk\rasphone.pbk`)
	return err == nil
}

func dumpWindowsNeighbors() ([]Neighbor, error) {
	raw, err := queryWindowsMIBTable("GetIpNetTable2")
	if err == nil {
		return ParseWindowsIPNetTable2(raw)
	}
	buf, v4err := queryIPHelper("GetIpNetTable")
	if v4err != nil {
		return nil, err
	}
	return parseWindowsIPNetTable(buf)
}

func dumpWindowsRoutes() ([]Route, error) {
	var table *windows.MibIpForwardTable2
	if err := windows.GetIpForwardTable2(windows.AF_UNSPEC, &table); err != nil {
		buf, v4err := queryIPHelper("GetIpForwardTable")
		if v4err != nil {
			return nil, err
		}
		return parseWindowsIPForwardTable(buf)
	}
	defer windows.FreeMibTable(unsafe.Pointer(table))
	if table == nil {
		return nil, fmt.Errorf("empty windows routing table")
	}
	n := int(table.NumEntries)
	if n < 0 || n > maxWindowsMIBEntries {
		return nil, fmt.Errorf("windows routing table exceeds entry bound")
	}
	size := windowsIPForwardTableHeader + n*windowsIPForwardRowSize
	raw := unsafe.Slice((*byte)(unsafe.Pointer(table)), size)
	return ParseWindowsIPForwardTable2(raw)
}

func queryWindowsMIBTable(procName string) ([]byte, error) {
	mod := windows.NewLazySystemDLL("iphlpapi.dll")
	proc := mod.NewProc(procName)
	var table *mibIPNetTable2
	r, _, err := proc.Call(uintptr(windows.AF_UNSPEC), uintptr(unsafe.Pointer(&table)))
	if r == uintptr(windowsErrorNotFound) {
		if table != nil {
			windows.FreeMibTable(unsafe.Pointer(table))
		}
		return make([]byte, windowsIPNetTableHeader), nil
	}
	if r != 0 {
		if table != nil {
			windows.FreeMibTable(unsafe.Pointer(table))
		}
		if err != nil {
			return nil, err
		}
		return nil, fmt.Errorf("%s failed", procName)
	}
	if table == nil {
		return nil, fmt.Errorf("%s returned no table", procName)
	}
	defer windows.FreeMibTable(unsafe.Pointer(table))
	count := table.NumEntries
	if count > maxWindowsMIBEntries {
		return nil, fmt.Errorf("%s exceeds entry bound", procName)
	}
	size := windowsIPNetTableHeader + int(count)*windowsIPNetRowSize
	src := unsafe.Slice((*byte)(unsafe.Pointer(table)), size)
	out := make([]byte, size)
	copy(out, src)
	return out, nil
}

func parseWindowsIPNetTable(buf []byte) ([]Neighbor, error) {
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

func parseWindowsIPForwardTable(buf []byte) ([]Route, error) {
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
