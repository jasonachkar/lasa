//go:build windows

package windows

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"sort"
	"strings"
	"time"
	"unicode/utf16"
	"unsafe"

	syswin "golang.org/x/sys/windows"
)

var (
	modAdvapi32                    = syswin.NewLazySystemDLL("advapi32.dll")
	procRegEnumValueW              = modAdvapi32.NewProc("RegEnumValueW")
	procQueryServiceObjectSecurity = modAdvapi32.NewProc("QueryServiceObjectSecurity")

	modIphlpapi             = syswin.NewLazySystemDLL("iphlpapi.dll")
	procGetExtendedTcpTable = modIphlpapi.NewProc("GetExtendedTcpTable")
	procGetExtendedUdpTable = modIphlpapi.NewProc("GetExtendedUdpTable")
)

const (
	tcpTableOwnerPIDAll = 5
	udpTableOwnerPID    = 1
	afInet              = 2
	afInet6             = 23

	maxSCMBufferBytes     = 4 * 1024 * 1024
	maxIPHelperBufBytes   = 4 * 1024 * 1024
	maxServiceConfigBytes = 16 * 1024
	maxServiceSDBytes     = 64 * 1024
	maxCBSPackages        = 4096
	maxEventChannels      = 1024
)

var kbHotFixRe = regexp.MustCompile(`(?i)KB\d{6,8}`)

// NativeProvider implements SystemProvider using read-only Win32 APIs directly,
// without spawning subprocesses, shells, or WMI providers.
type NativeProvider struct{}

// NewNativeProvider returns a new native read-only Win32 SystemProvider.
func NewNativeProvider() *NativeProvider {
	return &NativeProvider{}
}

// Compile-time interface check.
var _ SystemProvider = (*NativeProvider)(nil)

func mapRegRoot(root string) (syswin.Handle, string, error) {
	switch NormalizeRegRoot(root) {
	case HKLM:
		return syswin.HKEY_LOCAL_MACHINE, "MACHINE", nil
	case HKCU:
		return syswin.HKEY_CURRENT_USER, "CURRENT_USER", nil
	case HKCR:
		return syswin.HKEY_CLASSES_ROOT, "CLASSES_ROOT", nil
	case HKU:
		return syswin.HKEY_USERS, "USERS", nil
	case HKCC:
		return syswin.HKEY_CURRENT_CONFIG, "CURRENT_CONFIG", nil
	default:
		return 0, "", fmt.Errorf("windows platform: unsupported registry root %q", root)
	}
}

func (p *NativeProvider) ReadValue(root, subkey, name string) (RegValue, error) {
	return p.readValueView(root, subkey, name, syswin.KEY_READ|syswin.KEY_WOW64_64KEY)
}

func (p *NativeProvider) ReadValue32(root, subkey, name string) (RegValue, error) {
	return p.readValueView(root, subkey, name, syswin.KEY_READ|syswin.KEY_WOW64_32KEY)
}

func (p *NativeProvider) readValueView(root, subkey, name string, access uint32) (RegValue, error) {
	if IsBlockedRegistryPath(root, subkey) {
		return RegValue{}, ErrBlockedRegistryPath
	}
	hRoot, _, err := mapRegRoot(root)
	if err != nil {
		return RegValue{}, err
	}
	normSub := normalizeRegSubkey(subkey)
	subPtr, err := syswin.UTF16PtrFromString(normSub)
	if err != nil {
		return RegValue{}, err
	}
	var hKey syswin.Handle
	if err := syswin.RegOpenKeyEx(hRoot, subPtr, 0, access, &hKey); err != nil {
		if errors.Is(err, syswin.ERROR_FILE_NOT_FOUND) {
			return RegValue{}, ErrNotFound
		}
		return RegValue{}, err
	}
	defer syswin.RegCloseKey(hKey)

	var namePtr *uint16
	if name != "" {
		namePtr, err = syswin.UTF16PtrFromString(name)
		if err != nil {
			return RegValue{}, err
		}
	}

	var valType uint32
	var bufLen uint32
	if err := syswin.RegQueryValueEx(hKey, namePtr, nil, &valType, nil, &bufLen); err != nil {
		if errors.Is(err, syswin.ERROR_FILE_NOT_FOUND) {
			return RegValue{}, ErrNotFound
		}
		return RegValue{}, err
	}
	if bufLen > MaxRegistryValueBytes {
		return RegValue{}, ErrValueTooLarge
	}

	var data []byte
	if bufLen > 0 {
		data = make([]byte, bufLen)
		if err := syswin.RegQueryValueEx(hKey, namePtr, nil, &valType, &data[0], &bufLen); err != nil {
			return RegValue{}, err
		}
		if int(bufLen) < len(data) {
			data = data[:bufLen]
		}
	}
	return decodeRegValue(NormalizeRegRoot(root), normSub, name, valType, data), nil
}

func (p *NativeProvider) EnumSubkeys(root, subkey string) ([]string, error) {
	return p.enumSubkeysView(root, subkey, syswin.KEY_READ|syswin.KEY_WOW64_64KEY)
}

func (p *NativeProvider) EnumSubkeys32(root, subkey string) ([]string, error) {
	return p.enumSubkeysView(root, subkey, syswin.KEY_READ|syswin.KEY_WOW64_32KEY)
}

func (p *NativeProvider) enumSubkeysView(root, subkey string, access uint32) ([]string, error) {
	if IsBlockedRegistryPath(root, subkey) {
		return nil, ErrBlockedRegistryPath
	}
	hRoot, _, err := mapRegRoot(root)
	if err != nil {
		return nil, err
	}
	normSub := normalizeRegSubkey(subkey)
	subPtr, err := syswin.UTF16PtrFromString(normSub)
	if err != nil {
		return nil, err
	}
	var hKey syswin.Handle
	if err := syswin.RegOpenKeyEx(hRoot, subPtr, 0, access, &hKey); err != nil {
		if errors.Is(err, syswin.ERROR_FILE_NOT_FOUND) {
			return nil, ErrNotFound
		}
		return nil, err
	}
	defer syswin.RegCloseKey(hKey)

	var out []string
	const nameChars = 256
	nameBuf := make([]uint16, nameChars)
	for idx := uint32(0); idx < MaxRegistrySubkeys; idx++ {
		nameLen := uint32(nameChars)
		err := syswin.RegEnumKeyEx(hKey, idx, &nameBuf[0], &nameLen, nil, nil, nil, nil)
		if errors.Is(err, syswin.ERROR_NO_MORE_ITEMS) {
			break
		}
		if err != nil {
			return out, err
		}
		out = append(out, syswin.UTF16ToString(nameBuf[:nameLen]))
	}
	return out, nil
}

func (p *NativeProvider) EnumValues(root, subkey string) ([]RegValue, error) {
	if IsBlockedRegistryPath(root, subkey) {
		return nil, ErrBlockedRegistryPath
	}
	hRoot, _, err := mapRegRoot(root)
	if err != nil {
		return nil, err
	}
	normRoot := NormalizeRegRoot(root)
	normSub := normalizeRegSubkey(subkey)
	subPtr, err := syswin.UTF16PtrFromString(normSub)
	if err != nil {
		return nil, err
	}
	var hKey syswin.Handle
	if err := syswin.RegOpenKeyEx(hRoot, subPtr, 0, syswin.KEY_READ|syswin.KEY_WOW64_64KEY, &hKey); err != nil {
		if errors.Is(err, syswin.ERROR_FILE_NOT_FOUND) {
			return nil, ErrNotFound
		}
		return nil, err
	}
	defer syswin.RegCloseKey(hKey)

	var out []RegValue
	const nameChars = 16384
	nameBuf := make([]uint16, nameChars)
	dataBuf := make([]byte, MaxRegistryValueBytes)
	for idx := uint32(0); idx < MaxRegistryValues; idx++ {
		nameLen := uint32(nameChars)
		dataLen := uint32(MaxRegistryValueBytes)
		var valType uint32
		r1, _, _ := procRegEnumValueW.Call(
			uintptr(hKey),
			uintptr(idx),
			uintptr(unsafe.Pointer(&nameBuf[0])),
			uintptr(unsafe.Pointer(&nameLen)),
			0,
			uintptr(unsafe.Pointer(&valType)),
			uintptr(unsafe.Pointer(&dataBuf[0])),
			uintptr(unsafe.Pointer(&dataLen)),
		)
		errno := syswin.Errno(r1)
		if errno == syswin.ERROR_NO_MORE_ITEMS {
			break
		}
		if errno == syswin.ERROR_MORE_DATA {
			// Value exceeds MaxRegistryValueBytes cap; skip safely without unbounded allocation.
			continue
		}
		if errno != 0 {
			return out, errno
		}
		name := syswin.UTF16ToString(nameBuf[:nameLen])
		cp := make([]byte, dataLen)
		copy(cp, dataBuf[:dataLen])
		out = append(out, decodeRegValue(normRoot, normSub, name, valType, cp))
	}
	return out, nil
}

func decodeRegValue(root, subkey, name string, valType uint32, data []byte) RegValue {
	rv := RegValue{
		Root:   root,
		Subkey: subkey,
		Name:   name,
		Type:   valType,
	}
	switch valType {
	case RegSZ, RegExpandSZ:
		rv.StringVal = decodeUTF16Z(data)
	case RegMultiSZ:
		rv.MultiString = decodeUTF16MultiSZ(data)
	case RegDWORD:
		if len(data) >= 4 {
			rv.DWORD = binary.LittleEndian.Uint32(data[:4])
		}
	case RegQWORD:
		if len(data) >= 8 {
			rv.QWORD = binary.LittleEndian.Uint64(data[:8])
		}
	default:
		rv.Bytes = data
	}
	return rv
}

func decodeUTF16Z(b []byte) string {
	if len(b) < 2 {
		return ""
	}
	u16 := make([]uint16, len(b)/2)
	for i := range u16 {
		u16[i] = binary.LittleEndian.Uint16(b[i*2 : i*2+2])
	}
	return syswin.UTF16ToString(u16)
}

func decodeUTF16MultiSZ(b []byte) []string {
	if len(b) < 2 {
		return nil
	}
	u16 := make([]uint16, len(b)/2)
	for i := range u16 {
		u16[i] = binary.LittleEndian.Uint16(b[i*2 : i*2+2])
	}
	var out []string
	start := 0
	for i, c := range u16 {
		if c == 0 {
			if i > start {
				out = append(out, string(utf16.Decode(u16[start:i])))
			}
			start = i + 1
		}
	}
	return out
}

func (p *NativeProvider) GetKeySD(root, subkey string) ([]byte, error) {
	if IsBlockedRegistryPath(root, subkey) {
		return nil, ErrBlockedRegistryPath
	}
	_, prefix, err := mapRegRoot(root)
	if err != nil {
		return nil, err
	}
	normSub := normalizeRegSubkey(subkey)
	objName := prefix
	if normSub != "" {
		objName = prefix + `\` + normSub
	}
	return readNamedSecurityDescriptor(objName, syswin.SE_REGISTRY_KEY)
}

func readNamedSecurityDescriptor(objectName string, objType syswin.SE_OBJECT_TYPE) ([]byte, error) {
	secInfo := syswin.SECURITY_INFORMATION(
		syswin.OWNER_SECURITY_INFORMATION |
			syswin.GROUP_SECURITY_INFORMATION |
			syswin.DACL_SECURITY_INFORMATION |
			syswin.LABEL_SECURITY_INFORMATION,
	)
	sd, err := syswin.GetNamedSecurityInfo(objectName, objType, secInfo)
	if err != nil {
		secInfo &^= syswin.LABEL_SECURITY_INFORMATION
		sd, err = syswin.GetNamedSecurityInfo(objectName, objType, secInfo)
		if err != nil {
			return nil, err
		}
	}
	if sd == nil || !sd.IsValid() {
		return nil, ErrNotFound
	}
	sdLen := sd.Length()
	if sdLen < 20 || sdLen > MaxSDBytes {
		return nil, ErrValueTooLarge
	}
	out := make([]byte, sdLen)
	copy(out, unsafe.Slice((*byte)(unsafe.Pointer(sd)), sdLen))
	return out, nil
}

// ListServices enumerates services and drivers via read-only SCM APIs and
// queries each service's binary path, account, start type, and raw binary SD.
func (p *NativeProvider) ListServices() ([]ServiceInfo, error) {
	scm, err := syswin.OpenSCManager(nil, nil, syswin.SC_MANAGER_ENUMERATE_SERVICE)
	if err != nil {
		return nil, err
	}
	defer syswin.CloseServiceHandle(scm)

	const svcTypes = syswin.SERVICE_WIN32 | syswin.SERVICE_DRIVER
	var bytesNeeded uint32
	var servicesReturned uint32
	var resumeHandle uint32

	_ = syswin.EnumServicesStatusEx(
		scm,
		syswin.SC_ENUM_PROCESS_INFO,
		svcTypes,
		syswin.SERVICE_STATE_ALL,
		nil,
		0,
		&bytesNeeded,
		&servicesReturned,
		&resumeHandle,
		nil,
	)
	if bytesNeeded == 0 {
		return nil, nil
	}
	if bytesNeeded > maxSCMBufferBytes {
		bytesNeeded = maxSCMBufferBytes
	}

	bufLen := bytesNeeded
	buf := make([]byte, bufLen)
	resumeHandle = 0
	err = syswin.EnumServicesStatusEx(
		scm,
		syswin.SC_ENUM_PROCESS_INFO,
		svcTypes,
		syswin.SERVICE_STATE_ALL,
		&buf[0],
		bufLen,
		&bytesNeeded,
		&servicesReturned,
		&resumeHandle,
		nil,
	)
	if err != nil && !errors.Is(err, syswin.ERROR_MORE_DATA) {
		return nil, err
	}

	count := int(servicesReturned)
	if count > MaxServices {
		count = MaxServices
	}
	entrySize := unsafe.Sizeof(syswin.ENUM_SERVICE_STATUS_PROCESS{})
	if uintptr(count)*entrySize > uintptr(len(buf)) {
		count = int(uintptr(len(buf)) / entrySize)
	}

	entries := unsafe.Slice((*syswin.ENUM_SERVICE_STATUS_PROCESS)(unsafe.Pointer(&buf[0])), count)
	out := make([]ServiceInfo, 0, count)
	for _, e := range entries {
		name := syswin.UTF16PtrToString(e.ServiceName)
		info := ServiceInfo{
			Name:         name,
			DisplayName:  syswin.UTF16PtrToString(e.DisplayName),
			ServiceType:  e.ServiceStatusProcess.ServiceType,
			CurrentState: e.ServiceStatusProcess.CurrentState,
			PID:          e.ServiceStatusProcess.ProcessId,
		}
		p.populateServiceDetails(scm, name, &info)
		out = append(out, info)
	}
	return out, nil
}

func (p *NativeProvider) populateServiceDetails(scm syswin.Handle, name string, info *ServiceInfo) {
	namePtr, err := syswin.UTF16PtrFromString(name)
	if err != nil {
		return
	}
	hasReadControl := true
	hSvc, err := syswin.OpenService(scm, namePtr, syswin.SERVICE_QUERY_CONFIG|syswin.READ_CONTROL)
	if err != nil {
		hasReadControl = false
		hSvc, err = syswin.OpenService(scm, namePtr, syswin.SERVICE_QUERY_CONFIG)
		if err != nil {
			info.SDError = err.Error()
			return
		}
	}
	defer syswin.CloseServiceHandle(hSvc)

	// QueryServiceConfig for binary path, start type, account.
	var needed uint32
	_ = syswin.QueryServiceConfig(hSvc, nil, 0, &needed)
	if needed > 0 && needed <= maxServiceConfigBytes {
		cfgBuf := make([]byte, needed)
		cfg := (*syswin.QUERY_SERVICE_CONFIG)(unsafe.Pointer(&cfgBuf[0]))
		if err := syswin.QueryServiceConfig(hSvc, cfg, needed, &needed); err == nil {
			info.StartType = cfg.StartType
			info.ServiceType = cfg.ServiceType
			info.BinaryPath = syswin.UTF16PtrToString(cfg.BinaryPathName)
			info.Account = syswin.UTF16PtrToString(cfg.ServiceStartName)
			if disp := syswin.UTF16PtrToString(cfg.DisplayName); disp != "" {
				info.DisplayName = disp
			}
		}
	}

	// Delayed auto-start flag (SERVICE_CONFIG_DELAYED_AUTO_START_INFO = 3).
	var delayedBuf [4]byte
	var delayedNeeded uint32
	if err := syswin.QueryServiceConfig2(hSvc, syswin.SERVICE_CONFIG_DELAYED_AUTO_START_INFO, &delayedBuf[0], 4, &delayedNeeded); err == nil {
		info.DelayedAutoStart = binary.LittleEndian.Uint32(delayedBuf[:]) != 0
	}

	// Query raw binary SECURITY_DESCRIPTOR via advapi32 QueryServiceObjectSecurity.
	if !hasReadControl {
		info.SDError = "READ_CONTROL denied"
		return
	}
	const sdInfo = syswin.OWNER_SECURITY_INFORMATION | syswin.GROUP_SECURITY_INFORMATION | syswin.DACL_SECURITY_INFORMATION
	var sdNeeded uint32
	_, _, _ = procQueryServiceObjectSecurity.Call(
		uintptr(hSvc),
		uintptr(sdInfo),
		0,
		0,
		uintptr(unsafe.Pointer(&sdNeeded)),
	)
	if sdNeeded < 20 || sdNeeded > maxServiceSDBytes {
		info.SDError = fmt.Sprintf("invalid service SD size %d", sdNeeded)
		return
	}
	sdBuf := make([]byte, sdNeeded)
	r1, _, callErr := procQueryServiceObjectSecurity.Call(
		uintptr(hSvc),
		uintptr(sdInfo),
		uintptr(unsafe.Pointer(&sdBuf[0])),
		uintptr(sdNeeded),
		uintptr(unsafe.Pointer(&sdNeeded)),
	)
	if r1 == 0 {
		info.SDError = callErr.Error()
		return
	}
	info.RawSD = sdBuf[:sdNeeded]
}

// ListSockets enumerates active IPv4 and IPv6 TCP/UDP endpoints with owning
// PIDs using iphlpapi.dll GetExtendedTcpTable and GetExtendedUdpTable.
func (p *NativeProvider) ListSockets() ([]SocketEntry, error) {
	var out []SocketEntry
	if rows, err := queryTCPTable(afInet); err == nil {
		out = append(out, rows...)
	}
	if rows, err := queryTCPTable(afInet6); err == nil {
		out = append(out, rows...)
	}
	if rows, err := queryUDPTable(afInet); err == nil {
		out = append(out, rows...)
	}
	if rows, err := queryUDPTable(afInet6); err == nil {
		out = append(out, rows...)
	}
	if len(out) > MaxSockets {
		out = out[:MaxSockets]
	}
	return out, nil
}

func queryTCPTable(family uint32) ([]SocketEntry, error) {
	var size uint32
	_, _, _ = procGetExtendedTcpTable.Call(
		0,
		uintptr(unsafe.Pointer(&size)),
		0,
		uintptr(family),
		uintptr(tcpTableOwnerPIDAll),
		0,
	)
	if size == 0 {
		return nil, nil
	}
	if size > maxIPHelperBufBytes {
		size = maxIPHelperBufBytes
	}
	buf := make([]byte, size)
	r1, _, _ := procGetExtendedTcpTable.Call(
		uintptr(unsafe.Pointer(&buf[0])),
		uintptr(unsafe.Pointer(&size)),
		0,
		uintptr(family),
		uintptr(tcpTableOwnerPIDAll),
		0,
	)
	if r1 != 0 {
		return nil, syswin.Errno(r1)
	}
	if len(buf) < 4 {
		return nil, nil
	}
	count := int(binary.LittleEndian.Uint32(buf[0:4]))
	if count > MaxSockets {
		count = MaxSockets
	}

	var out []SocketEntry
	if family == afInet {
		const rowSize = 24
		for i := 0; i < count && 4+(i+1)*rowSize <= len(buf); i++ {
			row := buf[4+i*rowSize : 4+(i+1)*rowSize]
			state := tcpStateName(binary.LittleEndian.Uint32(row[0:4]))
			localIP := netip.AddrFrom4([4]byte{row[4], row[5], row[6], row[7]}).String()
			localPort := binary.BigEndian.Uint16(row[8:10])
			remoteIP := netip.AddrFrom4([4]byte{row[12], row[13], row[14], row[15]}).String()
			remotePort := binary.BigEndian.Uint16(row[16:18])
			pid := binary.LittleEndian.Uint32(row[20:24])
			out = append(out, SocketEntry{
				Protocol:   "tcp",
				LocalAddr:  localIP,
				LocalPort:  localPort,
				RemoteAddr: remoteIP,
				RemotePort: remotePort,
				State:      state,
				PID:        pid,
			})
		}
	} else {
		const rowSize = 56
		for i := 0; i < count && 4+(i+1)*rowSize <= len(buf); i++ {
			row := buf[4+i*rowSize : 4+(i+1)*rowSize]
			var local16, remote16 [16]byte
			copy(local16[:], row[0:16])
			localPort := binary.BigEndian.Uint16(row[20:22])
			copy(remote16[:], row[24:40])
			remotePort := binary.BigEndian.Uint16(row[44:46])
			state := tcpStateName(binary.LittleEndian.Uint32(row[48:52]))
			pid := binary.LittleEndian.Uint32(row[52:56])
			out = append(out, SocketEntry{
				Protocol:   "tcp6",
				LocalAddr:  netip.AddrFrom16(local16).String(),
				LocalPort:  localPort,
				RemoteAddr: netip.AddrFrom16(remote16).String(),
				RemotePort: remotePort,
				State:      state,
				PID:        pid,
			})
		}
	}
	return out, nil
}

func queryUDPTable(family uint32) ([]SocketEntry, error) {
	var size uint32
	_, _, _ = procGetExtendedUdpTable.Call(
		0,
		uintptr(unsafe.Pointer(&size)),
		0,
		uintptr(family),
		uintptr(udpTableOwnerPID),
		0,
	)
	if size == 0 {
		return nil, nil
	}
	if size > maxIPHelperBufBytes {
		size = maxIPHelperBufBytes
	}
	buf := make([]byte, size)
	r1, _, _ := procGetExtendedUdpTable.Call(
		uintptr(unsafe.Pointer(&buf[0])),
		uintptr(unsafe.Pointer(&size)),
		0,
		uintptr(family),
		uintptr(udpTableOwnerPID),
		0,
	)
	if r1 != 0 {
		return nil, syswin.Errno(r1)
	}
	if len(buf) < 4 {
		return nil, nil
	}
	count := int(binary.LittleEndian.Uint32(buf[0:4]))
	if count > MaxSockets {
		count = MaxSockets
	}

	var out []SocketEntry
	if family == afInet {
		const rowSize = 12
		for i := 0; i < count && 4+(i+1)*rowSize <= len(buf); i++ {
			row := buf[4+i*rowSize : 4+(i+1)*rowSize]
			localIP := netip.AddrFrom4([4]byte{row[0], row[1], row[2], row[3]}).String()
			localPort := binary.BigEndian.Uint16(row[4:6])
			pid := binary.LittleEndian.Uint32(row[8:12])
			out = append(out, SocketEntry{
				Protocol:  "udp",
				LocalAddr: localIP,
				LocalPort: localPort,
				State:     "LISTEN",
				PID:       pid,
			})
		}
	} else {
		const rowSize = 28
		for i := 0; i < count && 4+(i+1)*rowSize <= len(buf); i++ {
			row := buf[4+i*rowSize : 4+(i+1)*rowSize]
			var local16 [16]byte
			copy(local16[:], row[0:16])
			localPort := binary.BigEndian.Uint16(row[20:22])
			pid := binary.LittleEndian.Uint32(row[24:28])
			out = append(out, SocketEntry{
				Protocol:  "udp6",
				LocalAddr: netip.AddrFrom16(local16).String(),
				LocalPort: localPort,
				State:     "LISTEN",
				PID:       pid,
			})
		}
	}
	return out, nil
}

func tcpStateName(state uint32) string {
	switch state {
	case 1:
		return "CLOSED"
	case 2:
		return "LISTEN"
	case 3:
		return "SYN_SENT"
	case 4:
		return "SYN_RCVD"
	case 5:
		return "ESTABLISHED"
	case 6:
		return "FIN_WAIT1"
	case 7:
		return "FIN_WAIT2"
	case 8:
		return "CLOSE_WAIT"
	case 9:
		return "CLOSING"
	case 10:
		return "LAST_ACK"
	case 11:
		return "TIME_WAIT"
	case 12:
		return "DELETE_TCB"
	default:
		return fmt.Sprintf("STATE_%d", state)
	}
}

// ListProcesses enumerates running processes and read-only token metadata
// (user SID, integrity level, elevation) using PROCESS_QUERY_LIMITED_INFORMATION.
// It never opens process memory.
func (p *NativeProvider) ListProcesses() ([]ProcessInfo, error) {
	snap, err := syswin.CreateToolhelp32Snapshot(syswin.TH32CS_SNAPPROCESS, 0)
	if err != nil {
		return nil, err
	}
	defer syswin.CloseHandle(snap)

	var entry syswin.ProcessEntry32
	entry.Size = uint32(unsafe.Sizeof(entry))
	if err := syswin.Process32First(snap, &entry); err != nil {
		return nil, err
	}

	var out []ProcessInfo
	for len(out) < MaxProcesses {
		info := ProcessInfo{
			PID:  entry.ProcessID,
			PPID: entry.ParentProcessID,
			Name: syswin.UTF16ToString(entry.ExeFile[:]),
		}
		populateProcessMetadata(&info)
		out = append(out, info)

		if err := syswin.Process32Next(snap, &entry); err != nil {
			break
		}
	}
	return out, nil
}

func populateProcessMetadata(info *ProcessInfo) {
	if info.PID == 0 || info.PID == 4 {
		return
	}
	hProc, err := syswin.OpenProcess(syswin.PROCESS_QUERY_LIMITED_INFORMATION, false, info.PID)
	if err != nil {
		info.AccessDenied = true
		return
	}
	defer syswin.CloseHandle(hProc)

	const pathChars = 1024
	pathBuf := make([]uint16, pathChars)
	size := uint32(pathChars)
	if err := syswin.QueryFullProcessImageName(hProc, 0, &pathBuf[0], &size); err == nil && size > 0 {
		info.ImagePath = syswin.UTF16ToString(pathBuf[:size])
	}

	var tok syswin.Token
	if err := syswin.OpenProcessToken(hProc, syswin.TOKEN_QUERY, &tok); err != nil {
		info.AccessDenied = true
		return
	}
	defer tok.Close()

	if tu, err := tok.GetTokenUser(); err == nil && tu != nil && tu.User.Sid != nil {
		info.UserSID = tu.User.Sid.String()
	}
	info.Elevated = tok.IsElevated()

	var sessID uint32
	var sessLen uint32
	if err := syswin.GetTokenInformation(tok, syswin.TokenSessionId, (*byte)(unsafe.Pointer(&sessID)), 4, &sessLen); err == nil {
		info.SessionID = sessID
	}

	var ilNeeded uint32
	_ = syswin.GetTokenInformation(tok, syswin.TokenIntegrityLevel, nil, 0, &ilNeeded)
	if ilNeeded > 0 && ilNeeded <= 1024 {
		ilBuf := make([]byte, ilNeeded)
		if err := syswin.GetTokenInformation(tok, syswin.TokenIntegrityLevel, &ilBuf[0], ilNeeded, &ilNeeded); err == nil {
			tml := (*syswin.Tokenmandatorylabel)(unsafe.Pointer(&ilBuf[0]))
			if tml.Label.Sid != nil && tml.Label.Sid.SubAuthorityCount() > 0 {
				last := uint32(tml.Label.Sid.SubAuthorityCount() - 1)
				info.IntegrityLevel = tml.Label.Sid.SubAuthority(last)
			}
		}
	}
}

// StatFile reads reparse-point-aware NTFS file attributes and binary SD.
func (p *NativeProvider) StatFile(path string) (FileEntry, error) {
	cleaned := CleanWinPath(path)
	if cleaned == "" {
		return FileEntry{}, ErrNotFound
	}
	pathPtr, err := syswin.UTF16PtrFromString(cleaned)
	if err != nil {
		return FileEntry{}, err
	}

	var attr syswin.Win32FileAttributeData
	if err := syswin.GetFileAttributesEx(pathPtr, syswin.GetFileExInfoStandard, (*byte)(unsafe.Pointer(&attr))); err != nil {
		if errors.Is(err, syswin.ERROR_FILE_NOT_FOUND) || errors.Is(err, syswin.ERROR_PATH_NOT_FOUND) {
			return FileEntry{}, ErrNotFound
		}
		return FileEntry{}, err
	}

	size := (int64(attr.FileSizeHigh) << 32) | int64(attr.FileSizeLow)
	entry := FileEntry{
		Path:           cleaned,
		Name:           filepath.Base(cleaned),
		IsDir:          attr.FileAttributes&syswin.FILE_ATTRIBUTE_DIRECTORY != 0,
		IsReparsePoint: attr.FileAttributes&syswin.FILE_ATTRIBUTE_REPARSE_POINT != 0,
		Size:           size,
		ModTime:        time.Unix(0, attr.LastWriteTime.Nanoseconds()),
		Attributes:     attr.FileAttributes,
	}

	if sd, sdErr := p.GetFileSD(cleaned); sdErr == nil {
		entry.RawSD = sd
	} else {
		entry.SDError = sdErr.Error()
	}
	return entry, nil
}

// ReadDir enumerates up to limit entries in a directory without following reparse points.
func (p *NativeProvider) ReadDir(path string, limit int) ([]FileEntry, error) {
	if limit <= 0 || limit > MaxDirEntries {
		limit = MaxDirEntries
	}
	cleaned := CleanWinPath(path)
	dirEntries, err := os.ReadDir(cleaned)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, ErrNotFound
		}
		return nil, err
	}

	if len(dirEntries) > limit {
		dirEntries = dirEntries[:limit]
	}
	out := make([]FileEntry, 0, len(dirEntries))
	for _, de := range dirEntries {
		childPath := cleaned + `\` + de.Name()
		if st, statErr := p.StatFile(childPath); statErr == nil {
			out = append(out, st)
		} else {
			out = append(out, FileEntry{
				Path:    childPath,
				Name:    de.Name(),
				IsDir:   de.IsDir(),
				SDError: statErr.Error(),
			})
		}
	}
	return out, nil
}

// ReadFileBounded reads up to maxBytes (capped at MaxFileReadBytes) read-only.
func (p *NativeProvider) ReadFileBounded(path string, maxBytes int64) ([]byte, error) {
	if maxBytes <= 0 || maxBytes > MaxFileReadBytes {
		maxBytes = MaxFileReadBytes
	}
	cleaned := CleanWinPath(path)
	f, err := os.Open(cleaned) // #nosec G304 -- collectors read operator-selected host paths, read-only and size-bounded
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, ErrNotFound
		}
		return nil, err
	}
	defer f.Close()
	return io.ReadAll(io.LimitReader(f, maxBytes))
}

// GetFileSD reads the raw self-relative binary SECURITY_DESCRIPTOR for a file or directory.
func (p *NativeProvider) GetFileSD(path string) ([]byte, error) {
	cleaned := CleanWinPath(path)
	if cleaned == "" {
		return nil, ErrNotFound
	}
	return readNamedSecurityDescriptor(cleaned, syswin.SE_FILE_OBJECT)
}

// Elevated reports whether this scan runs with an elevated token.
func (p *NativeProvider) Elevated() bool {
	return syswin.GetCurrentProcessToken().IsElevated()
}

// GetOSInfo collects Windows version, build, UBR, MachineGuid, and host identity
// via RtlGetNtVersionNumbers and read-only Registry queries.
func (p *NativeProvider) GetOSInfo() (OSInfo, error) {
	major, minor, build := syswin.RtlGetNtVersionNumbers()
	info := OSInfo{
		MajorVersion: major,
		MinorVersion: minor,
		BuildNumber:  build & 0xFFFF,
		Architecture: runtime.GOARCH,
		SystemRoot:   os.Getenv("SystemRoot"),
	}
	if info.SystemRoot == "" {
		info.SystemRoot = `C:\Windows`
	}

	const cvKey = `SOFTWARE\Microsoft\Windows NT\CurrentVersion`
	if v, err := p.ReadValue(HKLM, cvKey, "ProductName"); err == nil {
		info.ProductName = v.StringVal
		info.IsServer = strings.Contains(strings.ToLower(v.StringVal), "server")
	}
	if v, err := p.ReadValue(HKLM, cvKey, "EditionID"); err == nil {
		info.EditionID = v.StringVal
	}
	if v, err := p.ReadValue(HKLM, cvKey, "DisplayVersion"); err == nil {
		info.DisplayVersion = v.StringVal
	}
	if v, err := p.ReadValue(HKLM, cvKey, "ReleaseId"); err == nil {
		info.ReleaseID = v.StringVal
	}
	if v, err := p.ReadValue(HKLM, cvKey, "CurrentBuild"); err == nil {
		info.CurrentBuild = v.StringVal
	}
	if v, err := p.ReadValue(HKLM, cvKey, "UBR"); err == nil {
		info.UBR = v.DWORD
	}
	if v, err := p.ReadValue(HKLM, `SOFTWARE\Microsoft\Cryptography`, "MachineGuid"); err == nil {
		info.MachineGuid = v.StringVal
	}
	const tcpKey = `SYSTEM\CurrentControlSet\Services\Tcpip\Parameters`
	if v, err := p.ReadValue(HKLM, tcpKey, "Hostname"); err == nil {
		info.Hostname = v.StringVal
	}
	if v, err := p.ReadValue(HKLM, tcpKey, "Domain"); err == nil && v.StringVal != "" {
		info.Domain = v.StringVal
		info.IsDomainJoined = true
	}
	if info.Hostname == "" {
		if h, err := os.Hostname(); err == nil {
			info.Hostname = h
		}
	}
	return info, nil
}

// ListWSLDistros reads WSL distribution metadata exclusively from
// HKCU\SOFTWARE\Microsoft\Windows\CurrentVersion\Lxss (never executes wsl.exe).
func (p *NativeProvider) ListWSLDistros() ([]WSLDistroMeta, error) {
	const lxssKey = `SOFTWARE\Microsoft\Windows\CurrentVersion\Lxss`
	var defaultGUID string
	if v, err := p.ReadValue(HKCU, lxssKey, "DefaultDistribution"); err == nil {
		defaultGUID = v.StringVal
	}
	subkeys, err := p.EnumSubkeys(HKCU, lxssKey)
	if err != nil {
		if errors.Is(err, ErrNotFound) {
			return nil, nil
		}
		return nil, err
	}

	out := make([]WSLDistroMeta, 0, len(subkeys))
	for _, guid := range subkeys {
		sub := lxssKey + `\` + guid
		meta := WSLDistroMeta{
			GUID:      guid,
			IsDefault: strings.EqualFold(guid, defaultGUID),
		}
		if v, err := p.ReadValue(HKCU, sub, "DistributionName"); err == nil {
			meta.Name = v.StringVal
		}
		if v, err := p.ReadValue(HKCU, sub, "BasePath"); err == nil {
			meta.BasePath = v.StringVal
		}
		if v, err := p.ReadValue(HKCU, sub, "Version"); err == nil {
			meta.Version = v.DWORD
		}
		if v, err := p.ReadValue(HKCU, sub, "State"); err == nil {
			meta.State = v.DWORD
		}
		if v, err := p.ReadValue(HKCU, sub, "DefaultUid"); err == nil {
			meta.DefaultUID = v.DWORD
		}
		if meta.Name != "" {
			out = append(out, meta)
		}
	}
	return out, nil
}

// ListInstalledApps reads installed applications from HKLM (64-bit & WOW6432Node)
// and HKCU Uninstall registry keys. Never queries WMI Win32_Product.
func (p *NativeProvider) ListInstalledApps() ([]InstalledApp, error) {
	const uninstallKey = `SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall`
	type source struct {
		root   string
		view32 bool
		scope  string
	}
	sources := []source{
		{root: HKLM, view32: false, scope: "HKLM"},
		{root: HKLM, view32: true, scope: "HKLM32"},
		{root: HKCU, view32: false, scope: "HKCU"},
	}

	var out []InstalledApp
	for _, src := range sources {
		var subkeys []string
		var err error
		if src.view32 {
			subkeys, err = p.EnumSubkeys32(src.root, uninstallKey)
		} else {
			subkeys, err = p.EnumSubkeys(src.root, uninstallKey)
		}
		if err != nil {
			continue
		}
		readVal := p.ReadValue
		if src.view32 {
			readVal = p.ReadValue32
		}
		for _, sub := range subkeys {
			keyPath := uninstallKey + `\` + sub
			nameVal, err := readVal(src.root, keyPath, "DisplayName")
			if err != nil || strings.TrimSpace(nameVal.StringVal) == "" {
				continue
			}
			app := InstalledApp{
				Name:  strings.TrimSpace(nameVal.StringVal),
				Scope: src.scope,
			}
			if v, err := readVal(src.root, keyPath, "DisplayVersion"); err == nil {
				app.Version = strings.TrimSpace(v.StringVal)
			}
			if v, err := readVal(src.root, keyPath, "Publisher"); err == nil {
				app.Publisher = strings.TrimSpace(v.StringVal)
			}
			if v, err := readVal(src.root, keyPath, "InstallLocation"); err == nil {
				app.InstallLocation = strings.TrimSpace(v.StringVal)
			}
			if v, err := readVal(src.root, keyPath, "InstallDate"); err == nil {
				app.InstallDate = strings.TrimSpace(v.StringVal)
			}
			if v, err := readVal(src.root, keyPath, "UninstallString"); err == nil {
				app.UninstallString = strings.TrimSpace(v.StringVal)
			}
			out = append(out, app)
		}
	}
	return out, nil
}

// ListHotFixes extracts installed KB servicing packages from the Component
// Based Servicing registry hive (offline, no WMI/PowerShell).
func (p *NativeProvider) ListHotFixes() ([]HotFixInfo, error) {
	const cbsKey = `SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\Packages`
	subkeys, err := p.EnumSubkeys(HKLM, cbsKey)
	if err != nil {
		if errors.Is(err, ErrNotFound) {
			return nil, nil
		}
		return nil, err
	}

	seen := make(map[string]HotFixInfo)
	for i, pkg := range subkeys {
		if i >= maxCBSPackages {
			break
		}
		kb := strings.ToUpper(kbHotFixRe.FindString(pkg))
		if kb == "" {
			continue
		}
		if _, exists := seen[kb]; exists {
			continue
		}
		state, err := p.ReadValue(HKLM, cbsKey+`\`+pkg, "CurrentState")
		// CBS CurrentState 0x70 (112) = Installed, 0x50 (80) = Staged/Installed.
		if err != nil || (state.DWORD != 0x70 && state.DWORD != 0x50) {
			continue
		}
		seen[kb] = HotFixInfo{
			HotFixID:    kb,
			Description: pkg,
			Source:      "CBS",
		}
	}

	out := make([]HotFixInfo, 0, len(seen))
	for _, hf := range seen {
		out = append(out, hf)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].HotFixID < out[j].HotFixID })
	return out, nil
}

// ListEventChannels reads Windows Event Log channel configuration from the
// WINEVT\Channels and EventLog registry keys (bounded, read-only).
func (p *NativeProvider) ListEventChannels() ([]EventChannelInfo, error) {
	const channelsKey = `SOFTWARE\Microsoft\Windows\CurrentVersion\WINEVT\Channels`
	subkeys, err := p.EnumSubkeys(HKLM, channelsKey)
	if err != nil {
		if errors.Is(err, ErrNotFound) {
			return nil, nil
		}
		return nil, err
	}

	if len(subkeys) > maxEventChannels {
		subkeys = subkeys[:maxEventChannels]
	}
	out := p.classicEventLogs()
	for _, name := range subkeys {
		sub := channelsKey + `\` + name
		ch := EventChannelInfo{Name: name}
		if v, err := p.ReadValue(HKLM, sub, "Enabled"); err == nil {
			ch.Enabled = v.DWORD != 0
		}
		if v, err := p.ReadValue(HKLM, sub, "MaxSize"); err == nil {
			if v.Type == RegQWORD {
				ch.MaxSizeBytes = v.QWORD
			} else {
				ch.MaxSizeBytes = uint64(v.DWORD)
			}
		}
		if v, err := p.ReadValue(HKLM, sub, "Retention"); err == nil {
			ch.Retention = v.DWORD
		}
		if v, err := p.ReadValue(HKLM, sub, "ChannelAccess"); err == nil {
			ch.ChannelAccessSDDL = v.StringVal
		}
		out = append(out, ch)
	}
	return out, nil
}

// classicEventLogs reports the sizes of the Security, System and Application
// logs, which are configured outside the channel list. Policy sizes are in KB
// and override the service sizes, which are in bytes.
func (p *NativeProvider) classicEventLogs() []EventChannelInfo {
	var out []EventChannelInfo
	for _, name := range []string{"Security", "System", "Application"} {
		ch := EventChannelInfo{Name: name, Enabled: true}
		if v, err := p.ReadValue(HKLM, `SOFTWARE\Policies\Microsoft\Windows\EventLog\`+name, "MaxSize"); err == nil {
			ch.MaxSizeBytes = uint64(v.DWORD) * 1024
		} else if v, err := p.ReadValue(HKLM, `SYSTEM\CurrentControlSet\Services\EventLog\`+name, "MaxSize"); err == nil {
			ch.MaxSizeBytes = uint64(v.DWORD)
		} else {
			continue
		}
		out = append(out, ch)
	}
	return out
}

// Snapshot collects a normalized point-in-time host snapshot across all native readers.
func (p *NativeProvider) Snapshot() (HostSnapshot, error) {
	osInfo, _ := p.GetOSInfo()
	services, _ := p.ListServices()
	sockets, _ := p.ListSockets()
	procs, _ := p.ListProcesses()
	apps, _ := p.ListInstalledApps()
	hotfixes, _ := p.ListHotFixes()
	channels, _ := p.ListEventChannels()
	wsl, _ := p.ListWSLDistros()
	return HostSnapshot{
		OS:            osInfo,
		Services:      services,
		Sockets:       sockets,
		Processes:     procs,
		Apps:          apps,
		HotFixes:      hotfixes,
		EventChannels: channels,
		WSLDistros:    wsl,
	}, nil
}
