//go:build darwin

package darwin

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"syscall"
	"unsafe"

	"golang.org/x/sys/unix"
)

const (
	// Darwin XNU read-only syscall numbers (<sys/syscall.h>).
	sysProcInfo = 336
	sysCSRCtl   = 483

	// proc_info constants (<sys/proc_info.h>).
	procInfoCallPIDInfo = 2
	procPIDPathInfo     = 11

	// csrctl operation (<sys/csr.h>).
	csrSyscallGetActiveConfig = 1
)

// readCSRConfig queries the active System Integrity Protection bitmask via the
// unprivileged, read-only XNU csrctl(CSR_SYSCALL_GET_ACTIVE_CONFIG) syscall.
func readCSRConfig() (uint32, bool) {
	var cfg uint32
	// #nosec G103 -- read-only pointer to local uint32 for XNU csrctl syscall
	r1, _, errno := syscall.Syscall(sysCSRCtl, csrSyscallGetActiveConfig, uintptr(unsafe.Pointer(&cfg)), unsafe.Sizeof(cfg))
	if errno != 0 || r1 != 0 {
		return 0, false
	}
	return cfg, true
}

// readSwapEncrypted queries XNU's vm.swapusage xsw_usage struct to determine
// whether virtual memory swap files are kernel-encrypted.
func readSwapEncrypted() (bool, bool) {
	raw, err := unix.SysctlRaw("vm.swapusage")
	if err != nil || len(raw) < 32 {
		return false, false
	}
	// struct xsw_usage { u_int64_t total, avail, used; u_int32_t pagesize; boolean_t encrypted; }
	encrypted := binary.LittleEndian.Uint32(raw[28:32])
	return encrypted != 0, true
}

// procPIDPath queries the executable path for a running PID via XNU's
// unprivileged read-only proc_info(PROC_INFO_CALL_PIDINFO, PROC_PIDPATHINFO)
// syscall without executing ps or lsof.
func procPIDPath(pid int32) (string, bool) {
	if pid <= 0 {
		return "", false
	}
	var buf [4096]byte
	// #nosec G103 -- read-only fixed buffer pointer for XNU proc_info syscall
	_, _, errno := syscall.Syscall6(sysProcInfo, procInfoCallPIDInfo, uintptr(pid), procPIDPathInfo, 0, uintptr(unsafe.Pointer(&buf[0])), uintptr(len(buf)))
	if errno != 0 {
		return "", false
	}
	idx := bytes.IndexByte(buf[:], 0)
	if idx <= 0 {
		return "", false
	}
	return string(buf[:idx]), true
}

// ListSockets enumerates live TCP and UDP sockets directly from XNU via
// net.inet.tcp.pcblist_n and net.inet.udp.pcblist_n without root privileges or
// subprocesses.
func (h *LiveHost) ListSockets(maxEntries int) ([]SocketEntry, bool, error) {
	if maxEntries <= 0 {
		maxEntries = DefaultMaxSockets
	}
	var out []SocketEntry
	var truncated bool

	tcpRaw, tcpErr := unix.SysctlRaw("net.inet.tcp.pcblist_n")
	if tcpErr == nil {
		tcpSocks, tcpTrunc := ParsePCBListN(tcpRaw, "tcp", maxEntries)
		out = append(out, tcpSocks...)
		if tcpTrunc {
			truncated = true
		}
	}

	remaining := maxEntries - len(out)
	var udpErr error
	if remaining > 0 {
		var udpRaw []byte
		udpRaw, udpErr = unix.SysctlRaw("net.inet.udp.pcblist_n")
		if udpErr == nil {
			udpSocks, udpTrunc := ParsePCBListN(udpRaw, "udp", remaining)
			out = append(out, udpSocks...)
			if udpTrunc {
				truncated = true
			}
		}
	}

	// Both address families of both transports must be accounted for.
	// A failed table read or a skipped UDP query cannot prove absence.
	if remaining == 0 {
		truncated = true
	}
	if tcpErr != nil || udpErr != nil {
		return nil, false, fmt.Errorf("sysctl pcblist_n failed: tcp=%v udp=%v", tcpErr, udpErr)
	}

	// Best-effort process name enrichment from KERN_PROC_ALL.
	if procs, _, err := h.Processes(DefaultMaxProcesses); err == nil && len(procs) > 0 {
		byPID := make(map[int32]string, len(procs))
		for _, p := range procs {
			byPID[p.PID] = p.Comm
		}
		for i := range out {
			if out[i].PID > 0 {
				if name, ok := byPID[out[i].PID]; ok {
					out[i].ProcessName = name
				}
			}
		}
	}

	return out, truncated, nil
}
