package darwin

import (
	"encoding/binary"
	"math"
	"net"
	"strings"
)

const (
	// XNU pcblist_n record kind constants (from <sys/socketvar.h>).
	xsoSocket = 0x01
	xsoInPCB  = 0x10
	xsoTCPCB  = 0x20

	// XNU inpcb IP version flags (from <netinet/in_pcb.h>).
	inpIPv4 = 0x01
	inpIPv6 = 0x02

	// Minimum struct sizes verified against XNU arm64/x86_64 pcblist_n wire layout.
	minInPCBLen  = 80
	minSocketLen = 72
	minTCPCBLen  = 40
)

func roundup64(n int) int {
	return (n + 7) &^ 7
}

// ParsePCBListN parses a raw XNU sysctl buffer from net.inet.tcp.pcblist_n or
// net.inet.udp.pcblist_n into bounded SocketEntry records without CGO or
// subprocess execution. The second result denotes incomplete enumeration,
// including an invalid frame or a missing trailer. Never use a partial table
// to prove the absence of a listener.
func ParsePCBListN(raw []byte, proto string, maxEntries int) ([]SocketEntry, bool) {
	if len(raw) < 24 {
		return nil, true
	}
	if maxEntries <= 0 {
		maxEntries = DefaultMaxSockets
	}
	xigLenU := binary.LittleEndian.Uint32(raw[0:4])
	if xigLenU < 24 || uint64(xigLenU) > uint64(len(raw)) {
		return nil, true
	}
	off := roundup64(int(xigLenU))
	isTCP := strings.HasPrefix(strings.ToLower(proto), "tcp")

	var (
		out       []SocketEntry
		truncated bool

		havePCB  bool
		curEntry SocketEntry
		curVFlag byte
	)

	flush := func() {
		if !havePCB {
			return
		}
		havePCB = false
		if len(out) >= maxEntries {
			truncated = true
			return
		}
		if curEntry.Proto == "" {
			if curVFlag&inpIPv6 != 0 && curVFlag&inpIPv4 == 0 {
				curEntry.Proto = strings.ToLower(proto) + "6"
			} else {
				curEntry.Proto = strings.ToLower(proto)
			}
		}
		if isTCP && (curEntry.State == "" || curEntry.State == "UNKNOWN") {
			truncated = true
		}
		if !isTCP && curEntry.State == "" {
			if curEntry.RemotePort == 0 {
				curEntry.State = "LISTEN"
			} else {
				curEntry.State = "ESTABLISHED"
			}
		}
		out = append(out, curEntry)
	}

	for off+8 <= len(raw) {
		recLenU := binary.LittleEndian.Uint32(raw[off : off+4])
		recKind := binary.LittleEndian.Uint32(raw[off+4 : off+8])
		// Trailing xinpgen header has length 24 at the end of the buffer.
		if recLenU == 24 && off+24 == len(raw) {
			flush()
			return out, truncated
		}
		if recLenU < 8 || int64(recLenU) > int64(len(raw))-int64(off) {
			break
		}
		recLen := int(recLenU)
		rec := raw[off : off+recLen]

		switch recKind {
		case xsoInPCB:
			flush()
			if recLen < minInPCBLen {
				truncated = true
			} else {
				fport := binary.BigEndian.Uint16(rec[16:18])
				lport := binary.BigEndian.Uint16(rec[18:20])
				vflag := rec[44]
				faddr, laddr := decodePCBAddrs(rec[48:64], rec[64:80], vflag)
				pName := strings.ToLower(proto)
				if vflag&inpIPv6 != 0 && vflag&inpIPv4 == 0 {
					pName += "6"
				}
				curVFlag = vflag
				curEntry = SocketEntry{
					Proto:      pName,
					LocalAddr:  laddr,
					LocalPort:  lport,
					RemoteAddr: faddr,
					RemotePort: fport,
				}
				havePCB = true
			}
		case xsoSocket:
			if havePCB && recLen >= minSocketLen {
				pidU := binary.LittleEndian.Uint32(rec[68:72])
				if pidU <= math.MaxInt32 {
					curEntry.PID = int32(pidU)
				}
			}
		case xsoTCPCB:
			if havePCB && isTCP && recLen >= minTCPCBLen {
				tState := binary.LittleEndian.Uint32(rec[36:40])
				curEntry.State = darwinTCPStateName(tState)
			}
		}

		next := off + roundup64(recLen)
		if next <= off {
			break
		}
		off = next
	}
	flush()
	return out, true
}

func decodePCBAddrs(fRaw, lRaw []byte, vflag byte) (remoteAddr, localAddr string) {
	if vflag&inpIPv6 != 0 && vflag&inpIPv4 == 0 {
		return net.IP(fRaw).String(), net.IP(lRaw).String()
	}
	if vflag&inpIPv4 != 0 {
		return net.IP(fRaw[12:16]).String(), net.IP(lRaw[12:16]).String()
	}
	return net.IP(fRaw).String(), net.IP(lRaw).String()
}

func darwinTCPStateName(state uint32) string {
	switch state {
	case 0:
		return "CLOSED"
	case 1:
		return "LISTEN"
	case 2:
		return "SYN_SENT"
	case 3:
		return "SYN_RECV"
	case 4:
		return "ESTABLISHED"
	case 5:
		return "CLOSE_WAIT"
	case 6:
		return "FIN_WAIT_1"
	case 7:
		return "CLOSING"
	case 8:
		return "LAST_ACK"
	case 9:
		return "FIN_WAIT_2"
	case 10:
		return "TIME_WAIT"
	default:
		return "UNKNOWN"
	}
}

// IsLoopbackAddr reports whether addr represents a loopback IP address.
func IsLoopbackAddr(addr string) bool {
	s := strings.TrimSpace(addr)
	if s == "" {
		return false
	}
	if ip := net.ParseIP(s); ip != nil {
		return ip.IsLoopback()
	}
	return s == "localhost"
}
