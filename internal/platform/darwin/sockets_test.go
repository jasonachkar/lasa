package darwin

import (
	"encoding/binary"
	"net"
	"testing"
)

func buildTestPCBStream(entries []struct {
	vflag  byte
	laddr  net.IP
	faddr  net.IP
	lport  uint16
	fport  uint16
	pid    uint32
	tstate uint32
	isTCP  bool
}) []byte {
	var buf []byte
	hdr := make([]byte, 24)
	binary.LittleEndian.PutUint32(hdr[0:4], 24)
	binary.LittleEndian.PutUint32(hdr[4:8], uint32(len(entries)))
	buf = append(buf, hdr...)

	for _, e := range entries {
		inpcb := make([]byte, 104)
		binary.LittleEndian.PutUint32(inpcb[0:4], 104)
		binary.LittleEndian.PutUint32(inpcb[4:8], xsoInPCB)
		binary.BigEndian.PutUint16(inpcb[16:18], e.fport)
		binary.BigEndian.PutUint16(inpcb[18:20], e.lport)
		inpcb[44] = e.vflag
		if e.vflag&inpIPv6 != 0 && e.vflag&inpIPv4 == 0 {
			copy(inpcb[48:64], e.faddr.To16())
			copy(inpcb[64:80], e.laddr.To16())
		} else {
			copy(inpcb[60:64], e.faddr.To4())
			copy(inpcb[76:80], e.laddr.To4())
		}
		buf = append(buf, inpcb...)

		so := make([]byte, 104)
		binary.LittleEndian.PutUint32(so[0:4], 104)
		binary.LittleEndian.PutUint32(so[4:8], xsoSocket)
		binary.LittleEndian.PutUint32(so[68:72], e.pid)
		buf = append(buf, so...)

		if e.isTCP {
			// Use 204-byte unaligned length + 4-byte padding to test roundup64!
			tcp := make([]byte, 208)
			binary.LittleEndian.PutUint32(tcp[0:4], 204)
			binary.LittleEndian.PutUint32(tcp[4:8], xsoTCPCB)
			binary.LittleEndian.PutUint32(tcp[36:40], e.tstate)
			buf = append(buf, tcp...)
		}
	}

	trailer := make([]byte, 24)
	binary.LittleEndian.PutUint32(trailer[0:4], 24)
	buf = append(buf, trailer...)
	return buf
}

func TestParsePCBListN(t *testing.T) {
	raw := buildTestPCBStream([]struct {
		vflag  byte
		laddr  net.IP
		faddr  net.IP
		lport  uint16
		fport  uint16
		pid    uint32
		tstate uint32
		isTCP  bool
	}{
		{vflag: inpIPv4, laddr: net.IPv4(127, 0, 0, 1), faddr: net.IPv4zero, lport: 8080, fport: 0, pid: 1234, tstate: 1, isTCP: true},
		{vflag: inpIPv6, laddr: net.IPv6unspecified, faddr: net.IPv6unspecified, lport: 443, fport: 0, pid: 5678, tstate: 4, isTCP: true},
	})

	socks, trunc := ParsePCBListN(raw, "tcp", 16)
	if trunc {
		t.Fatal("did not expect truncation")
	}
	if len(socks) != 2 {
		t.Fatalf("expected 2 sockets, got %d: %+v", len(socks), socks)
	}
	if socks[0].Proto != "tcp" || socks[0].LocalAddr != "127.0.0.1" || socks[0].LocalPort != 8080 || socks[0].State != "LISTEN" || socks[0].PID != 1234 {
		t.Fatalf("unexpected socket 0: %+v", socks[0])
	}
	if socks[1].Proto != "tcp6" || socks[1].LocalAddr != "::" || socks[1].LocalPort != 443 || socks[1].State != "ESTABLISHED" || socks[1].PID != 5678 {
		t.Fatalf("unexpected socket 1: %+v", socks[1])
	}

	// Truncation boundary.
	socksTrunc, trunc := ParsePCBListN(raw, "tcp", 1)
	if !trunc || len(socksTrunc) != 1 {
		t.Fatalf("expected truncated 1 socket, got len=%d trunc=%v", len(socksTrunc), trunc)
	}

	// Malformed/short inputs never panic.
	for _, bad := range [][]byte{nil, {}, {1, 2, 3}, make([]byte, 24)} {
		if got, _ := ParsePCBListN(bad, "tcp", 10); len(got) != 0 {
			t.Fatalf("expected 0 sockets for malformed input, got %d", len(got))
		}
	}

	// IsLoopbackAddr checks.
	if !IsLoopbackAddr("127.0.0.1") || !IsLoopbackAddr("::1") || !IsLoopbackAddr("localhost") ||
		IsLoopbackAddr("0.0.0.0") || IsLoopbackAddr("::") || IsLoopbackAddr("") || IsLoopbackAddr("not-an-ip") {
		t.Fatal("IsLoopbackAddr returned unexpected results")
	}
}

func TestParsePCBListNEdges(t *testing.T) {
	// UDP LISTEN (remote port 0) and ESTABLISHED (remote port != 0), plus PID > MaxInt32.
	udpRaw := buildTestPCBStream([]struct {
		vflag  byte
		laddr  net.IP
		faddr  net.IP
		lport  uint16
		fport  uint16
		pid    uint32
		tstate uint32
		isTCP  bool
	}{
		{vflag: inpIPv4, laddr: net.IPv4(0, 0, 0, 0), faddr: net.IPv4zero, lport: 5353, fport: 0, pid: 0x80000001},
		{vflag: inpIPv6, laddr: net.IPv6loopback, faddr: net.IPv6loopback, lport: 50000, fport: 53, pid: 42},
	})
	udpSocks, trunc := ParsePCBListN(udpRaw, "udp", 10)
	if trunc || len(udpSocks) != 2 {
		t.Fatalf("expected 2 non-truncated UDP sockets, got len=%d trunc=%v", len(udpSocks), trunc)
	}
	if udpSocks[0].State != "LISTEN" || udpSocks[0].PID != 0 {
		t.Errorf("unexpected UDP socket 0: %+v", udpSocks[0])
	}
	if udpSocks[1].Proto != "udp6" || udpSocks[1].State != "ESTABLISHED" || udpSocks[1].PID != 42 {
		t.Errorf("unexpected UDP socket 1: %+v", udpSocks[1])
	}

	// Missing trailer must report truncated=true.
	noTrailer := udpRaw[:len(udpRaw)-24]
	if socks, trunc := ParsePCBListN(noTrailer, "udp", 10); !trunc || len(socks) != 2 {
		t.Errorf("missing trailer: got len=%d trunc=%v, want len=2 trunc=true", len(socks), trunc)
	}

	// Truncated inpcb record (< minInPCBLen) must report truncated=true.
	var truncInPCB []byte
	hdr := make([]byte, 24)
	binary.LittleEndian.PutUint32(hdr[0:4], 24)
	truncInPCB = append(truncInPCB, hdr...)
	shortRec := make([]byte, 16)
	binary.LittleEndian.PutUint32(shortRec[0:4], 16)
	binary.LittleEndian.PutUint32(shortRec[4:8], xsoInPCB)
	truncInPCB = append(truncInPCB, shortRec...)
	truncInPCB = append(truncInPCB, hdr...)
	if _, trunc := ParsePCBListN(truncInPCB, "tcp", 10); !trunc {
		t.Error("expected truncated=true for short inpcb record")
	}

	// TCP inpcb without xsoTCPCB must report truncated=true.
	tcpNoState := buildTestPCBStream([]struct {
		vflag  byte
		laddr  net.IP
		faddr  net.IP
		lport  uint16
		fport  uint16
		pid    uint32
		tstate uint32
		isTCP  bool
	}{
		{vflag: inpIPv4, laddr: net.IPv4(127, 0, 0, 1), faddr: net.IPv4zero, lport: 9000, fport: 0, pid: 7, isTCP: false},
	})
	if _, trunc := ParsePCBListN(tcpNoState, "tcp", 10); !trunc {
		t.Error("expected truncated=true for TCP entry missing xsoTCPCB")
	}

	// High-bit xigLen and recLen must not wrap negative or panic.
	badXig := make([]byte, 32)
	binary.LittleEndian.PutUint32(badXig[0:4], 0xffffffff)
	if socks, trunc := ParsePCBListN(badXig, "tcp", 10); !trunc || len(socks) != 0 {
		t.Errorf("bad xigLen: got len=%d trunc=%v, want 0, true", len(socks), trunc)
	}

	badRec := make([]byte, 40)
	binary.LittleEndian.PutUint32(badRec[0:4], 24)
	binary.LittleEndian.PutUint32(badRec[24:28], 0xffffffff)
	binary.LittleEndian.PutUint32(badRec[28:32], xsoInPCB)
	if socks, trunc := ParsePCBListN(badRec, "tcp", 10); !trunc || len(socks) != 0 {
		t.Errorf("bad recLen: got len=%d trunc=%v, want 0, true", len(socks), trunc)
	}

	// All darwinTCPStateName mappings.
	wantStates := map[uint32]string{
		0:  "CLOSED",
		1:  "LISTEN",
		2:  "SYN_SENT",
		3:  "SYN_RECV",
		4:  "ESTABLISHED",
		5:  "CLOSE_WAIT",
		6:  "FIN_WAIT_1",
		7:  "CLOSING",
		8:  "LAST_ACK",
		9:  "FIN_WAIT_2",
		10: "TIME_WAIT",
		99: "UNKNOWN",
	}
	for code, want := range wantStates {
		if got := darwinTCPStateName(code); got != want {
			t.Errorf("darwinTCPStateName(%d) = %q, want %q", code, got, want)
		}
	}
}

func FuzzParsePCBListN(f *testing.F) {
	tcpValid := buildTestPCBStream([]struct {
		vflag  byte
		laddr  net.IP
		faddr  net.IP
		lport  uint16
		fport  uint16
		pid    uint32
		tstate uint32
		isTCP  bool
	}{
		{vflag: inpIPv4, laddr: net.IPv4(127, 0, 0, 1), faddr: net.IPv4zero, lport: 8080, fport: 0, pid: 100, tstate: 1, isTCP: true},
	})
	udpValid := buildTestPCBStream([]struct {
		vflag  byte
		laddr  net.IP
		faddr  net.IP
		lport  uint16
		fport  uint16
		pid    uint32
		tstate uint32
		isTCP  bool
	}{
		{vflag: inpIPv6, laddr: net.IPv6unspecified, faddr: net.IPv6unspecified, lport: 53, fport: 0, pid: 200, isTCP: false},
	})
	f.Add(tcpValid, "tcp")
	f.Add(udpValid, "udp")
	f.Add(tcpValid[:len(tcpValid)-12], "tcp")
	f.Add([]byte{}, "tcp")

	f.Fuzz(func(t *testing.T, data []byte, proto string) {
		_, _ = ParsePCBListN(data, proto, 16)
	})
}
