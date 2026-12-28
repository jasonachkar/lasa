package discovery

import (
	"encoding/binary"
	"strings"
	"testing"
)

func windowsIPNetTableFixture(t *testing.T) []byte {
	t.Helper()
	buf := make([]byte, windowsIPNetTableHeader+2*windowsIPNetRowSize)
	binary.LittleEndian.PutUint32(buf[0:4], 2)
	writeWindowsNeighborRow(buf[windowsIPNetTableHeader:], 2, []byte{192, 168, 10, 1}, []byte{0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0x01}, 12)
	writeWindowsNeighborRow(buf[windowsIPNetTableHeader+windowsIPNetRowSize:], 23, netipIPv6("fe80::1"), []byte{0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0x02}, 12)
	return buf
}

func windowsIPForwardTableFixture(t *testing.T) []byte {
	t.Helper()
	buf := make([]byte, windowsIPForwardTableHeader+2*windowsIPForwardRowSize)
	binary.LittleEndian.PutUint32(buf[0:4], 2)
	writeWindowsRouteRow(buf[windowsIPForwardTableHeader:], 2, []byte{0, 0, 0, 0}, 0, []byte{192, 168, 10, 1}, 12)
	writeWindowsRouteRow(buf[windowsIPForwardTableHeader+windowsIPForwardRowSize:], 23, netipIPv6("::"), 0, netipIPv6("fe80::1"), 12)
	return buf
}

func writeWindowsNeighborRow(row []byte, family uint16, addr, mac []byte, ifIndex uint32) {
	binary.LittleEndian.PutUint16(row[0:2], family)
	if family == 23 {
		copy(row[8:], addr)
	} else {
		copy(row[4:], addr)
	}
	binary.LittleEndian.PutUint32(row[28:32], ifIndex)
	copy(row[40:], mac)
	binary.LittleEndian.PutUint32(row[72:76], uint32(len(mac)))
	binary.LittleEndian.PutUint32(row[76:80], 5) // NlnsReachable
}

func writeWindowsRouteRow(row []byte, family uint16, dest []byte, prefix uint8, gw []byte, ifIndex uint32) {
	binary.LittleEndian.PutUint64(row[0:8], 1)
	binary.LittleEndian.PutUint32(row[8:12], ifIndex)
	binary.LittleEndian.PutUint16(row[12:14], family)
	binary.LittleEndian.PutUint16(row[44:46], family)
	if family == 23 {
		copy(row[20:], dest)
		copy(row[52:], gw)
	} else {
		copy(row[16:], dest)
		copy(row[48:], gw)
	}
	row[40] = prefix
}

func netipIPv6(addr string) []byte {
	ip := parseIPv6ForTest(addr)
	return ip
}

func parseIPv6ForTest(addr string) []byte {
	switch addr {
	case "fe80::1":
		return []byte{0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1}
	case "::":
		return make([]byte, 16)
	default:
		return nil
	}
}

func TestParseLinuxARPIgnoresIncompleteAndKeepsCachedNeighbors(t *testing.T) {
	raw := []byte("IP address       HW type     Flags       HW address            Mask     Device\n" +
		"192.168.10.1     0x1         0x2         aa:bb:cc:dd:ee:01     *        eth0\n" +
		"192.168.10.9     0x1         0x0         00:00:00:00:00:00     *        eth0\n")
	got, err := ParseLinuxARP(raw)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 || got[0].Address != "192.168.10.1" || got[0].MAC != "aa:bb:cc:dd:ee:01" {
		t.Fatalf("unexpected ARP parse: %+v", got)
	}
}

func TestParseLinuxRouteReadsDefaultGateway(t *testing.T) {
	raw := []byte("Iface Destination Gateway Flags RefCnt Use Metric Mask MTU Window IRTT\n" +
		"eth0 00000000 0102A8C0 0003 0 0 100 00000000 0 0 0\n")
	got, err := ParseLinuxRoute(raw)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 || got[0].Gateway != "192.168.2.1" {
		t.Fatalf("unexpected route parse: %+v", got)
	}
}

func TestParseLinuxIPv6RouteReadsGateway(t *testing.T) {
	raw := []byte("00000000000000000000000000000000 00 00000000000000000000000000000000 00 fe800000000000000000000000000001 00000000 00000000 00000000 00000001 eth0\n")
	got, err := ParseLinuxIPv6Route(raw)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 || got[0].Gateway != "fe80::1" || got[0].Interface != "eth0" {
		t.Fatalf("unexpected IPv6 route parse: %+v", got)
	}
}

func TestParseWindowsIPNetTable2ReadsIPv4AndIPv6Neighbors(t *testing.T) {
	raw := windowsIPNetTableFixture(t)
	got, err := ParseWindowsIPNetTable2(raw)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 {
		t.Fatalf("neighbor count = %d, want 2: %+v", len(got), got)
	}
	if got[0].Address != "192.168.10.1" || got[0].MAC != "aa:bb:cc:dd:ee:01" || got[0].Family != "ipv4" || got[0].Interface != "12" {
		t.Fatalf("ipv4 neighbor = %+v", got[0])
	}
	if got[1].Address != "fe80::1" || got[1].MAC != "aa:bb:cc:dd:ee:02" || got[1].Family != "ipv6" || got[1].Interface != "12" {
		t.Fatalf("ipv6 neighbor = %+v", got[1])
	}
}

func TestParseWindowsIPForwardTable2ReadsIPv4AndIPv6Routes(t *testing.T) {
	raw := windowsIPForwardTableFixture(t)
	got, err := ParseWindowsIPForwardTable2(raw)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 {
		t.Fatalf("route count = %d, want 2: %+v", len(got), got)
	}
	if got[0].Destination != "0.0.0.0/0" || got[0].Gateway != "192.168.10.1" || got[0].Family != "ipv4" || got[0].Interface != "12" {
		t.Fatalf("ipv4 route = %+v", got[0])
	}
	if got[1].Destination != "::/0" || got[1].Gateway != "fe80::1" || got[1].Family != "ipv6" || got[1].Interface != "12" {
		t.Fatalf("ipv6 route = %+v", got[1])
	}
}

func TestParseWindowsMIBTablesRejectTruncatedBuffers(t *testing.T) {
	if _, err := ParseWindowsIPNetTable2([]byte{1, 0, 0}); err == nil {
		t.Fatal("truncated neighbor table accepted")
	}
	if _, err := ParseWindowsIPForwardTable2([]byte{1, 0, 0, 0}); err == nil {
		t.Fatal("truncated routing table accepted")
	}
}

func TestSummarizeWindowsNetworkProfilesOmitsProfileNames(t *testing.T) {
	got := summarizeWindowsNetworkProfiles([]uint32{0, 1, 1, 2, 9})
	if got != "Windows network profiles observed locally: public=1 private=2 domain=1 other=1. Profile names and wireless identifiers are omitted." {
		t.Fatalf("unexpected profile summary: %s", got)
	}
	if strings.Contains(strings.ToLower(got), "ssid") && !strings.Contains(got, "wireless identifiers are omitted") {
		t.Fatal("profile summary leaked a wireless identifier")
	}
}

func TestParseLinuxProcSocketsKeepsEstablishedAndListen(t *testing.T) {
	raw := []byte("  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n" +
		"   0: 0100007F:0016 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 1 1 0000000000000000 100 0 0 10 0\n" +
		"   1: 0201A8C0:C3C2 0101A8C0:01BB 01 00000000:00000000 00:00000000 00000000     0        0 2 1 0000000000000000 100 0 0 10 0\n")
	got, err := ParseLinuxProcSockets(raw, "tcp", false)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 {
		t.Fatalf("expected listen and established sockets, got %+v", got)
	}
	if got[0].Local != "127.0.0.1:22" || got[0].State != "LISTEN" {
		t.Fatalf("unexpected listen socket: %+v", got[0])
	}
	if got[1].Remote != "192.168.1.1:443" || got[1].State != "ESTABLISHED" {
		t.Fatalf("unexpected established socket: %+v", got[1])
	}
}

func TestParseLinuxARPRejectsMalformedRows(t *testing.T) {
	if _, err := ParseLinuxARP([]byte("IP address HW type Flags HW address Mask Device\nnot-an-ip\n")); err == nil {
		t.Fatal("expected malformed ARP rejection")
	}
}

func TestUnresolvedWindowsNeighborsAreNotDevices(t *testing.T) {
	for _, state := range []uint32{0, 1, 7, 42} {
		raw := windowsIPNetTableFixture(t)
		for _, row := range []int{8, 8 + 88} {
			binary.LittleEndian.PutUint32(raw[row+76:], state)
		}
		if got, _ := ParseWindowsIPNetTable2(raw); len(got) != 0 {
			t.Errorf("state %d produced a device", state)
		}
	}
}
