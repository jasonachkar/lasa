package discovery

import (
	"testing"
)

func TestParseLinuxNetworkParserEdgeCases(t *testing.T) {
	// ParseLinuxProcSockets: empty, missing header, blank trailing line, IPv6, UDP, other TCP state, bad rows.
	if _, err := ParseLinuxProcSockets(nil, "tcp", false); err == nil {
		t.Fatal("expected error for empty socket table")
	}
	if _, err := ParseLinuxProcSockets([]byte("not_a_header\n"), "tcp", false); err == nil {
		t.Fatal("expected error for missing header")
	}
	if _, err := ParseLinuxProcSockets([]byte("sl local_address rem_address st\n0: bad\n"), "tcp", false); err == nil {
		t.Fatal("expected error for short socket row")
	}
	if _, err := ParseLinuxProcSockets([]byte("sl local_address rem_address st\n0: ZZ000000:0050 00000000:0000 0A\n"), "tcp", false); err == nil {
		t.Fatal("expected error for bad socket hex address")
	}
	if _, err := ParseLinuxProcSockets([]byte("sl local_address rem_address st\n0: 0100007F:ZZZZ 00000000:0000 0A\n"), "tcp", false); err == nil {
		t.Fatal("expected error for bad socket port")
	}
	if _, err := ParseLinuxProcSockets([]byte("sl local_address rem_address st\n0: 0100007F:0050 00000000:0000 ZZ\n"), "tcp", false); err == nil {
		t.Fatal("expected error for bad socket state")
	}
	if _, err := ParseLinuxProcSockets([]byte("sl local_address rem_address st\n0: badendpoint 00000000:0000 0A\n"), "tcp", false); err == nil {
		t.Fatal("expected error for missing colon in endpoint")
	}

	raw := []byte("  sl  local_address rem_address st\n" +
		"   0: 00000000000000000000000000000000:0050 00000000000000000000000000000000:0000 06\n" +
		"\n")
	socks, err := ParseLinuxProcSockets(raw, "tcp6", true)
	if err != nil || len(socks) != 1 || socks[0].State != "STATE_06" || socks[0].Local != "[::]:80" {
		t.Fatalf("unexpected ipv6 socket parse result: socks=%+v err=%v", socks, err)
	}
	udpSocks, err := ParseLinuxProcSockets([]byte("sl local_address rem_address st\n0: 0100007F:0035 00000000:0000 07\n"), "udp", false)
	if err != nil || len(udpSocks) != 1 || udpSocks[0].State != "UNCONN" {
		t.Fatalf("unexpected udp socket parse result: socks=%+v err=%v", udpSocks, err)
	}

	// ParseLinuxRoute & ParseLinuxIPv6Route malformed fields.
	if _, err := ParseLinuxRoute([]byte("Iface Dest GW\neth0 bad 00000000\n")); err == nil {
		t.Fatal("expected error for bad IPv4 route dest")
	}
	if _, err := ParseLinuxRoute([]byte("Iface Dest GW\neth0 00000000 ZZZZZZZZ\n")); err == nil {
		t.Fatal("expected error for bad IPv4 route gw")
	}
	if routes, err := ParseLinuxRoute([]byte("Iface Dest GW\nshort\n")); err != nil || len(routes) != 0 {
		t.Fatalf("expected short route row skipped, got %+v err=%v", routes, err)
	}
	if _, err := ParseLinuxIPv6Route([]byte("bad 00 00 00 00000000000000000000000000000000 0 0 0 0 eth0\n")); err == nil {
		t.Fatal("expected error for bad IPv6 route dest")
	}
	if _, err := ParseLinuxIPv6Route([]byte("00000000000000000000000000000000 00 00 00 ZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZ 0 0 0 0 eth0\n")); err == nil {
		t.Fatal("expected error for bad IPv6 route gw")
	}
	if routes, err := ParseLinuxIPv6Route([]byte("short row\n")); err != nil || len(routes) != 0 {
		t.Fatalf("expected short ipv6 route row skipped, got %+v err=%v", routes, err)
	}
}

func FuzzLinuxNetworkParsers(f *testing.F) {
	f.Add([]byte("IP address HW type Flags HW address Mask Device\n192.0.2.1 0x1 0x2 aa:bb:cc:dd:ee:ff * eth0\n"))
	f.Add([]byte("sl local_address rem_address st\n0: 0100007F:0050 00000000:0000 0A\n"))
	f.Fuzz(func(_ *testing.T, data []byte) {
		if len(data) > 65536 {
			return
		}
		_, _ = ParseLinuxARP(data)
		_, _ = ParseLinuxRoute(data)
		_, _ = ParseLinuxIPv6Route(data)
		_, _ = ParseLinuxProcSockets(data, "tcp", false)
		_, _ = ParseLinuxProcSockets(data, "tcp6", true)
	})
}
