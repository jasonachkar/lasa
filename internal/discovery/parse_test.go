package discovery

import "testing"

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
