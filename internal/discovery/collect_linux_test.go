//go:build linux

package discovery

import (
	"context"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestReadBoundedRejectsSymlinkDirectoryAndOversize(t *testing.T) {
	dir := t.TempDir()
	regular := filepath.Join(dir, "arp")
	if err := os.WriteFile(regular, []byte("IP address\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := readBounded(regular, 1<<20); err != nil {
		t.Fatal(err)
	}
	if _, err := readBounded(regular, 2); err == nil {
		t.Fatal("oversize file accepted")
	}
	if _, err := readBounded(dir, 1<<20); err == nil {
		t.Fatal("directory accepted as discovery input")
	}
	link := filepath.Join(dir, "arp-link")
	if err := os.Symlink(regular, link); err != nil {
		t.Fatal(err)
	}
	if _, err := readBounded(link, 1<<20); err == nil {
		t.Fatal("symlink accepted as discovery input")
	}
	if _, err := readBounded(filepath.Join(dir, "missing"), 1<<20); err == nil {
		t.Fatal("missing file accepted")
	}
}

func TestLinuxCollectReadsLocalProcTablesWithoutProbes(t *testing.T) {
	snap, err := Collect(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(snap.Interfaces) == 0 {
		t.Fatal("expected local interfaces")
	}
	if got := interfaceNameByIndex(snap.Interfaces, snap.Interfaces[0].Index); got != snap.Interfaces[0].Name {
		t.Fatalf("interface index lookup %q", got)
	}
	if interfaceNameByIndex(snap.Interfaces, -1) != "" {
		t.Fatal("unknown interface index resolved")
	}
	merged := mergeNeighbors([]Neighbor{{Address: "10.0.0.1", Interface: "eth0"}}, []Neighbor{
		{Address: "10.0.0.1", Interface: "eth0"},
		{Address: "10.0.0.2", Interface: "eth0"},
	})
	if len(merged) != 2 {
		t.Fatalf("neighbor merge: %+v", merged)
	}
	if !strings.Contains(strings.Join(snap.Limitations, "\n"), "local DNS cache is not read") {
		t.Fatalf("missing DNS limitation: %v", snap.Limitations)
	}
}

func TestDumpLinuxNeighborsHonorsCanceledContext(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := dumpLinuxNeighbors(ctx, nil); err == nil {
		t.Fatal("canceled neighbor dump continued")
	}
}

func TestLinuxInterfaceNameRejectsPathTraversal(t *testing.T) {
	for _, name := range []string{
		"", ".", "..", "../lo", "lo/../eth0", "lo/brif", `lo\eth0`,
		"lo:0", "has space", "tab\tname", "nul\x00name", "sixteencharsxxxx",
	} {
		if safeLinuxInterfaceName(name) {
			t.Errorf("accepted unsafe interface name %q", name)
		}
	}
	for _, name := range []string{"lo", "eth0", "eth0.100", "br-abc123", "veth1a2b", "wlan0"} {
		if !safeLinuxInterfaceName(name) {
			t.Errorf("rejected kernel interface name %q", name)
		}
	}
}

func TestLinuxSysfsLookupIgnoresUnsafeInterfaceNames(t *testing.T) {
	snap := Snapshot{Interfaces: []Interface{
		{Name: "../lo"},
		{Name: "lo/../../class/net/lo"},
		{Name: "lo"},
	}}
	markLinuxSysfsKinds(&snap)
	for _, iface := range snap.Interfaces[:2] {
		if iface.Bridge || iface.VPN {
			t.Fatalf("unsafe interface name %q changed sysfs classification", iface.Name)
		}
	}
	if snap.Interfaces[2].Name != "lo" {
		t.Fatal("valid interface was dropped")
	}
}

func TestLinuxCollectRecordsSysfsHardwareAddresses(t *testing.T) {
	snap, err := Collect(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	for _, iface := range snap.Interfaces {
		if !safeLinuxInterfaceName(iface.Name) {
			continue
		}
		raw, err := os.ReadFile(filepath.Join("/sys/class/net", iface.Name, "address"))
		if err != nil {
			continue
		}
		mac, err := net.ParseMAC(strings.TrimSpace(string(raw)))
		if err != nil || len(mac) != 6 {
			if iface.MAC != "" {
				t.Errorf("%s recorded a hardware address that is not a six-byte MAC", iface.Name)
			}
			continue
		}
		nonzero := false
		for _, b := range mac {
			if b != 0 {
				nonzero = true
				break
			}
		}
		if !nonzero {
			if iface.MAC != "" {
				t.Errorf("%s recorded an all-zero hardware address", iface.Name)
			}
			continue
		}
		if !strings.EqualFold(iface.MAC, mac.String()) {
			t.Errorf("collection omitted or changed the hardware address for %s", iface.Name)
		}
	}
}

func TestLinuxSysfsMarksObservedBridgeAndTunnelAttributes(t *testing.T) {
	ifaces, err := net.Interfaces()
	if err != nil {
		t.Fatal(err)
	}
	snap := Snapshot{}
	wantBridge := map[string]bool{}
	wantVPN := map[string]bool{}
	for _, iface := range ifaces {
		if !safeLinuxInterfaceName(iface.Name) {
			t.Fatalf("kernel interface name %q failed validation", iface.Name)
		}
		snap.Interfaces = append(snap.Interfaces, Interface{Name: iface.Name})
		base := filepath.Join("/sys/class/net", iface.Name)
		if _, err := os.Stat(filepath.Join(base, "bridge")); err == nil {
			wantBridge[iface.Name] = true
		}
		if _, err := os.Stat(filepath.Join(base, "brif")); err == nil {
			wantBridge[iface.Name] = true
		}
		if _, err := os.Stat(filepath.Join(base, "tun_flags")); err == nil {
			wantVPN[iface.Name] = true
		}
	}
	if len(snap.Interfaces) == 0 {
		t.Fatal("expected local interfaces")
	}
	markLinuxSysfsKinds(&snap)
	for _, iface := range snap.Interfaces {
		if iface.Bridge != wantBridge[iface.Name] {
			t.Errorf("%s bridge=%t want %t", iface.Name, iface.Bridge, wantBridge[iface.Name])
		}
		if iface.VPN != wantVPN[iface.Name] {
			t.Errorf("%s vpn=%t want %t", iface.Name, iface.VPN, wantVPN[iface.Name])
		}
	}
}
