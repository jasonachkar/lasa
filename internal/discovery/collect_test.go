package discovery

import (
	"context"
	"strings"
	"testing"
)

func TestCollectIsPassiveAndRecordsLimitations(t *testing.T) {
	snap, err := Collect(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if snap.CollectedAt.IsZero() {
		t.Fatal("missing collection timestamp")
	}
	joined := strings.Join(snap.Limitations, "\n")
	for _, want := range []string{
		"Passive discovery never authorizes assessment of a neighbor.",
		"Absence from a neighbor table is not evidence that a device left the environment.",
		"Packet capture and active discovery probes are disabled by default.",
	} {
		if !strings.Contains(joined, want) {
			t.Fatalf("missing limitation %q in %s", want, joined)
		}
	}
}

func TestCollectHonorsCanceledContext(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := Collect(ctx); err == nil {
		t.Fatal("canceled discovery continued")
	}
}

func TestBoundSnapshotTruncatesOversizedCollections(t *testing.T) {
	snap := Snapshot{
		Interfaces: make([]Interface, MaxInterfaces+2),
		Neighbors:  make([]Neighbor, MaxNeighbors+2),
		Routes:     make([]Route, MaxRoutes+2),
		Sockets:    make([]Socket, MaxSockets+2),
	}
	boundSnapshot(&snap)
	if !snap.Truncated {
		t.Fatal("oversized snapshot was not truncated")
	}
	if len(snap.Interfaces) != MaxInterfaces || len(snap.Neighbors) != MaxNeighbors || len(snap.Routes) != MaxRoutes || len(snap.Sockets) != MaxSockets {
		t.Fatalf("truncation bounds not applied: ifaces=%d neigh=%d routes=%d socks=%d", len(snap.Interfaces), len(snap.Neighbors), len(snap.Routes), len(snap.Sockets))
	}
}

func TestClassifyInterfaceAndKindNotes(t *testing.T) {
	vpn, bridge := classifyInterface("utun2", "up")
	if !vpn || bridge {
		t.Fatalf("utun classification vpn=%t bridge=%t", vpn, bridge)
	}
	vpn, bridge = classifyInterface("br0", "up")
	if vpn || !bridge {
		t.Fatalf("bridge classification vpn=%t bridge=%t", vpn, bridge)
	}
	vpn, bridge = classifyInterface("vmnet1", "up")
	if vpn || !bridge {
		t.Fatalf("virtualization interface classification vpn=%t bridge=%t", vpn, bridge)
	}
	notes := interfaceKindNotes([]Interface{{Name: "docker0", Bridge: true}, {Name: "wg0", VPN: true}})
	if len(notes) == 0 {
		t.Fatal("expected interface kind notes")
	}
}

func TestBoundsExposeClippedNativeTables(t *testing.T) {
	s := Snapshot{Neighbors: make([]Neighbor, MaxNeighbors), Interfaces: []Interface{{Addresses: make([]string, 33)}}}
	boundSnapshot(&s)
	if !s.Truncated || len(s.Interfaces[0].Addresses) != 32 {
		t.Error("hidden truncation")
	}
}
