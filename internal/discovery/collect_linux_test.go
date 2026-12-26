//go:build linux

package discovery

import (
	"context"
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
