package darwin

import (
	"context"
	"os"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/jasonachkar/lasa/internal/domain"
	platform "github.com/jasonachkar/lasa/internal/platform/darwin"
)

type countingReader struct {
	*platform.MemoryHost
	processes, sockets, sys, mounts, stats, reads, plists, dirs, fv atomic.Int32
}

func (c *countingReader) Processes(n int) ([]platform.ProcessEntry, bool, error) {
	c.processes.Add(1)
	return c.MemoryHost.Processes(n)
}
func (c *countingReader) ListSockets(n int) ([]platform.SocketEntry, bool, error) {
	c.sockets.Add(1)
	return c.MemoryHost.ListSockets(n)
}
func (c *countingReader) Sysctl() (platform.SysctlInfo, error) {
	c.sys.Add(1)
	return c.MemoryHost.Sysctl()
}
func (c *countingReader) Mounts() ([]platform.MountInfo, error) {
	c.mounts.Add(1)
	return c.MemoryHost.Mounts()
}
func (c *countingReader) ReadFile(p string, maxBytes int64) ([]byte, error) {
	c.reads.Add(1)
	return c.MemoryHost.ReadFile(p, maxBytes)
}
func (c *countingReader) ReadPlist(p string) (map[string]any, error) {
	c.plists.Add(1)
	return c.MemoryHost.ReadPlist(p)
}
func (c *countingReader) ReadDir(p string, maxEntries int) ([]string, bool, error) {
	c.dirs.Add(1)
	return c.MemoryHost.ReadDir(p, maxEntries)
}
func (c *countingReader) FileVaultStatus() (platform.FileVaultInfo, error) {
	c.fv.Add(1)
	return c.MemoryHost.FileVaultStatus()
}
func (c *countingReader) Stat(path string) (platform.FileStat, error) {
	c.stats.Add(1)
	if path == "/Applications/Docker.app" {
		return platform.FileStat{}, os.ErrPermission
	}
	return c.MemoryHost.Stat(path)
}
func TestReadSetExpiresAfterOneScan(t *testing.T) {
	h := &countingReader{MemoryHost: platform.NewMemoryHost()}
	h.Files["/etc/hosts"] = []byte("127.0.0.1 localhost\n")
	h.Dirs["/Applications"] = []string{"Safari.app"}
	h.FileVaultData = &platform.FileVaultInfo{Enabled: true, State: "encrypted", DataVolumesChecked: 1}
	for round := int32(1); round <= 2; round++ {
		r := ForScan(h)
		ni, ok := r.(platform.NativeInspector)
		if !ok {
			t.Fatal("expected readSet to implement NativeInspector")
		}
		var wg sync.WaitGroup
		for range 8 {
			wg.Go(func() {
				_, _, _ = r.ListSockets(MaxSockets)
				_, _, _ = r.Processes(MaxProcesses)
				_, _ = r.Sysctl()
				_, _ = r.Mounts()
				_, _ = r.Stat("/etc/hosts")
				_, _ = r.ReadFile("/etc/hosts", 4096)
				_, _ = r.ReadPlist("/etc/missing.plist")
				_, _, _ = r.ReadDir("/Applications", 128)
				_, _ = ni.FileVaultStatus()
			})
		}
		wg.Wait()
		if h.processes.Load() != round || h.sockets.Load() != round || h.sys.Load() != round || h.mounts.Load() != round || h.fv.Load() != round {
			t.Fatalf("round %d: expected single capture per scan: proc=%d sock=%d sys=%d mnt=%d fv=%d",
				round, h.processes.Load(), h.sockets.Load(), h.sys.Load(), h.mounts.Load(), h.fv.Load())
		}
	}
}

func TestUnobservableContainerRuntimeDoesNotEstablishAbsence(t *testing.T) {
	h := &countingReader{MemoryHost: platform.NewMemoryHost()}
	b := CertsLogsMDMSoftwareCollector{Host: h, HostID: "test"}.Collect(context.Background())
	got := map[string]domain.State{}
	for _, o := range b.Observations {
		got[o.Key] = o.State
	}
	for _, k := range []string{"macos.workloads.container.present", "macos.workloads.container.tcp_exposed", "macos.workloads.container.socket_perm_issues"} {
		if got[k] != domain.Unknown {
			t.Errorf("%s returned %s on denied inventory", k, got[k])
		}
	}
}
