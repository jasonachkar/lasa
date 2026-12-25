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
	processes, sockets, sys atomic.Int32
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
func (c *countingReader) Stat(path string) (platform.FileStat, error) {
	if path == "/Applications/Docker.app" {
		return platform.FileStat{}, os.ErrPermission
	}
	return c.MemoryHost.Stat(path)
}
func TestReadSetExpiresAfterOneScan(t *testing.T) {
	h := &countingReader{MemoryHost: platform.NewMemoryHost()}
	for round := int32(1); round <= 2; round++ {
		r := ForScan(h)
		var wg sync.WaitGroup
		for range 8 {
			wg.Go(func() {
				_, _, _ = r.ListSockets(MaxSockets)
				_, _, _ = r.Processes(MaxProcesses)
				_, _ = r.Sysctl()
			})
		}
		wg.Wait()
		if h.processes.Load() != round || h.sockets.Load() != round || h.sys.Load() != round {
			t.Fatal("capture once per scan, including failed enumerations")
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
