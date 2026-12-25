package darwin

import (
	"sync"

	platform "github.com/jasonachkar/lasa/internal/platform/darwin"
)

// ForScan shares one bounded, read-only inventory between the collectors for
// a single scan. Never put a readSet on a long-lived engine or daemon.
func ForScan(host platform.HostReader) platform.HostReader {
	return &readSet{
		HostReader: host,
		sysctl:     sync.OnceValues(host.Sysctl),
		processes:  onceInventory(host.Processes, MaxProcesses),
		sockets:    onceInventory(host.ListSockets, MaxSockets),
	}
}

type readSet struct {
	platform.HostReader
	sysctl    func() (platform.SysctlInfo, error)
	processes func(int) ([]platform.ProcessEntry, bool, error)
	sockets   func(int) ([]platform.SocketEntry, bool, error)
}

func onceInventory[T any](load func(int) ([]T, bool, error), limit int) func(int) ([]T, bool, error) {
	var data []T
	var partial bool
	var err error
	read := sync.OnceFunc(func() { data, partial, err = load(limit) })
	return func(n int) ([]T, bool, error) {
		if n != limit {
			return load(n)
		}
		read()
		return data, partial, err
	}
}

func (r *readSet) Sysctl() (platform.SysctlInfo, error)                    { return r.sysctl() }
func (r *readSet) ListSockets(n int) ([]platform.SocketEntry, bool, error) { return r.sockets(n) }
func (r *readSet) Processes(n int) ([]platform.ProcessEntry, bool, error)  { return r.processes(n) }
