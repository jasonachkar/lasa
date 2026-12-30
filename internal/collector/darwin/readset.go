package darwin

import (
	"sync"

	platform "github.com/jasonachkar/lasa/internal/platform/darwin"
)

const maxCachedFileBytes int64 = 1 << 20 // 1 MiB cap per cached file

// ForScan shares one bounded, thread-safe, read-only inventory & metadata cache
// between the collectors for a single scan. Never put a readSet on a long-lived
// engine or daemon.
func ForScan(host platform.HostReader) platform.HostReader {
	rs := &readSet{
		HostReader: host,
		sysctl:     sync.OnceValues(host.Sysctl),
		mounts:     sync.OnceValues(host.Mounts),
		processes:  onceInventory(host.Processes, MaxProcesses),
		sockets:    onceInventory(host.ListSockets, MaxSockets),
		stats:      make(map[string]cachedResult[platform.FileStat]),
		files:      make(map[string]cachedFile),
		plists:     make(map[string]cachedResult[map[string]any]),
		dirs:       make(map[string]cachedDir),
		macho:      make(map[string]cachedResult[platform.MachOSecurityInfo]),
		prefs:      make(map[string]cachedPref),
	}
	if ni, ok := host.(platform.NativeInspector); ok {
		rs.native = ni
		rs.sip = sync.OnceValues(ni.SIPStatus)
		rs.bootSec = sync.OnceValues(ni.BootSecurity)
		rs.fileVault = sync.OnceValues(ni.FileVaultStatus)
		rs.pf = sync.OnceValues(ni.PFStatus)
		rs.trustStore = sync.OnceValues(ni.TrustStoreAudit)
		rs.gkDB = sync.OnceValues(ni.InspectGatekeeperDB)
		rs.authDB = sync.OnceValues(ni.InspectAuthDB)
		rs.tccDB = sync.OnceValues(ni.InspectTCCDB)
	}
	return rs
}

type cachedResult[T any] struct {
	val T
	err error
}

type cachedFile struct {
	data []byte
	err  error
}

type cachedDir struct {
	entries   []string
	truncated bool
	err       error
}

type cachedPref struct {
	val   string
	found bool
	err   error
}

type readSet struct {
	platform.HostReader
	sysctl    func() (platform.SysctlInfo, error)
	mounts    func() ([]platform.MountInfo, error)
	processes func(int) ([]platform.ProcessEntry, bool, error)
	sockets   func(int) ([]platform.SocketEntry, bool, error)

	mu     sync.RWMutex
	stats  map[string]cachedResult[platform.FileStat]
	files  map[string]cachedFile
	plists map[string]cachedResult[map[string]any]
	dirs   map[string]cachedDir
	macho  map[string]cachedResult[platform.MachOSecurityInfo]
	prefs  map[string]cachedPref

	native     platform.NativeInspector
	sip        func() (platform.SIPInfo, error)
	bootSec    func() (platform.BootSecurityInfo, error)
	fileVault  func() (platform.FileVaultInfo, error)
	pf         func() (platform.PFInfo, error)
	trustStore func() (platform.TrustStoreInfo, error)
	gkDB       func() (platform.GatekeeperDBInfo, error)
	authDB     func() (platform.AuthDBInfo, error)
	tccDB      func() (platform.TCCAuditInfo, error)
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
func (r *readSet) Mounts() ([]platform.MountInfo, error)                   { return r.mounts() }
func (r *readSet) ListSockets(n int) ([]platform.SocketEntry, bool, error) { return r.sockets(n) }
func (r *readSet) Processes(n int) ([]platform.ProcessEntry, bool, error)  { return r.processes(n) }

func (r *readSet) Stat(p string) (platform.FileStat, error) {
	r.mu.RLock()
	if c, ok := r.stats[p]; ok {
		r.mu.RUnlock()
		return c.val, c.err
	}
	r.mu.RUnlock()
	val, err := r.HostReader.Stat(p)
	r.mu.Lock()
	r.stats[p] = cachedResult[platform.FileStat]{val: val, err: err}
	r.mu.Unlock()
	return val, err
}

func (r *readSet) ReadFile(p string, maxBytes int64) ([]byte, error) {
	if maxBytes > maxCachedFileBytes {
		return r.HostReader.ReadFile(p, maxBytes)
	}
	r.mu.RLock()
	if c, ok := r.files[p]; ok {
		r.mu.RUnlock()
		if c.err != nil {
			return nil, c.err
		}
		out := make([]byte, len(c.data))
		copy(out, c.data)
		return out, nil
	}
	r.mu.RUnlock()
	data, err := r.HostReader.ReadFile(p, maxBytes)
	if err == nil && int64(len(data)) <= maxCachedFileBytes {
		dup := make([]byte, len(data))
		copy(dup, data)
		r.mu.Lock()
		r.files[p] = cachedFile{data: dup}
		r.mu.Unlock()
	} else if err != nil {
		r.mu.Lock()
		r.files[p] = cachedFile{err: err}
		r.mu.Unlock()
	}
	return data, err
}

func (r *readSet) ReadPlist(p string) (map[string]any, error) {
	r.mu.RLock()
	if c, ok := r.plists[p]; ok {
		r.mu.RUnlock()
		return c.val, c.err
	}
	r.mu.RUnlock()
	val, err := r.HostReader.ReadPlist(p)
	r.mu.Lock()
	r.plists[p] = cachedResult[map[string]any]{val: val, err: err}
	r.mu.Unlock()
	return val, err
}

func (r *readSet) ReadDir(p string, maxEntries int) ([]string, bool, error) {
	r.mu.RLock()
	if c, ok := r.dirs[p]; ok {
		r.mu.RUnlock()
		if c.err != nil {
			return nil, false, c.err
		}
		out := make([]string, len(c.entries))
		copy(out, c.entries)
		return out, c.truncated, nil
	}
	r.mu.RUnlock()
	entries, truncated, err := r.HostReader.ReadDir(p, maxEntries)
	dup := make([]string, len(entries))
	copy(dup, entries)
	r.mu.Lock()
	r.dirs[p] = cachedDir{entries: dup, truncated: truncated, err: err}
	r.mu.Unlock()
	return entries, truncated, err
}

func (r *readSet) InspectMachO(p string) (platform.MachOSecurityInfo, error) {
	r.mu.RLock()
	if c, ok := r.macho[p]; ok {
		r.mu.RUnlock()
		return c.val, c.err
	}
	r.mu.RUnlock()
	val, err := r.HostReader.InspectMachO(p)
	r.mu.Lock()
	r.macho[p] = cachedResult[platform.MachOSecurityInfo]{val: val, err: err}
	r.mu.Unlock()
	return val, err
}

// NativeInspector memoization (returns ErrNativeUnavailable when host has no NativeInspector).
func (r *readSet) SIPStatus() (platform.SIPInfo, error) {
	if r.native == nil {
		return platform.SIPInfo{}, platform.ErrNativeUnavailable
	}
	return r.sip()
}

func (r *readSet) BootSecurity() (platform.BootSecurityInfo, error) {
	if r.native == nil {
		return platform.BootSecurityInfo{}, platform.ErrNativeUnavailable
	}
	return r.bootSec()
}

func (r *readSet) FileVaultStatus() (platform.FileVaultInfo, error) {
	if r.native == nil {
		return platform.FileVaultInfo{}, platform.ErrNativeUnavailable
	}
	return r.fileVault()
}

func (r *readSet) PFStatus() (platform.PFInfo, error) {
	if r.native == nil {
		return platform.PFInfo{}, platform.ErrNativeUnavailable
	}
	return r.pf()
}

func (r *readSet) ListeningSockets(maxEntries int) ([]platform.SocketEntry, bool, error) {
	if r.native == nil {
		return nil, false, platform.ErrNativeUnavailable
	}
	return r.native.ListeningSockets(maxEntries)
}

func (r *readSet) VerifyAppCodeSeal(appPath string) (platform.CodeSealInfo, error) {
	if r.native == nil {
		return platform.CodeSealInfo{}, platform.ErrNativeUnavailable
	}
	return r.native.VerifyAppCodeSeal(appPath)
}

func (r *readSet) TrustStoreAudit() (platform.TrustStoreInfo, error) {
	if r.native == nil {
		return platform.TrustStoreInfo{}, platform.ErrNativeUnavailable
	}
	return r.trustStore()
}

func (r *readSet) InspectGatekeeperDB() (platform.GatekeeperDBInfo, error) {
	if r.native == nil {
		return platform.GatekeeperDBInfo{}, platform.ErrNativeUnavailable
	}
	return r.gkDB()
}

func (r *readSet) InspectAuthDB() (platform.AuthDBInfo, error) {
	if r.native == nil {
		return platform.AuthDBInfo{}, platform.ErrNativeUnavailable
	}
	return r.authDB()
}

func (r *readSet) InspectTCCDB() (platform.TCCAuditInfo, error) {
	if r.native == nil {
		return platform.TCCAuditInfo{}, platform.ErrNativeUnavailable
	}
	return r.tccDB()
}

func (r *readSet) ReadPreference(domain, key string) (string, bool, error) {
	if r.native == nil {
		return "", false, platform.ErrNativeUnavailable
	}
	ck := domain + "\x00" + key
	r.mu.RLock()
	if c, ok := r.prefs[ck]; ok {
		r.mu.RUnlock()
		return c.val, c.found, c.err
	}
	r.mu.RUnlock()
	val, found, err := r.native.ReadPreference(domain, key)
	r.mu.Lock()
	r.prefs[ck] = cachedPref{val: val, found: found, err: err}
	r.mu.Unlock()
	return val, found, err
}
