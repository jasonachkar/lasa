package darwin

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path"
	"sort"
	"strings"
	"time"
)

const (
	// DefaultMaxReadBytes is the default bounded read size for HostReader.ReadFile.
	DefaultMaxReadBytes = 8 << 20 // 8 MiB
	// DefaultMaxDirEntries is the default bounded entry limit for HostReader.ReadDir.
	DefaultMaxDirEntries = 4096
	// DefaultMaxProcesses is the default bounded entry limit for HostReader.Processes.
	DefaultMaxProcesses = 4096
	// DefaultMaxSockets is the default bounded entry limit for HostReader.ListSockets.
	DefaultMaxSockets = 4096
	// DefaultMaxXattrBytes is the default bounded read size for HostReader.ReadXattr.
	DefaultMaxXattrBytes = 64 << 10 // 64 KiB
)

var (
	// ErrPrivacyBlocked is returned when a path or attribute matches the LASA
	// macOS privacy/credential blocklist (Keychain, TCC personal data, ShadowHashData).
	ErrPrivacyBlocked = errors.New("access refused by macOS privacy and credential blocklist")
	// ErrUnsupportedPlatform is returned when native Darwin collection is invoked on a non-macOS host.
	ErrUnsupportedPlatform = errors.New("native Darwin host inspection requires macOS (darwin)")
)

// SysctlInfo holds core macOS kernel and hardware sysctl telemetry.
type SysctlInfo struct {
	OSProductVersion string            `json:"os_product_version"`
	OSVersion        string            `json:"os_version"`
	OSRelease        string            `json:"os_release"`
	Machine          string            `json:"machine"`
	Model            string            `json:"model"`
	ARM64            bool              `json:"arm64"`
	BootTime         time.Time         `json:"boot_time,omitempty"`
	SafeBoot         bool              `json:"safe_boot"`
	SecureLevel      int32             `json:"secure_level"`
	HostID           string            `json:"host_id"`
	CSRConfig        uint32            `json:"csr_config,omitempty"`
	CSRConfigKnown   bool              `json:"csr_config_known,omitempty"`
	BootArgs         string            `json:"boot_args,omitempty"`
	BootArgsKnown    bool              `json:"boot_args_known,omitempty"`
	CoreDump         int32             `json:"core_dump,omitempty"`
	CoreDumpKnown    bool              `json:"core_dump_known,omitempty"`
	SwapEncrypted    bool              `json:"swap_encrypted,omitempty"`
	SwapKnown        bool              `json:"swap_known,omitempty"`
	IntSysctls       map[string]int64  `json:"int_sysctls,omitempty"`
	IntSysctlErrors  map[string]string `json:"int_sysctl_errors,omitempty"`
}

// MountInfo describes a mounted macOS filesystem returned by Getfsstat.
type MountInfo struct {
	MountPoint string `json:"mount_point"`
	Device     string `json:"device"`
	FSType     string `json:"fs_type"`
	Flags      uint32 `json:"flags"`
	ReadOnly   bool   `json:"read_only"`
	NoSUID     bool   `json:"no_suid"`
	NoExec     bool   `json:"no_exec"`
	NoDev      bool   `json:"no_dev"`
	SealedRoot bool   `json:"sealed_root"`
}

// FileStat captures bounded read-only metadata for a macOS filesystem entry.
type FileStat struct {
	Path          string    `json:"path"`
	Device        uint64    `json:"device"`
	Inode         uint64    `json:"inode"`
	Mode          uint32    `json:"mode"`
	UID           uint32    `json:"uid"`
	GID           uint32    `json:"gid"`
	Size          int64     `json:"size"`
	IsDir         bool      `json:"is_dir"`
	IsSymlink     bool      `json:"is_symlink"`
	IsRegular     bool      `json:"is_regular"`
	BSDFlags      uint32    `json:"bsd_flags"`
	MountFlags    uint32    `json:"mount_flags"`
	ModTime       time.Time `json:"mod_time,omitempty"`
	SymlinkTarget string    `json:"symlink_target,omitempty"`
	Xattrs        []string  `json:"xattrs,omitempty"`
	Quarantine    string    `json:"quarantine,omitempty"`
	ACLText       string    `json:"acl_text,omitempty"`
	ACLKnown      bool      `json:"acl_known"`
}

// AppBundleInfo summarizes a macOS .app bundle for security auditing.
type AppBundleInfo struct {
	Path           string             `json:"path"`
	BundleID       string             `json:"bundle_id"`
	Name           string             `json:"name"`
	Version        string             `json:"version"`
	ShortVersion   string             `json:"short_version"`
	ExecutablePath string             `json:"executable_path"`
	InfoPlist      map[string]any     `json:"info_plist,omitempty"`
	MachO          *MachOSecurityInfo `json:"macho,omitempty"`
	RootStat       FileStat           `json:"root_stat"`
	ExecStat       *FileStat          `json:"exec_stat,omitempty"`
}

// LaunchItemInfo summarizes a macOS launchd daemon or agent plist.
type LaunchItemInfo struct {
	Path             string         `json:"path"`
	Scope            string         `json:"scope"`
	Label            string         `json:"label"`
	Program          string         `json:"program,omitempty"`
	ProgramArguments []string       `json:"program_arguments,omitempty"`
	UserName         string         `json:"user_name,omitempty"`
	GroupName        string         `json:"group_name,omitempty"`
	RunAtLoad        bool           `json:"run_at_load"`
	KeepAlive        bool           `json:"keep_alive"`
	Disabled         bool           `json:"disabled"`
	Plist            map[string]any `json:"plist,omitempty"`
	Stat             FileStat       `json:"stat"`
}

// AccountInfo describes a local macOS user account without exposing credential hashes.
type AccountInfo struct {
	Name        string `json:"name"`
	UID         uint32 `json:"uid"`
	GID         uint32 `json:"gid"`
	Home        string `json:"home"`
	Shell       string `json:"shell"`
	RealName    string `json:"real_name,omitempty"`
	UUID        string `json:"uuid,omitempty"`
	Admin       bool   `json:"admin"`
	Hidden      bool   `json:"hidden"`
	System      bool   `json:"system"`
	HasPassword bool   `json:"has_password"`
}

// ProcessEntry captures a running macOS process obtained via KERN_PROC_ALL sysctl.
type ProcessEntry struct {
	PID        int32     `json:"pid"`
	PPID       int32     `json:"ppid"`
	UID        uint32    `json:"uid"`
	GID        uint32    `json:"gid"`
	Comm       string    `json:"comm"`
	Executable string    `json:"executable,omitempty"`
	StartTime  time.Time `json:"start_time,omitempty"`
}

// SocketEntry captures a local macOS network socket summary.
type SocketEntry struct {
	Proto       string `json:"proto"`
	LocalAddr   string `json:"local_addr"`
	LocalPort   uint16 `json:"local_port"`
	RemoteAddr  string `json:"remote_addr,omitempty"`
	RemotePort  uint16 `json:"remote_port,omitempty"`
	State       string `json:"state,omitempty"`
	PID         int32  `json:"pid,omitempty"`
	ProcessName string `json:"process_name,omitempty"`
}

// HomebrewPkg describes a Homebrew formula or cask installation discovered offline.
type HomebrewPkg struct {
	Name        string    `json:"name"`
	Version     string    `json:"version"`
	Cask        bool      `json:"cask"`
	Prefix      string    `json:"prefix"`
	Tap         string    `json:"tap,omitempty"`
	InstalledAt time.Time `json:"installed_at,omitempty"`
}

// ReceiptPkg describes an Apple installer receipt (.plist/.bom) record.
type ReceiptPkg struct {
	PackageID     string    `json:"package_id"`
	Version       string    `json:"version"`
	Volume        string    `json:"volume,omitempty"`
	InstallPrefix string    `json:"install_prefix,omitempty"`
	InstallTime   time.Time `json:"install_time,omitempty"`
	ReceiptPath   string    `json:"receipt_path"`
}

// HostReader defines the narrow, read-only, offline-safe contract used by macOS
// collectors to inspect a live Darwin host or an in-memory fixture host.
type HostReader interface {
	Sysctl() (SysctlInfo, error)
	Mounts() ([]MountInfo, error)
	Stat(p string) (FileStat, error)
	ReadFile(p string, maxBytes int64) ([]byte, error)
	ReadPlist(p string) (map[string]any, error)
	ReadDir(p string, maxEntries int) ([]string, bool, error)
	ReadXattr(p, name string, maxBytes int64) ([]byte, error)
	InspectMachO(p string) (MachOSecurityInfo, error)
	Processes(maxEntries int) ([]ProcessEntry, bool, error)
	ListSockets(maxEntries int) ([]SocketEntry, bool, error)
	HostID() string
}

// IsPrivacyBlockedPath reports whether path p targets Keychain secrets,
// ShadowHashData, TCC-protected personal data (Mail, Messages, Photos, Safari
// history, browser credentials/cookies), or private credential stores.
func IsPrivacyBlockedPath(p string) bool {
	if p == "" {
		return false
	}
	clean := strings.ReplaceAll(p, "\\", "/")
	clean = path.Clean(clean)
	lower := strings.ToLower(clean)
	base := path.Base(lower)

	// Explicit credential / password hash / keychain targets.
	if strings.Contains(lower, "shadowhashdata") {
		return true
	}
	if strings.HasSuffix(base, ".keychain") || strings.HasSuffix(base, ".keychain-db") ||
		strings.Contains(lower, "/keychains/") || strings.HasSuffix(lower, "/keychains") {
		return true
	}

	// TCC-protected personal data directories & files.
	blockedSubpaths := []string{
		"/library/mail",
		"/library/messages",
		"/library/photos",
		"/pictures/photos library",
		"/library/safari/history",
		"/library/safari/bookmarks",
		"/library/safari/cloudtabs",
		"/library/cookies",
		"/library/application support/addressbook",
		"/library/calendars",
		"/library/homekit",
		"/library/suggestions",
	}
	for _, seg := range blockedSubpaths {
		if strings.Contains(lower, seg) {
			return true
		}
	}

	// Browser credential/cookie databases and private keys.
	if strings.HasPrefix(base, "cookies") ||
		strings.HasPrefix(base, "login data") ||
		base == "logins.json" ||
		base == "key4.db" ||
		base == "key3.db" ||
		base == "history.db" ||
		base == "history.db-wal" ||
		base == "history.db-shm" ||
		base == ".netrc" {
		return true
	}
	if strings.Contains(lower, "/.ssh/id_") || strings.Contains(lower, "/.aws/credentials") {
		return true
	}

	return false
}

// IsPrivacyBlockedKey reports whether a plist or xattr key name contains secret
// credential material that LASA refuses to expose.
func IsPrivacyBlockedKey(key string) bool {
	lower := strings.ToLower(strings.TrimSpace(key))
	switch lower {
	case "shadowhashdata", "kerberoskeys", "password", "passwordpolicyoptions":
		return true
	default:
		return strings.Contains(lower, "shadowhash")
	}
}

// SanitizePlistDict removes sensitive credential keys (such as ShadowHashData)
// recursively from a parsed plist dictionary.
func SanitizePlistDict(dict map[string]any) map[string]any {
	if dict == nil {
		return nil
	}
	out := make(map[string]any, len(dict))
	for k, v := range dict {
		if IsPrivacyBlockedKey(k) {
			continue
		}
		if sub, ok := v.(map[string]any); ok {
			out[k] = SanitizePlistDict(sub)
		} else {
			out[k] = v
		}
	}
	return out
}

// HashHostID produces a stable, non-reversible hex host identifier from raw
// platform metadata so hardware serial numbers and raw UUIDs are never leaked.
func HashHostID(parts ...string) string {
	h := sha256.New()
	h.Write([]byte("lasa-darwin-host-v1\x00"))
	for _, p := range parts {
		h.Write([]byte(p))
		h.Write([]byte{0})
	}
	return "darwin-" + hex.EncodeToString(h.Sum(nil))[:32]
}

// MemoryHost is an in-memory HostReader fixture provider enabling deterministic
// cross-OS testing of macOS collectors on Linux, macOS, and Windows.
type MemoryHost struct {
	SysctlData     SysctlInfo
	MountList      []MountInfo
	Files          map[string][]byte
	Stats          map[string]FileStat
	Dirs           map[string][]string
	Xattrs         map[string]map[string][]byte
	MachOInfo      map[string]MachOSecurityInfo
	ProcessList    []ProcessEntry
	HostIDValue    string
	AppBundles     []AppBundleInfo
	LaunchItems    []LaunchItemInfo
	Accounts       []AccountInfo
	Sockets        []SocketEntry
	HomebrewPkgs   []HomebrewPkg
	ReceiptPkgs    []ReceiptPkg
	StatErrors     map[string]error
	SIPData        *SIPInfo
	BootSecData    *BootSecurityInfo
	FileVaultData  *FileVaultInfo
	PFData         *PFInfo
	SocketsSet     bool
	CodeSeals      map[string]CodeSealInfo
	TrustStoreData *TrustStoreInfo
	GatekeeperDB   *GatekeeperDBInfo
	AuthDB         *AuthDBInfo
	TCCDB          *TCCAuditInfo
	Prefs          map[string]map[string]string
}

// NewMemoryHost initializes an empty MemoryHost with allocated maps.
func NewMemoryHost() *MemoryHost {
	return &MemoryHost{
		Files:     make(map[string][]byte),
		Stats:     make(map[string]FileStat),
		Dirs:      make(map[string][]string),
		Xattrs:    make(map[string]map[string][]byte),
		MachOInfo: make(map[string]MachOSecurityInfo),
	}
}

func normalizeFixturePath(p string) string {
	if p == "" {
		return ""
	}
	return path.Clean(strings.ReplaceAll(p, "\\", "/"))
}

// Sysctl returns the fixture SysctlInfo.
func (m *MemoryHost) Sysctl() (SysctlInfo, error) {
	info := m.SysctlData
	if info.HostID == "" {
		info.HostID = m.HostID()
	}
	return info, nil
}

// Mounts returns a copy of the fixture mount list.
func (m *MemoryHost) Mounts() ([]MountInfo, error) {
	out := make([]MountInfo, len(m.MountList))
	copy(out, m.MountList)
	return out, nil
}

// Stat returns the fixture FileStat for p, enforcing the privacy blocklist.
func (m *MemoryHost) Stat(p string) (FileStat, error) {
	if IsPrivacyBlockedPath(p) {
		return FileStat{}, ErrPrivacyBlocked
	}
	key := normalizeFixturePath(p)
	if err, ok := m.StatErrors[key]; ok {
		return FileStat{}, err
	}
	if st, ok := m.Stats[key]; ok {
		if st.Path == "" {
			st.Path = key
		}
		return st, nil
	}
	if raw, ok := m.Files[key]; ok {
		return FileStat{
			Path:      key,
			Mode:      0o100644,
			Size:      int64(len(raw)),
			IsRegular: true,
			ACLKnown:  true,
		}, nil
	}
	if _, ok := m.Dirs[key]; ok {
		return FileStat{
			Path:     key,
			Mode:     0o040755,
			IsDir:    true,
			ACLKnown: true,
		}, nil
	}
	return FileStat{}, os.ErrNotExist
}

// ReadFile returns bounded file bytes from the fixture, enforcing the privacy blocklist.
func (m *MemoryHost) ReadFile(p string, maxBytes int64) ([]byte, error) {
	if IsPrivacyBlockedPath(p) {
		return nil, ErrPrivacyBlocked
	}
	if maxBytes <= 0 {
		maxBytes = DefaultMaxReadBytes
	}
	key := normalizeFixturePath(p)
	raw, ok := m.Files[key]
	if !ok {
		return nil, os.ErrNotExist
	}
	if int64(len(raw)) > maxBytes {
		return nil, fmt.Errorf("file %q exceeds %d-byte read budget", key, maxBytes)
	}
	out := make([]byte, len(raw))
	copy(out, raw)
	return out, nil
}

// ReadPlist reads, parses, and sanitizes a plist dictionary from the fixture.
func (m *MemoryHost) ReadPlist(p string) (map[string]any, error) {
	raw, err := m.ReadFile(p, MaxPlistBytes)
	if err != nil {
		return nil, err
	}
	dict, err := ParsePlistDict(raw)
	if err != nil {
		return nil, err
	}
	return SanitizePlistDict(dict), nil
}

// ReadDir returns bounded directory entries from the fixture.
func (m *MemoryHost) ReadDir(p string, maxEntries int) ([]string, bool, error) {
	if IsPrivacyBlockedPath(p) {
		return nil, false, ErrPrivacyBlocked
	}
	if maxEntries <= 0 {
		maxEntries = DefaultMaxDirEntries
	}
	key := normalizeFixturePath(p)
	entries, ok := m.Dirs[key]
	if !ok {
		return nil, false, os.ErrNotExist
	}
	sorted := make([]string, len(entries))
	copy(sorted, entries)
	sort.Strings(sorted)
	truncated := len(sorted) > maxEntries
	if truncated {
		sorted = sorted[:maxEntries]
	}
	return sorted, truncated, nil
}

// ReadXattr returns a bounded extended attribute value from the fixture.
func (m *MemoryHost) ReadXattr(p, name string, maxBytes int64) ([]byte, error) {
	if IsPrivacyBlockedPath(p) || IsPrivacyBlockedKey(name) {
		return nil, ErrPrivacyBlocked
	}
	if maxBytes <= 0 {
		maxBytes = DefaultMaxXattrBytes
	}
	key := normalizeFixturePath(p)
	attrs, ok := m.Xattrs[key]
	if !ok {
		return nil, os.ErrNotExist
	}
	val, ok := attrs[name]
	if !ok {
		return nil, os.ErrNotExist
	}
	if int64(len(val)) > maxBytes {
		return nil, fmt.Errorf("xattr %q on %q exceeds %d-byte budget", name, key, maxBytes)
	}
	out := make([]byte, len(val))
	copy(out, val)
	return out, nil
}

// InspectMachO returns fixture MachOSecurityInfo or parses raw Mach-O bytes from Files.
func (m *MemoryHost) InspectMachO(p string) (MachOSecurityInfo, error) {
	if IsPrivacyBlockedPath(p) {
		return MachOSecurityInfo{}, ErrPrivacyBlocked
	}
	key := normalizeFixturePath(p)
	if info, ok := m.MachOInfo[key]; ok {
		return info, nil
	}
	raw, ok := m.Files[key]
	if !ok {
		return MachOSecurityInfo{}, os.ErrNotExist
	}
	return InspectMachO(bytes.NewReader(raw), int64(len(raw)))
}

// Processes returns bounded process entries from the fixture.
func (m *MemoryHost) Processes(maxEntries int) ([]ProcessEntry, bool, error) {
	if maxEntries <= 0 {
		maxEntries = DefaultMaxProcesses
	}
	truncated := len(m.ProcessList) > maxEntries
	n := len(m.ProcessList)
	if truncated {
		n = maxEntries
	}
	out := make([]ProcessEntry, n)
	copy(out, m.ProcessList[:n])
	return out, truncated, nil
}

// ListSockets returns bounded socket entries from the fixture.
// When Sockets is nil (unset on an empty MemoryHost fixture), it returns
// ErrUnsupportedPlatform so callers treat unpopulated fixtures as unknown
// rather than falsely claiming zero exposed sockets.
func (m *MemoryHost) ListSockets(maxEntries int) ([]SocketEntry, bool, error) {
	if m.Sockets == nil {
		return nil, false, ErrUnsupportedPlatform
	}
	if maxEntries <= 0 {
		maxEntries = DefaultMaxSockets
	}
	truncated := len(m.Sockets) > maxEntries
	n := len(m.Sockets)
	if truncated {
		n = maxEntries
	}
	out := make([]SocketEntry, n)
	copy(out, m.Sockets[:n])
	return out, truncated, nil
}

// HostID returns a stable hashed host identifier for the fixture host.
func (m *MemoryHost) HostID() string {
	if m.HostIDValue != "" {
		return m.HostIDValue
	}
	return HashHostID(m.SysctlData.Model, m.SysctlData.OSVersion, m.SysctlData.Machine)
}
