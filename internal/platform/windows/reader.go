// Package windows defines read-only Windows host inspection interfaces,
// normalized host metadata structures, an in-memory deterministic provider for
// cross-OS testing, safe Windows path helpers, and (on Windows builds) the
// native Win32 API implementation.
//
// All implementations are strictly read-only, offline-first, bounded in memory
// and iteration count, never execute PowerShell/CMD/subprocesses, and refuse
// access to sensitive credential hives (SAM, SECURITY, LSA\Secrets).
package windows

import (
	"errors"
	"fmt"
	"sort"
	"strings"
	"sync"
	"time"
)

// Bounded collection limits shared across native and in-memory providers.
const (
	MaxRegistryValueBytes = 64 * 1024        // 64 KiB cap per registry value
	MaxRegistrySubkeys    = 4096             // max subkeys enumerated per key
	MaxRegistryValues     = 4096             // max values enumerated per key
	MaxServices           = 4096             // max SCM services enumerated
	MaxSockets            = 16384            // max TCP/UDP socket rows enumerated
	MaxProcesses          = 8192             // max processes enumerated
	MaxDirEntries         = 4096             // max directory entries enumerated
	MaxFileReadBytes      = 16 * 1024 * 1024 // 16 MiB cap for bounded file reads
	MaxSDBytes            = 256 * 1024       // 256 KiB cap for raw binary SDs
)

// Common Windows Registry root hive names.
const (
	HKLM = "HKLM"
	HKCU = "HKCU"
	HKCR = "HKCR"
	HKU  = "HKU"
	HKCC = "HKCC"
)

// Standard Windows Registry value types (REG_*).
const (
	RegSZ       uint32 = 1
	RegExpandSZ uint32 = 2
	RegBinary   uint32 = 3
	RegDWORD    uint32 = 4
	RegMultiSZ  uint32 = 7
	RegQWORD    uint32 = 11
)

// Standard Windows Service start types (SERVICE_*_START).
const (
	ServiceBootStart   uint32 = 0
	ServiceSystemStart uint32 = 1
	ServiceAutoStart   uint32 = 2
	ServiceDemandStart uint32 = 3
	ServiceDisabled    uint32 = 4
)

// Sentinel errors returned by Windows platform readers.
var (
	ErrNotFound            = errors.New("windows platform: not found")
	ErrBlockedRegistryPath = errors.New("windows platform: registry path blocked by security policy")
	ErrValueTooLarge       = errors.New("windows platform: value exceeds maximum bounded size")
	ErrUnsupportedPlatform = errors.New("windows platform: native Win32 provider requires Windows")
)

// RegistryReader provides read-only, bounded access to Windows Registry keys,
// values, and key security descriptors.
type RegistryReader interface {
	ReadValue(root, subkey, name string) (RegValue, error)
	ReadValue32(root, subkey, name string) (RegValue, error)
	EnumSubkeys(root, subkey string) ([]string, error)
	EnumSubkeys32(root, subkey string) ([]string, error)
	EnumValues(root, subkey string) ([]RegValue, error)
	GetKeySD(root, subkey string) ([]byte, error)
}

// ServiceReader enumerates Windows Service Control Manager (SCM) services
// read-only, including binary paths, accounts, and raw binary SDs.
type ServiceReader interface {
	ListServices() ([]ServiceInfo, error)
}

// NetworkReader enumerates active TCP/UDP sockets and owning PIDs via IP Helper.
type NetworkReader interface {
	ListSockets() ([]SocketEntry, error)
}

// ProcessReader enumerates process metadata and token attributes without
// opening process memory.
type ProcessReader interface {
	ListProcesses() ([]ProcessInfo, error)
}

// FSReader provides bounded, reparse-point-aware read-only filesystem metadata,
// bounded file content reads, and NTFS binary security descriptors.
type FSReader interface {
	StatFile(path string) (FileEntry, error)
	ReadDir(path string, limit int) ([]FileEntry, error)
	ReadFileBounded(path string, maxBytes int64) ([]byte, error)
	GetFileSD(path string) ([]byte, error)
}

// SoftwareReader enumerates installed applications (via Uninstall registry
// keys, never Win32_Product) and installed Windows servicing hotfixes.
type SoftwareReader interface {
	ListInstalledApps() ([]InstalledApp, error)
	ListHotFixes() ([]HotFixInfo, error)
}

// EventLogReader enumerates Windows Event Log channel configurations.
type EventLogReader interface {
	ListEventChannels() ([]EventChannelInfo, error)
}

// SystemProvider aggregates all read-only Windows host inspection capabilities.
type SystemProvider interface {
	RegistryReader
	ServiceReader
	NetworkReader
	ProcessReader
	FSReader
	SoftwareReader
	EventLogReader

	GetOSInfo() (OSInfo, error)
	ListWSLDistros() ([]WSLDistroMeta, error)
	Snapshot() (HostSnapshot, error)
}

// OSInfo describes the target Windows operating system version and identity.
type OSInfo struct {
	ProductName    string `json:"product_name"`
	EditionID      string `json:"edition_id,omitempty"`
	DisplayVersion string `json:"display_version,omitempty"`
	ReleaseID      string `json:"release_id,omitempty"`
	CurrentBuild   string `json:"current_build,omitempty"`
	UBR            uint32 `json:"ubr,omitempty"`
	MajorVersion   uint32 `json:"major_version"`
	MinorVersion   uint32 `json:"minor_version"`
	BuildNumber    uint32 `json:"build_number"`
	Architecture   string `json:"architecture,omitempty"`
	MachineGuid    string `json:"machine_guid,omitempty"`
	Hostname       string `json:"hostname,omitempty"`
	Domain         string `json:"domain,omitempty"`
	SystemRoot     string `json:"system_root,omitempty"`
	IsDomainJoined bool   `json:"is_domain_joined"`
	IsServer       bool   `json:"is_server"`
}

// RegValue holds a typed, bounded Windows Registry value.
type RegValue struct {
	Root        string   `json:"root"`
	Subkey      string   `json:"subkey"`
	Name        string   `json:"name"`
	Type        uint32   `json:"type"`
	StringVal   string   `json:"string_val,omitempty"`
	MultiString []string `json:"multi_string,omitempty"`
	DWORD       uint32   `json:"dword,omitempty"`
	QWORD       uint64   `json:"qword,omitempty"`
	Bytes       []byte   `json:"bytes,omitempty"`
}

// ServiceInfo describes a Windows service or driver registered with SCM.
type ServiceInfo struct {
	Name             string `json:"name"`
	DisplayName      string `json:"display_name,omitempty"`
	BinaryPath       string `json:"binary_path,omitempty"`
	Account          string `json:"account,omitempty"`
	StartType        uint32 `json:"start_type"`
	ServiceType      uint32 `json:"service_type"`
	CurrentState     uint32 `json:"current_state"`
	PID              uint32 `json:"pid,omitempty"`
	DelayedAutoStart bool   `json:"delayed_auto_start,omitempty"`
	RawSD            []byte `json:"raw_sd,omitempty"`
	SDError          string `json:"sd_error,omitempty"`
}

// SocketEntry describes a local TCP/UDP network endpoint and owning PID.
type SocketEntry struct {
	Protocol   string `json:"protocol"` // "tcp", "tcp6", "udp", "udp6"
	LocalAddr  string `json:"local_addr"`
	LocalPort  uint16 `json:"local_port"`
	RemoteAddr string `json:"remote_addr,omitempty"`
	RemotePort uint16 `json:"remote_port,omitempty"`
	State      string `json:"state,omitempty"`
	PID        uint32 `json:"pid"`
}

// ProcessInfo describes metadata and security token attributes of a Windows process.
type ProcessInfo struct {
	PID            uint32 `json:"pid"`
	PPID           uint32 `json:"ppid"`
	Name           string `json:"name"`
	ImagePath      string `json:"image_path,omitempty"`
	UserSID        string `json:"user_sid,omitempty"`
	IntegrityLevel uint32 `json:"integrity_level,omitempty"`
	Elevated       bool   `json:"elevated"`
	SessionID      uint32 `json:"session_id"`
	AccessDenied   bool   `json:"access_denied,omitempty"`
}

// FileEntry describes NTFS file/directory metadata and raw binary SD.
type FileEntry struct {
	Path           string    `json:"path"`
	Name           string    `json:"name"`
	IsDir          bool      `json:"is_dir"`
	IsReparsePoint bool      `json:"is_reparse_point"`
	Size           int64     `json:"size"`
	ModTime        time.Time `json:"mod_time,omitempty"`
	Attributes     uint32    `json:"attributes,omitempty"`
	RawSD          []byte    `json:"raw_sd,omitempty"`
	SDError        string    `json:"sd_error,omitempty"`
}

// InstalledApp describes an application discovered from Windows Uninstall registry keys.
type InstalledApp struct {
	Name            string `json:"name"`
	Version         string `json:"version,omitempty"`
	Publisher       string `json:"publisher,omitempty"`
	InstallLocation string `json:"install_location,omitempty"`
	InstallDate     string `json:"install_date,omitempty"`
	UninstallString string `json:"uninstall_string,omitempty"`
	Scope           string `json:"scope,omitempty"` // "HKLM", "HKLM32", "HKCU"
}

// HotFixInfo describes an installed Windows update / KB servicing package.
type HotFixInfo struct {
	HotFixID    string `json:"hotfix_id"`
	Description string `json:"description,omitempty"`
	InstalledOn string `json:"installed_on,omitempty"`
	Source      string `json:"source,omitempty"`
}

// EventChannelInfo describes a Windows Event Log channel's configuration.
type EventChannelInfo struct {
	Name              string `json:"name"`
	Enabled           bool   `json:"enabled"`
	MaxSizeBytes      uint64 `json:"max_size_bytes,omitempty"`
	LogFilePath       string `json:"log_file_path,omitempty"`
	Retention         uint32 `json:"retention,omitempty"`
	ChannelAccessSDDL string `json:"channel_access_sddl,omitempty"`
}

// WSLDistroMeta describes a WSL distribution read purely from HKCU Lxss registry metadata.
type WSLDistroMeta struct {
	GUID       string `json:"guid"`
	Name       string `json:"name"`
	BasePath   string `json:"base_path,omitempty"`
	Version    uint32 `json:"version"`
	State      uint32 `json:"state"`
	DefaultUID uint32 `json:"default_uid"`
	IsDefault  bool   `json:"is_default"`
}

// HostSnapshot is an aggregated point-in-time snapshot of normalized Windows host data.
type HostSnapshot struct {
	OS            OSInfo             `json:"os"`
	Services      []ServiceInfo      `json:"services,omitempty"`
	Sockets       []SocketEntry      `json:"sockets,omitempty"`
	Processes     []ProcessInfo      `json:"processes,omitempty"`
	Apps          []InstalledApp     `json:"apps,omitempty"`
	HotFixes      []HotFixInfo       `json:"hotfixes,omitempty"`
	EventChannels []EventChannelInfo `json:"event_channels,omitempty"`
	WSLDistros    []WSLDistroMeta    `json:"wsl_distros,omitempty"`
}

// NormalizeRegRoot canonicalizes common Windows registry hive aliases.
func NormalizeRegRoot(root string) string {
	switch strings.ToUpper(strings.TrimSpace(root)) {
	case "HKLM", "HKEY_LOCAL_MACHINE":
		return HKLM
	case "HKCU", "HKEY_CURRENT_USER":
		return HKCU
	case "HKCR", "HKEY_CLASSES_ROOT":
		return HKCR
	case "HKU", "HKEY_USERS":
		return HKU
	case "HKCC", "HKEY_CURRENT_CONFIG":
		return HKCC
	default:
		return strings.ToUpper(strings.TrimSpace(root))
	}
}

func normalizeRegSubkey(subkey string) string {
	s := strings.TrimSpace(subkey)
	// Event channel and Schannel cipher key names contain "/" (".../Operational",
	// "RC4 40/128"), so it is not a separator after these keys.
	for _, parent := range []string{`\winevt\channels\`, `\schannel\ciphers\`} {
		if i := strings.Index(strings.ToLower(s), parent); i >= 0 {
			end := i + len(parent)
			return normalizeRegSubkey(s[:end-1]) + `\` + s[end:]
		}
	}
	s = strings.ReplaceAll(s, "/", `\`)
	for strings.Contains(s, `\\`) {
		s = strings.ReplaceAll(s, `\\`, `\`)
	}
	return strings.Trim(s, `\`)
}

// IsBlockedRegistryPath enforces LASA's hard security invariant: never read
// SAM, SECURITY, or LSA secret/boot-key registry paths.
func IsBlockedRegistryPath(root, subkey string) bool {
	r := NormalizeRegRoot(root)
	if r != HKLM {
		return false
	}
	sub := strings.ToUpper(normalizeRegSubkey(subkey))
	if sub == "" {
		return false
	}

	if sub == "SAM" || strings.HasPrefix(sub, `SAM\`) {
		return true
	}
	if sub == "SECURITY" || strings.HasPrefix(sub, `SECURITY\`) {
		return true
	}

	// Check LSA Secrets and SysKey/BootKey subkeys under CurrentControlSet or ControlSetNNN.
	parts := strings.Split(sub, `\`)
	if len(parts) >= 4 && parts[0] == "SYSTEM" && isControlSetSegment(parts[1]) && parts[2] == "CONTROL" && parts[3] == "LSA" {
		if len(parts) >= 5 {
			switch parts[4] {
			case "SECRETS", "JD", "SKEW1", "GBG", "DATA":
				return true
			case "POLICY":
				if len(parts) >= 6 && (parts[5] == "SECRETS" || strings.HasPrefix(parts[5], "POLSECRET")) {
					return true
				}
			}
		}
	}
	return false
}

func isControlSetSegment(seg string) bool {
	if seg == "CURRENTCONTROLSET" {
		return true
	}
	if strings.HasPrefix(seg, "CONTROLSET") && len(seg) > len("CONTROLSET") {
		for _, r := range seg[len("CONTROLSET"):] {
			if r < '0' || r > '9' {
				return false
			}
		}
		return true
	}
	return false
}

// CleanWinPath normalizes a Windows path safely: converts slashes to
// backslashes, strips device prefixes (`\\?\`, `\??\`), collapses redundant
// separators, and resolves `.` and `..` without escaping the root.
func CleanWinPath(p string) string {
	s := strings.TrimSpace(p)
	if s == "" {
		return ""
	}
	s = strings.ReplaceAll(s, "/", `\`)

	isUNC := false
	switch {
	case strings.HasPrefix(s, `\\?\UNC\`):
		s = s[len(`\\?\UNC\`):]
		isUNC = true
	case strings.HasPrefix(s, `\\?\`):
		s = s[len(`\\?\`):]
	case strings.HasPrefix(s, `\??\`):
		s = s[len(`\??\`):]
	case strings.HasPrefix(s, `\\`):
		s = strings.TrimLeft(s, `\`)
		isUNC = true
	}

	var prefix string
	rest := s
	if isUNC {
		prefix = `\\`
	} else if len(rest) >= 2 && isASCIIAlpha(rest[0]) && rest[1] == ':' {
		prefix = strings.ToUpper(rest[:2])
		rest = rest[2:]
		if strings.HasPrefix(rest, `\`) {
			prefix += `\`
			rest = strings.TrimLeft(rest, `\`)
		}
	} else if strings.HasPrefix(rest, `\`) {
		prefix = `\`
		rest = strings.TrimLeft(rest, `\`)
	}

	rawParts := strings.Split(rest, `\`)
	stack := make([]string, 0, len(rawParts))
	minDepth := 0
	if isUNC && len(rawParts) >= 2 {
		// Preserve \\server\share as immutable root.
		minDepth = 2
	}

	for _, part := range rawParts {
		// Trim each segment, not just the whole input: a ".."-collapse can
		// surface a segment with leading/trailing whitespace (e.g.
		// "A0\..\ 0" collapses to " 0") that strings.TrimSpace at the top
		// of this function never sees, making CleanWinPath non-idempotent
		// -- caught by fuzzing, not assumed safe.
		part = strings.TrimSpace(part)
		if part == "" || part == "." {
			continue
		}
		if part == ".." {
			if len(stack) > minDepth && stack[len(stack)-1] != ".." {
				stack = stack[:len(stack)-1]
			} else if prefix == "" {
				stack = append(stack, "..")
			}
			continue
		}
		stack = append(stack, part)
	}

	joined := strings.Join(stack, `\`)
	if prefix == "" {
		if joined == "" {
			return "."
		}
		return joined
	}
	if joined == "" {
		return prefix
	}
	if strings.HasSuffix(prefix, `\`) {
		return prefix + joined
	}
	return prefix + `\` + joined
}

func isASCIIAlpha(b byte) bool {
	return (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z')
}

// IsSystemRoot reports whether p refers to the Windows system root directory
// (e.g., C:\Windows, %SystemRoot%, %WINDIR%) or a path contained inside it.
func IsSystemRoot(p string) bool {
	raw := strings.TrimSpace(p)
	if raw == "" {
		return false
	}
	upperRaw := strings.ToUpper(strings.ReplaceAll(raw, "/", `\`))
	for _, envPrefix := range []string{`%SYSTEMROOT%`, `%WINDIR%`, `\SYSTEMROOT`} {
		if upperRaw == envPrefix || strings.HasPrefix(upperRaw, envPrefix+`\`) {
			return true
		}
	}

	cleaned := CleanWinPath(raw)
	if len(cleaned) < 10 || !isASCIIAlpha(cleaned[0]) || cleaned[1] != ':' || cleaned[2] != '\\' {
		return false
	}
	rest := strings.ToUpper(cleaned[3:])
	return rest == "WINDOWS" || strings.HasPrefix(rest, `WINDOWS\`)
}

var serviceBinaryExtensions = []string{".exe", ".sys", ".dll", ".com", ".bat", ".cmd"}

// asciiLowerSameLength lowercases only ASCII A-Z, leaving every other byte
// (including invalid UTF-8) untouched, so the result always has exactly the
// same byte length as s. ExtractServiceBinaryPath finds a byte offset in
// this lowercased copy and uses it to index directly into s; strings.ToLower
// does not guarantee equal length (invalid UTF-8 or certain Unicode case
// changes can grow it), which crashed with an out-of-range panic on a
// genuinely malformed service ImagePath the very first time this was
// fuzzed -- a real DoS in a security scanner, not a theoretical one.
func asciiLowerSameLength(s string) string {
	b := []byte(s)
	for i, c := range b {
		if c >= 'A' && c <= 'Z' {
			b[i] = c + ('a' - 'A')
		}
	}
	return string(b)
}

// ExtractServiceBinaryPath extracts the executable file path from a Windows
// service ImagePath / lpBinaryPathName command line.
func ExtractServiceBinaryPath(cmdLine string) string {
	s := strings.TrimSpace(cmdLine)
	if s == "" {
		return ""
	}

	if strings.HasPrefix(s, `"`) {
		// CleanWinPath both branches, matching the unquoted path below: a
		// quoted ImagePath with a ".." segment or redundant separators must
		// normalize the same way an unquoted one does. Found by fuzzing --
		// the quoted branches previously returned normalizeServicePathPrefix's
		// output directly, never collapsing "..", so a quoted and unquoted
		// service path containing the same real file could disagree.
		if end := strings.Index(s[1:], `"`); end >= 0 {
			return CleanWinPath(normalizeServicePathPrefix(s[1 : 1+end]))
		}
		return CleanWinPath(normalizeServicePathPrefix(strings.TrimPrefix(s, `"`)))
	}

	s = normalizeServicePathPrefix(s)
	lower := asciiLowerSameLength(s)

	// Locate the earliest executable extension terminated by EOL or whitespace.
	bestEnd := -1
	for _, ext := range serviceBinaryExtensions {
		searchFrom := 0
		for {
			idx := strings.Index(lower[searchFrom:], ext)
			if idx < 0 {
				break
			}
			end := searchFrom + idx + len(ext)
			if end == len(s) || s[end] == ' ' || s[end] == '\t' {
				if bestEnd < 0 || end < bestEnd {
					bestEnd = end
				}
				break
			}
			searchFrom = end
		}
	}
	if bestEnd > 0 {
		return CleanWinPath(s[:bestEnd])
	}

	// No known extension: stop before CLI flags (- or /) or first space if none.
	if sp := strings.IndexAny(s, " \t"); sp >= 0 {
		// Check if there's an argument marker after a space; otherwise first token.
		return CleanWinPath(s[:sp])
	}
	return CleanWinPath(s)
}

func normalizeServicePathPrefix(p string) string {
	s := strings.TrimSpace(p)
	s = strings.ReplaceAll(s, "/", `\`)
	upper := strings.ToUpper(s)
	switch {
	case strings.HasPrefix(upper, `\??\`):
		s = s[4:]
	case strings.HasPrefix(upper, `\SYSTEMROOT\`):
		s = `C:\Windows\` + s[len(`\SYSTEMROOT\`):]
	case strings.HasPrefix(upper, `%SYSTEMROOT%\`):
		s = `C:\Windows\` + s[len(`%SYSTEMROOT%\`):]
	case strings.HasPrefix(upper, `%WINDIR%\`):
		s = `C:\Windows\` + s[len(`%WINDIR%\`):]
	case strings.HasPrefix(upper, `SYSTEM32\`):
		s = `C:\Windows\` + s
	case strings.HasPrefix(upper, `SYSWOW64\`):
		s = `C:\Windows\` + s
	}
	return s
}

// IsUnquotedServicePath reports whether a Windows service ImagePath is
// vulnerable to unquoted service path hijacking (CWE-428): unquoted and
// containing whitespace inside the executable path itself (not merely before
// command-line arguments).
func IsUnquotedServicePath(cmdLine string) bool {
	s := strings.TrimSpace(cmdLine)
	if s == "" || strings.HasPrefix(s, `"`) {
		return false
	}

	norm := normalizeServicePathPrefix(s)
	lower := asciiLowerSameLength(norm) // see asciiLowerSameLength's comment: strings.ToLower is not length-preserving

	// Check if an executable extension appears with spaces preceding it.
	bestEnd := -1
	for _, ext := range serviceBinaryExtensions {
		searchFrom := 0
		for {
			idx := strings.Index(lower[searchFrom:], ext)
			if idx < 0 {
				break
			}
			end := searchFrom + idx + len(ext)
			if end == len(norm) || norm[end] == ' ' || norm[end] == '\t' {
				if bestEnd < 0 || end < bestEnd {
					bestEnd = end
				}
				break
			}
			searchFrom = end
		}
	}
	if bestEnd > 0 {
		exePart := norm[:bestEnd]
		return strings.ContainsAny(exePart, " \t")
	}

	// Extensionless path: consider the portion before any switch (" -" or " /").
	pathPart := norm
	for _, marker := range []string{" -", " /", "\t-", "\t/"} {
		if idx := strings.Index(pathPart, marker); idx >= 0 {
			pathPart = pathPart[:idx]
		}
	}
	pathPart = strings.TrimSpace(pathPart)
	return strings.Contains(pathPart, `\`) && strings.ContainsAny(pathPart, " \t")
}

// MemoryProvider is a thread-safe, deterministic in-memory SystemProvider for
// cross-OS unit testing of Windows security collectors.
type MemoryProvider struct {
	mu            sync.RWMutex
	OS            OSInfo
	regValues64   map[string]RegValue
	regValues32   map[string]RegValue
	regKeySDs     map[string][]byte
	Services      []ServiceInfo
	Sockets       []SocketEntry
	Processes     []ProcessInfo
	files         map[string]FileEntry
	fileContents  map[string][]byte
	Apps          []InstalledApp
	HotFixes      []HotFixInfo
	EventChannels []EventChannelInfo
	WSLDistros    []WSLDistroMeta
}

// NewMemoryProvider returns an initialized empty MemoryProvider.
func NewMemoryProvider() *MemoryProvider {
	return &MemoryProvider{
		regValues64:  make(map[string]RegValue),
		regValues32:  make(map[string]RegValue),
		regKeySDs:    make(map[string][]byte),
		files:        make(map[string]FileEntry),
		fileContents: make(map[string][]byte),
	}
}

func regMapKey(root, subkey, name string) string {
	return strings.ToUpper(NormalizeRegRoot(root) + `\` + normalizeRegSubkey(subkey) + "\x00" + name)
}

func regKeyPrefix(root, subkey string) string {
	r := NormalizeRegRoot(root)
	sub := normalizeRegSubkey(subkey)
	if sub == "" {
		return strings.ToUpper(r)
	}
	return strings.ToUpper(r + `\` + sub)
}

// SetRegValue stores a 64-bit view registry value in memory.
func (m *MemoryProvider) SetRegValue(root, subkey, name string, val RegValue) {
	m.mu.Lock()
	defer m.mu.Unlock()
	val.Root = NormalizeRegRoot(root)
	val.Subkey = normalizeRegSubkey(subkey)
	val.Name = name
	if m.regValues64 == nil {
		m.regValues64 = make(map[string]RegValue)
	}
	m.regValues64[regMapKey(root, subkey, name)] = cloneRegValue(val)
}

// SetRegValue32 stores a WOW64 32-bit view registry value in memory.
func (m *MemoryProvider) SetRegValue32(root, subkey, name string, val RegValue) {
	m.mu.Lock()
	defer m.mu.Unlock()
	val.Root = NormalizeRegRoot(root)
	val.Subkey = normalizeRegSubkey(subkey)
	val.Name = name
	if m.regValues32 == nil {
		m.regValues32 = make(map[string]RegValue)
	}
	m.regValues32[regMapKey(root, subkey, name)] = cloneRegValue(val)
}

// SetRegKeySD stores a raw binary security descriptor for a registry key.
func (m *MemoryProvider) SetRegKeySD(root, subkey string, rawSD []byte) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.regKeySDs == nil {
		m.regKeySDs = make(map[string][]byte)
	}
	cp := make([]byte, len(rawSD))
	copy(cp, rawSD)
	m.regKeySDs[regKeyPrefix(root, subkey)] = cp
}

// AddFile stores normalized file or directory metadata in memory.
func (m *MemoryProvider) AddFile(entry FileEntry) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.files == nil {
		m.files = make(map[string]FileEntry)
	}
	cleaned := CleanWinPath(entry.Path)
	entry.Path = cleaned
	if entry.Name == "" {
		idx := strings.LastIndex(cleaned, `\`)
		if idx >= 0 && idx+1 < len(cleaned) {
			entry.Name = cleaned[idx+1:]
		} else {
			entry.Name = cleaned
		}
	}
	m.files[strings.ToUpper(cleaned)] = cloneFileEntry(entry)
}

// SetFileContent stores file content bytes in memory.
func (m *MemoryProvider) SetFileContent(path string, content []byte) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.fileContents == nil {
		m.fileContents = make(map[string][]byte)
	}
	cleaned := CleanWinPath(path)
	cp := make([]byte, len(content))
	copy(cp, content)
	m.fileContents[strings.ToUpper(cleaned)] = cp
}

func (m *MemoryProvider) ReadValue(root, subkey, name string) (RegValue, error) {
	if IsBlockedRegistryPath(root, subkey) {
		return RegValue{}, ErrBlockedRegistryPath
	}
	m.mu.RLock()
	defer m.mu.RUnlock()
	v, ok := m.regValues64[regMapKey(root, subkey, name)]
	if !ok {
		return RegValue{}, ErrNotFound
	}
	return cloneRegValue(v), nil
}

func (m *MemoryProvider) ReadValue32(root, subkey, name string) (RegValue, error) {
	if IsBlockedRegistryPath(root, subkey) {
		return RegValue{}, ErrBlockedRegistryPath
	}
	m.mu.RLock()
	defer m.mu.RUnlock()
	v, ok := m.regValues32[regMapKey(root, subkey, name)]
	if !ok {
		return RegValue{}, ErrNotFound
	}
	return cloneRegValue(v), nil
}

func (m *MemoryProvider) EnumSubkeys(root, subkey string) ([]string, error) {
	return m.enumSubkeysMap(root, subkey, false)
}

func (m *MemoryProvider) EnumSubkeys32(root, subkey string) ([]string, error) {
	return m.enumSubkeysMap(root, subkey, true)
}

func (m *MemoryProvider) enumSubkeysMap(root, subkey string, view32 bool) ([]string, error) {
	if IsBlockedRegistryPath(root, subkey) {
		return nil, ErrBlockedRegistryPath
	}
	m.mu.RLock()
	defer m.mu.RUnlock()

	src := m.regValues64
	if view32 {
		src = m.regValues32
	}
	normRoot := NormalizeRegRoot(root)
	normSub := normalizeRegSubkey(subkey)
	prefixUpper := strings.ToUpper(normSub)
	if prefixUpper != "" {
		prefixUpper += `\`
	}

	seen := make(map[string]string)
	for _, v := range src {
		if v.Root != normRoot {
			continue
		}
		vSubUpper := strings.ToUpper(v.Subkey)
		if prefixUpper != "" && !strings.HasPrefix(vSubUpper, prefixUpper) {
			continue
		}
		rel := v.Subkey[len(prefixUpper):]
		if rel == "" {
			continue
		}
		if idx := strings.IndexByte(rel, '\\'); idx >= 0 {
			rel = rel[:idx]
		}
		if rel != "" {
			seen[strings.ToUpper(rel)] = rel
		}
	}
	if len(seen) == 0 {
		return nil, nil
	}
	out := make([]string, 0, len(seen))
	for _, name := range seen {
		out = append(out, name)
	}
	sort.Strings(out)
	if len(out) > MaxRegistrySubkeys {
		out = out[:MaxRegistrySubkeys]
	}
	return out, nil
}

func (m *MemoryProvider) EnumValues(root, subkey string) ([]RegValue, error) {
	if IsBlockedRegistryPath(root, subkey) {
		return nil, ErrBlockedRegistryPath
	}
	m.mu.RLock()
	defer m.mu.RUnlock()

	normRoot := NormalizeRegRoot(root)
	normSubUpper := strings.ToUpper(normalizeRegSubkey(subkey))
	var out []RegValue
	for _, v := range m.regValues64 {
		if v.Root == normRoot && strings.ToUpper(v.Subkey) == normSubUpper {
			out = append(out, cloneRegValue(v))
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	if len(out) > MaxRegistryValues {
		out = out[:MaxRegistryValues]
	}
	return out, nil
}

func (m *MemoryProvider) GetKeySD(root, subkey string) ([]byte, error) {
	if IsBlockedRegistryPath(root, subkey) {
		return nil, ErrBlockedRegistryPath
	}
	m.mu.RLock()
	defer m.mu.RUnlock()
	sd, ok := m.regKeySDs[regKeyPrefix(root, subkey)]
	if !ok {
		return nil, ErrNotFound
	}
	cp := make([]byte, len(sd))
	copy(cp, sd)
	return cp, nil
}

func (m *MemoryProvider) ListServices() ([]ServiceInfo, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	out := make([]ServiceInfo, len(m.Services))
	for i, s := range m.Services {
		if s.RawSD != nil {
			sdCopy := make([]byte, len(s.RawSD))
			copy(sdCopy, s.RawSD)
			s.RawSD = sdCopy
		}
		out[i] = s
	}
	return out, nil
}

func (m *MemoryProvider) ListSockets() ([]SocketEntry, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	out := make([]SocketEntry, len(m.Sockets))
	copy(out, m.Sockets)
	return out, nil
}

func (m *MemoryProvider) ListProcesses() ([]ProcessInfo, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	out := make([]ProcessInfo, len(m.Processes))
	copy(out, m.Processes)
	return out, nil
}

func (m *MemoryProvider) StatFile(path string) (FileEntry, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	key := strings.ToUpper(CleanWinPath(path))
	entry, ok := m.files[key]
	if !ok {
		return FileEntry{}, ErrNotFound
	}
	return cloneFileEntry(entry), nil
}

func (m *MemoryProvider) ReadDir(path string, limit int) ([]FileEntry, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	if limit <= 0 || limit > MaxDirEntries {
		limit = MaxDirEntries
	}
	dir := CleanWinPath(path)
	dirUpper := strings.ToUpper(dir)
	prefix := dirUpper
	if !strings.HasSuffix(prefix, `\`) {
		prefix += `\`
	}

	var out []FileEntry
	for k, entry := range m.files {
		if !strings.HasPrefix(k, prefix) {
			continue
		}
		rel := k[len(prefix):]
		if rel == "" || strings.Contains(rel, `\`) {
			continue
		}
		out = append(out, cloneFileEntry(entry))
	}
	sort.Slice(out, func(i, j int) bool { return strings.ToLower(out[i].Path) < strings.ToLower(out[j].Path) })
	if len(out) > limit {
		out = out[:limit]
	}
	return out, nil
}

func (m *MemoryProvider) ReadFileBounded(path string, maxBytes int64) ([]byte, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	if maxBytes <= 0 || maxBytes > MaxFileReadBytes {
		maxBytes = MaxFileReadBytes
	}
	key := strings.ToUpper(CleanWinPath(path))
	data, ok := m.fileContents[key]
	if !ok {
		return nil, ErrNotFound
	}
	n := int64(len(data))
	if n > maxBytes {
		n = maxBytes
	}
	cp := make([]byte, n)
	copy(cp, data[:n])
	return cp, nil
}

func (m *MemoryProvider) GetFileSD(path string) ([]byte, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	key := strings.ToUpper(CleanWinPath(path))
	entry, ok := m.files[key]
	if !ok || len(entry.RawSD) == 0 {
		return nil, ErrNotFound
	}
	cp := make([]byte, len(entry.RawSD))
	copy(cp, entry.RawSD)
	return cp, nil
}

func (m *MemoryProvider) ListInstalledApps() ([]InstalledApp, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	out := make([]InstalledApp, len(m.Apps))
	copy(out, m.Apps)
	return out, nil
}

func (m *MemoryProvider) ListHotFixes() ([]HotFixInfo, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	out := make([]HotFixInfo, len(m.HotFixes))
	copy(out, m.HotFixes)
	return out, nil
}

func (m *MemoryProvider) ListEventChannels() ([]EventChannelInfo, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	out := make([]EventChannelInfo, len(m.EventChannels))
	copy(out, m.EventChannels)
	return out, nil
}

func (m *MemoryProvider) GetOSInfo() (OSInfo, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.OS, nil
}

func (m *MemoryProvider) ListWSLDistros() ([]WSLDistroMeta, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	out := make([]WSLDistroMeta, len(m.WSLDistros))
	copy(out, m.WSLDistros)
	return out, nil
}

func (m *MemoryProvider) Snapshot() (HostSnapshot, error) {
	osInfo, _ := m.GetOSInfo()
	services, _ := m.ListServices()
	sockets, _ := m.ListSockets()
	procs, _ := m.ListProcesses()
	apps, _ := m.ListInstalledApps()
	hotfixes, _ := m.ListHotFixes()
	channels, _ := m.ListEventChannels()
	wsl, _ := m.ListWSLDistros()
	return HostSnapshot{
		OS:            osInfo,
		Services:      services,
		Sockets:       sockets,
		Processes:     procs,
		Apps:          apps,
		HotFixes:      hotfixes,
		EventChannels: channels,
		WSLDistros:    wsl,
	}, nil
}

func cloneRegValue(v RegValue) RegValue {
	if v.MultiString != nil {
		ms := make([]string, len(v.MultiString))
		copy(ms, v.MultiString)
		v.MultiString = ms
	}
	if v.Bytes != nil {
		b := make([]byte, len(v.Bytes))
		copy(b, v.Bytes)
		v.Bytes = b
	}
	return v
}

func cloneFileEntry(e FileEntry) FileEntry {
	if e.RawSD != nil {
		sd := make([]byte, len(e.RawSD))
		copy(sd, e.RawSD)
		e.RawSD = sd
	}
	return e
}

// Compile-time check that *MemoryProvider implements SystemProvider.
var _ SystemProvider = (*MemoryProvider)(nil)

// FormatBuildString returns a canonical Windows version string (e.g. "10.0.22631.4169").
func (o OSInfo) FormatBuildString() string {
	if o.UBR > 0 {
		return fmt.Sprintf("%d.%d.%d.%d", o.MajorVersion, o.MinorVersion, o.BuildNumber, o.UBR)
	}
	return fmt.Sprintf("%d.%d.%d", o.MajorVersion, o.MinorVersion, o.BuildNumber)
}
