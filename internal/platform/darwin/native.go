package darwin

import (
	"errors"
	"strings"
)

// ErrNativeUnavailable is returned when a native macOS framework/kernel probe
// is not compiled in (e.g., CGO_ENABLED=0), not supported by the public SDK,
// or not populated in an in-memory MemoryHost fixture.
var ErrNativeUnavailable = errors.New("native macOS framework inspection unavailable")

// SIPInfo summarizes active System Integrity Protection configuration bits
// decoded from libSystem's csr_get_active_config().
type SIPInfo struct {
	Config               uint32 `json:"config"`
	Enabled              bool   `json:"enabled"`
	FSProtection         bool   `json:"fs_protection"`
	KextSigning          bool   `json:"kext_signing"`
	DebugRestrictions    bool   `json:"debug_restrictions"`
	DTraceNVRAMProtected bool   `json:"dtrace_nvram_protected"`
}

// DecodeSIPConfig converts a raw XNU csr_config bitmask into boolean flags.
func DecodeSIPConfig(cfg uint32) SIPInfo {
	const (
		csrAllowUntrustedKexts     uint32 = 1 << 0
		csrAllowUnrestrictedFS     uint32 = 1 << 1
		csrAllowTaskForPID         uint32 = 1 << 2
		csrAllowUnrestrictedDTrace uint32 = 1 << 5
		csrAllowUnrestrictedNVRAM  uint32 = 1 << 6
	)
	fsOK := (cfg & csrAllowUnrestrictedFS) == 0
	kextOK := (cfg & csrAllowUntrustedKexts) == 0
	debugOK := (cfg & csrAllowTaskForPID) == 0
	dtraceNVRAMOK := (cfg & (csrAllowUnrestrictedDTrace | csrAllowUnrestrictedNVRAM)) == 0
	return SIPInfo{
		Config:               cfg,
		Enabled:              fsOK && kextOK && debugOK && dtraceNVRAMOK,
		FSProtection:         fsOK,
		KextSigning:          kextOK,
		DebugRestrictions:    debugOK,
		DTraceNVRAMProtected: dtraceNVRAMOK,
	}
}

// BootSecurityInfo holds Apple Silicon / IODeviceTree startup security mode
// and NVRAM boot-args metadata.
type BootSecurityInfo struct {
	PolicyKnown      bool   `json:"policy_known"`
	Policy           string `json:"policy,omitempty"` // "full", "reduced", "permissive"
	BootArgsObserved bool   `json:"boot_args_observed"`
	UnsafeBootArgs   int    `json:"unsafe_boot_args"`
}

// CountUnsafeBootArgs counts known security-weakening macOS kernel boot-args.
func CountUnsafeBootArgs(raw string) int {
	unsafeCount := 0
	for _, tok := range strings.Fields(strings.ToLower(raw)) {
		if tok == "arm64e_preview_abi" {
			unsafeCount++
			continue
		}
		k, v, hasEq := strings.Cut(tok, "=")
		if !hasEq {
			continue
		}
		switch k {
		case "rootless", "ipc_control_port_options":
			if v == "0" {
				unsafeCount++
			}
		case "amfi_get_out_of_my_way",
			"cs_enforcement_disable",
			"amfi_allow_any_signature",
			"amfi_unrestrict_task_for_pid",
			"kext-dev-mode":
			if v != "" && v != "0" && v != "false" {
				unsafeCount++
			}
		case "debug", "cs_debug", "amfi":
			if v != "" && v != "0" {
				unsafeCount++
			}
		}
	}
	return unsafeCount
}

// FileVaultInfo holds APFS Data volume encryption telemetry read from IOKit.
type FileVaultInfo struct {
	Enabled                bool   `json:"enabled"`
	State                  string `json:"state"` // "encrypted", "unencrypted"
	UnencryptedDataVolumes int    `json:"unencrypted_data_volumes"`
	DataVolumesChecked     int    `json:"data_volumes_checked"`
}

// PFInfo holds runtime packet-filter (/dev/pf) status.
type PFInfo struct {
	Enabled bool `json:"enabled"`
}

// CodeSealInfo holds offline Security.framework bundle seal and stapled
// notarization verification results for a single .app bundle.
type CodeSealInfo struct {
	SealChecked       bool `json:"seal_checked"`
	SealValid         bool `json:"seal_valid"`
	NotarizationKnown bool `json:"notarization_known"`
	Notarized         bool `json:"notarized"`
}

// TrustStoreInfo holds public X.509 trust-store audit counts (never private
// keys or Keychain secrets).
type TrustStoreInfo struct {
	UnexpectedCustomRoots  int `json:"unexpected_custom_roots"`
	ExpiredTrusted         int `json:"expired_trusted"`
	WeakSigAlg             int `json:"weak_sig_alg"`
	WeakKeySize            int `json:"weak_key_size"`
	UnmanagedMITMRoots     int `json:"unmanaged_mitm_roots"`
	CodeSignTrustOverrides int `json:"codesign_trust_overrides"`
}

// GatekeeperDBInfo holds read-only /var/db/SystemPolicy override counts.
type GatekeeperDBInfo struct {
	Overrides int `json:"overrides"`
}

// AuthDBInfo holds read-only /var/db/auth.db unexpected hook counts.
type AuthDBInfo struct {
	UnexpectedHooks int `json:"unexpected_hooks"`
}

// TCCAuditInfo holds non-Apple allowed grant counts from system TCC.db.
type TCCAuditInfo struct {
	FDAUntrusted             int `json:"fda_untrusted"`
	AccessibilityUntrusted   int `json:"accessibility_untrusted"`
	InputMonitoringUntrusted int `json:"input_monitoring_untrusted"`
	ScreenRecordingUntrusted int `json:"screen_recording_untrusted"`
	AutomationUntrusted      int `json:"automation_untrusted"`
	AVUntrusted              int `json:"av_untrusted"`
}

// NativeInspector exposes optional native macOS kernel/framework probes
// implemented via CGo on darwin/cgo and via optional fixture fields on MemoryHost.
type NativeInspector interface {
	SIPStatus() (SIPInfo, error)
	BootSecurity() (BootSecurityInfo, error)
	FileVaultStatus() (FileVaultInfo, error)
	PFStatus() (PFInfo, error)
	ListeningSockets(maxEntries int) ([]SocketEntry, bool, error)
	VerifyAppCodeSeal(appPath string) (CodeSealInfo, error)
	TrustStoreAudit() (TrustStoreInfo, error)
	InspectGatekeeperDB() (GatekeeperDBInfo, error)
	InspectAuthDB() (AuthDBInfo, error)
	InspectTCCDB() (TCCAuditInfo, error)
	ReadPreference(domain, key string) (string, bool, error)
}

func (m *MemoryHost) SIPStatus() (SIPInfo, error) {
	if m.SIPData == nil {
		return SIPInfo{}, ErrNativeUnavailable
	}
	return *m.SIPData, nil
}

func (m *MemoryHost) BootSecurity() (BootSecurityInfo, error) {
	if m.BootSecData == nil {
		return BootSecurityInfo{}, ErrNativeUnavailable
	}
	return *m.BootSecData, nil
}

func (m *MemoryHost) FileVaultStatus() (FileVaultInfo, error) {
	if m.FileVaultData == nil {
		return FileVaultInfo{}, ErrNativeUnavailable
	}
	return *m.FileVaultData, nil
}

func (m *MemoryHost) PFStatus() (PFInfo, error) {
	if m.PFData == nil {
		return PFInfo{}, ErrNativeUnavailable
	}
	return *m.PFData, nil
}

func (m *MemoryHost) ListeningSockets(maxEntries int) ([]SocketEntry, bool, error) {
	if !m.SocketsSet {
		return nil, false, ErrNativeUnavailable
	}
	if maxEntries <= 0 {
		maxEntries = DefaultMaxProcesses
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

func (m *MemoryHost) VerifyAppCodeSeal(appPath string) (CodeSealInfo, error) {
	if IsPrivacyBlockedPath(appPath) {
		return CodeSealInfo{}, ErrPrivacyBlocked
	}
	if m.CodeSeals == nil {
		return CodeSealInfo{}, ErrNativeUnavailable
	}
	info, ok := m.CodeSeals[normalizeFixturePath(appPath)]
	if !ok {
		return CodeSealInfo{}, ErrNativeUnavailable
	}
	return info, nil
}

func (m *MemoryHost) TrustStoreAudit() (TrustStoreInfo, error) {
	if m.TrustStoreData == nil {
		return TrustStoreInfo{}, ErrNativeUnavailable
	}
	return *m.TrustStoreData, nil
}

func (m *MemoryHost) InspectGatekeeperDB() (GatekeeperDBInfo, error) {
	if m.GatekeeperDB == nil {
		return GatekeeperDBInfo{}, ErrNativeUnavailable
	}
	return *m.GatekeeperDB, nil
}

func (m *MemoryHost) InspectAuthDB() (AuthDBInfo, error) {
	if m.AuthDB == nil {
		return AuthDBInfo{}, ErrNativeUnavailable
	}
	return *m.AuthDB, nil
}

func (m *MemoryHost) InspectTCCDB() (TCCAuditInfo, error) {
	if m.TCCDB == nil {
		return TCCAuditInfo{}, ErrNativeUnavailable
	}
	return *m.TCCDB, nil
}

// isPrivacyBlockedPreferenceDomain reports whether a CFPreferences / plist domain
// belongs to a privacy-sensitive category that LASA must never read.
func isPrivacyBlockedPreferenceDomain(domain string) bool {
	lower := strings.ToLower(domain)
	for _, blocked := range []string{
		"keychain", "mail", "messages", "ichat", "mobilechat",
		"notes", "reminders", "cookies", "webpasswords", "credentials",
		"addressbook", "contacts", "tcc", "finance", "health",
	} {
		if strings.Contains(lower, blocked) {
			return true
		}
	}
	return false
}

func (m *MemoryHost) ReadPreference(domain, key string) (string, bool, error) {
	dom := strings.TrimSpace(domain)
	k := strings.TrimSpace(key)
	if dom == "" || k == "" {
		return "", false, nil
	}
	if isPrivacyBlockedPreferenceDomain(dom) {
		return "", false, ErrPrivacyBlocked
	}
	if m.Prefs == nil {
		return "", false, ErrNativeUnavailable
	}
	d, ok := m.Prefs[dom]
	if !ok {
		return "", false, nil
	}
	v, ok := d[k]
	if !ok {
		return "", false, nil
	}
	return v, true, nil
}
