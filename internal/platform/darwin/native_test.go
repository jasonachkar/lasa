package darwin

import (
	"errors"
	"testing"
)

func TestDecodeSIPConfig(t *testing.T) {
	full := DecodeSIPConfig(0)
	if !full.Enabled || !full.FSProtection || !full.KextSigning || !full.DebugRestrictions || !full.DTraceNVRAMProtected {
		t.Fatalf("expected all SIP protections enabled for 0, got %+v", full)
	}

	cases := []struct {
		name string
		cfg  uint32
		want func(SIPInfo) bool
	}{
		{"untrusted kexts", 1 << 0, func(s SIPInfo) bool { return !s.Enabled && !s.KextSigning && s.FSProtection }},
		{"unrestricted fs", 1 << 1, func(s SIPInfo) bool { return !s.Enabled && !s.FSProtection && s.KextSigning }},
		{"task_for_pid", 1 << 2, func(s SIPInfo) bool { return !s.Enabled && !s.DebugRestrictions && s.FSProtection }},
		{"unrestricted dtrace", 1 << 5, func(s SIPInfo) bool { return !s.Enabled && !s.DTraceNVRAMProtected }},
		{"unrestricted nvram", 1 << 6, func(s SIPInfo) bool { return !s.Enabled && !s.DTraceNVRAMProtected }},
		{"all disabled", 0x7f, func(s SIPInfo) bool {
			return !s.Enabled && !s.FSProtection && !s.KextSigning && !s.DebugRestrictions && !s.DTraceNVRAMProtected
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := DecodeSIPConfig(tc.cfg)
			if got.Config != tc.cfg {
				t.Fatalf("Config = 0x%x, want 0x%x", got.Config, tc.cfg)
			}
			if !tc.want(got) {
				t.Fatalf("unexpected SIPInfo for 0x%x: %+v", tc.cfg, got)
			}
		})
	}
}

func TestCountUnsafeBootArgs(t *testing.T) {
	cases := []struct {
		raw  string
		want int
	}{
		{"", 0},
		{"-v keepsyms=1 chunklist-security-epoch=0", 0},
		{"amfi_get_out_of_my_way=1", 1},
		{"amfi_get_out_of_my_way=0 cs_enforcement_disable=0 kext-dev-mode=0 debug=0 my_debug=1", 0},
		{"amfi_allow_any_signature=1 amfi_unrestrict_task_for_pid=1 cs_debug=1", 3},
		{"CS_ENFORCEMENT_DISABLE=1 kext-dev-mode=1", 2},
		{"rootless=0 ipc_control_port_options=0 arm64e_preview_abi debug=0x144 AMFI=0x80", 5},
	}
	for _, tc := range cases {
		if got := CountUnsafeBootArgs(tc.raw); got != tc.want {
			t.Errorf("CountUnsafeBootArgs(%q) = %d, want %d", tc.raw, got, tc.want)
		}
	}
}

func TestIsPrivacyBlockedPreferenceDomain(t *testing.T) {
	blocked := []string{
		"com.apple.keychainaccess",
		"com.apple.MAIL",
		"com.apple.MobileSMS.messages",
		"com.apple.iChat",
		"com.apple.mobilechat",
		"com.apple.Notes",
		"com.apple.reminders",
		"com.apple.Safari.cookies",
		"com.apple.webpasswords",
		"com.example.credentials",
		"com.apple.AddressBook",
		"com.apple.contacts",
		"com.apple.TCC",
		"com.apple.finance",
		"com.apple.health",
	}
	for _, dom := range blocked {
		if !isPrivacyBlockedPreferenceDomain(dom) {
			t.Errorf("expected %q to be privacy-blocked", dom)
		}
	}

	allowed := []string{
		"com.apple.screensaver",
		"com.apple.alf",
		"com.apple.loginwindow",
		"com.apple.SoftwareUpdate",
	}
	for _, dom := range allowed {
		if isPrivacyBlockedPreferenceDomain(dom) {
			t.Errorf("expected %q to be allowed", dom)
		}
	}
}

func TestMemoryHostNativeInspector(t *testing.T) {
	empty := NewMemoryHost()
	if _, err := empty.SIPStatus(); !errors.Is(err, ErrNativeUnavailable) {
		t.Errorf("SIPStatus = %v, want ErrNativeUnavailable", err)
	}
	if _, err := empty.BootSecurity(); !errors.Is(err, ErrNativeUnavailable) {
		t.Errorf("BootSecurity = %v, want ErrNativeUnavailable", err)
	}
	if _, err := empty.FileVaultStatus(); !errors.Is(err, ErrNativeUnavailable) {
		t.Errorf("FileVaultStatus = %v, want ErrNativeUnavailable", err)
	}
	if _, err := empty.PFStatus(); !errors.Is(err, ErrNativeUnavailable) {
		t.Errorf("PFStatus = %v, want ErrNativeUnavailable", err)
	}
	if _, _, err := empty.ListeningSockets(10); !errors.Is(err, ErrNativeUnavailable) {
		t.Errorf("ListeningSockets = %v, want ErrNativeUnavailable", err)
	}
	if _, err := empty.VerifyAppCodeSeal("/Applications/Foo.app"); !errors.Is(err, ErrNativeUnavailable) {
		t.Errorf("VerifyAppCodeSeal = %v, want ErrNativeUnavailable", err)
	}
	if _, err := empty.VerifyAppCodeSeal("/Users/alice/Library/Keychains/login.keychain-db"); !errors.Is(err, ErrPrivacyBlocked) {
		t.Errorf("VerifyAppCodeSeal privacy path = %v, want ErrPrivacyBlocked", err)
	}
	if _, err := empty.TrustStoreAudit(); !errors.Is(err, ErrNativeUnavailable) {
		t.Errorf("TrustStoreAudit = %v, want ErrNativeUnavailable", err)
	}
	if _, err := empty.InspectGatekeeperDB(); !errors.Is(err, ErrNativeUnavailable) {
		t.Errorf("InspectGatekeeperDB = %v, want ErrNativeUnavailable", err)
	}
	if _, err := empty.InspectAuthDB(); !errors.Is(err, ErrNativeUnavailable) {
		t.Errorf("InspectAuthDB = %v, want ErrNativeUnavailable", err)
	}
	if _, err := empty.InspectTCCDB(); !errors.Is(err, ErrNativeUnavailable) {
		t.Errorf("InspectTCCDB = %v, want ErrNativeUnavailable", err)
	}
	if _, _, err := empty.ReadPreference("com.apple.loginwindow", "GuestEnabled"); !errors.Is(err, ErrNativeUnavailable) {
		t.Errorf("ReadPreference = %v, want ErrNativeUnavailable", err)
	}
	// Privacy-blocked preference domains must be rejected even when Prefs is nil.
	if _, _, err := empty.ReadPreference("com.apple.keychainaccess", "k"); !errors.Is(err, ErrPrivacyBlocked) {
		t.Errorf("ReadPreference blocked (nil map) = %v, want ErrPrivacyBlocked", err)
	}
	if v, ok, err := empty.ReadPreference("   ", "k"); err != nil || ok || v != "" {
		t.Errorf("ReadPreference blank domain = (%q, %v, %v), want (\"\", false, nil)", v, ok, err)
	}
	if v, ok, err := empty.ReadPreference("com.apple.loginwindow", ""); err != nil || ok || v != "" {
		t.Errorf("ReadPreference blank key = (%q, %v, %v), want (\"\", false, nil)", v, ok, err)
	}

	sip := DecodeSIPConfig(0)
	boot := BootSecurityInfo{PolicyKnown: true, Policy: "full"}
	fv := FileVaultInfo{Enabled: true, State: "encrypted", DataVolumesChecked: 1}
	pf := PFInfo{Enabled: true}
	ts := TrustStoreInfo{UnexpectedCustomRoots: 2}
	gk := GatekeeperDBInfo{Overrides: 1}
	auth := AuthDBInfo{UnexpectedHooks: 0}
	tcc := TCCAuditInfo{FDAUntrusted: 1}

	m := NewMemoryHost()
	m.SIPData = &sip
	m.BootSecData = &boot
	m.FileVaultData = &fv
	m.PFData = &pf
	m.SocketsSet = true
	m.Sockets = []SocketEntry{
		{Proto: "tcp", LocalAddr: "127.0.0.1", LocalPort: 8080, State: "LISTEN"},
		{Proto: "udp", LocalAddr: "0.0.0.0", LocalPort: 5353, State: "BOUND"},
	}
	m.CodeSeals = map[string]CodeSealInfo{
		"/Applications/Foo.app": {SealChecked: true, SealValid: true, NotarizationKnown: true, Notarized: true},
	}
	m.TrustStoreData = &ts
	m.GatekeeperDB = &gk
	m.AuthDB = &auth
	m.TCCDB = &tcc
	m.Prefs = map[string]map[string]string{
		"com.apple.loginwindow":    {"GuestEnabled": "0"},
		"com.apple.keychainaccess": {"secret": "value"},
	}

	if got, err := m.SIPStatus(); err != nil || got != sip {
		t.Errorf("SIPStatus = %+v, %v", got, err)
	}
	if got, err := m.BootSecurity(); err != nil || got != boot {
		t.Errorf("BootSecurity = %+v, %v", got, err)
	}
	if got, err := m.FileVaultStatus(); err != nil || got != fv {
		t.Errorf("FileVaultStatus = %+v, %v", got, err)
	}
	if got, err := m.PFStatus(); err != nil || got != pf {
		t.Errorf("PFStatus = %+v, %v", got, err)
	}
	if socks, trunc, err := m.ListeningSockets(0); err != nil || trunc || len(socks) != 2 {
		t.Errorf("ListeningSockets(0) = %d, %v, %v", len(socks), trunc, err)
	}
	if socks, trunc, err := m.ListeningSockets(1); err != nil || !trunc || len(socks) != 1 {
		t.Errorf("ListeningSockets(1) = %d, %v, %v", len(socks), trunc, err)
	}
	if seal, err := m.VerifyAppCodeSeal("/Applications/Foo.app/"); err != nil || !seal.SealValid || !seal.Notarized {
		t.Errorf("VerifyAppCodeSeal = %+v, %v", seal, err)
	}
	if _, err := m.VerifyAppCodeSeal("/Applications/Missing.app"); !errors.Is(err, ErrNativeUnavailable) {
		t.Errorf("VerifyAppCodeSeal missing = %v, want ErrNativeUnavailable", err)
	}
	if got, err := m.TrustStoreAudit(); err != nil || got != ts {
		t.Errorf("TrustStoreAudit = %+v, %v", got, err)
	}
	if got, err := m.InspectGatekeeperDB(); err != nil || got != gk {
		t.Errorf("InspectGatekeeperDB = %+v, %v", got, err)
	}
	if got, err := m.InspectAuthDB(); err != nil || got != auth {
		t.Errorf("InspectAuthDB = %+v, %v", got, err)
	}
	if got, err := m.InspectTCCDB(); err != nil || got != tcc {
		t.Errorf("InspectTCCDB = %+v, %v", got, err)
	}
	if v, ok, err := m.ReadPreference(" com.apple.loginwindow ", " GuestEnabled "); err != nil || !ok || v != "0" {
		t.Errorf("ReadPreference present = (%q, %v, %v)", v, ok, err)
	}
	if v, ok, err := m.ReadPreference("com.apple.loginwindow", "NonExistent"); err != nil || ok || v != "" {
		t.Errorf("ReadPreference missing key = (%q, %v, %v)", v, ok, err)
	}
	if v, ok, err := m.ReadPreference("com.apple.absent", "k"); err != nil || ok || v != "" {
		t.Errorf("ReadPreference missing domain = (%q, %v, %v)", v, ok, err)
	}
	if _, _, err := m.ReadPreference("com.apple.keychainaccess", "secret"); !errors.Is(err, ErrPrivacyBlocked) {
		t.Errorf("ReadPreference blocked (populated map) = %v, want ErrPrivacyBlocked", err)
	}
}
