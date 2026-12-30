package windows

import (
	"context"
	"errors"
	"fmt"
	"math"
	"os"
	"testing"
	"time"

	"github.com/jasonachkar/lasa/internal/domain"
	winplat "github.com/jasonachkar/lasa/internal/platform/windows"
)

type selectiveDeniedProvider struct {
	*winplat.MemoryProvider
	deniedName string
}

func (s selectiveDeniedProvider) ReadValue(root, subkey, name string) (winplat.RegValue, error) {
	if name == s.deniedName {
		return winplat.RegValue{}, os.ErrPermission
	}
	return s.MemoryProvider.ReadValue(root, subkey, name)
}

func TestReadRegDWORDEdgesAndTypeSafety(t *testing.T) {
	mp := winplat.NewMemoryProvider()
	mp.SetRegValue(winplat.HKLM, `SOFTWARE\Test`, "Dword", winplat.RegValue{Type: winplat.RegDWORD, DWORD: 42})
	mp.SetRegValue(winplat.HKLM, `SOFTWARE\Test`, "QwordOK", winplat.RegValue{Type: winplat.RegQWORD, QWORD: 100})
	mp.SetRegValue(winplat.HKLM, `SOFTWARE\Test`, "QwordBig", winplat.RegValue{Type: winplat.RegQWORD, QWORD: uint64(math.MaxUint32) + 1})
	mp.SetRegValue(winplat.HKLM, `SOFTWARE\Test`, "StrOK", winplat.RegValue{Type: winplat.RegSZ, StringVal: " 7 "})
	mp.SetRegValue(winplat.HKLM, `SOFTWARE\Test`, "StrBad", winplat.RegValue{Type: winplat.RegSZ, StringVal: "enabled"})
	mp.SetRegValue(winplat.HKLM, `SOFTWARE\Test`, "ExpOK", winplat.RegValue{Type: winplat.RegExpandSZ, StringVal: "9"})
	mp.SetRegValue(winplat.HKLM, `SOFTWARE\Test`, "Binary", winplat.RegValue{Type: winplat.RegBinary, Bytes: []byte{1, 2}})
	sp := selectiveDeniedProvider{MemoryProvider: mp, deniedName: "Denied"}

	if v, _, err := readRegDWORD(mp, [][3]string{{winplat.HKLM, `SOFTWARE\Test`, "Dword"}}); err != nil || v != 42 {
		t.Errorf("Dword = (%d, %v), want (42, nil)", v, err)
	}
	if v, _, err := readRegDWORD(mp, [][3]string{{winplat.HKLM, `SOFTWARE\Test`, "QwordOK"}}); err != nil || v != 100 {
		t.Errorf("QwordOK = (%d, %v), want (100, nil)", v, err)
	}
	if _, _, err := readRegDWORD(mp, [][3]string{{winplat.HKLM, `SOFTWARE\Test`, "QwordBig"}}); err == nil {
		t.Error("expected overflow error for QwordBig")
	}
	if v, _, err := readRegDWORD(mp, [][3]string{{winplat.HKLM, `SOFTWARE\Test`, "StrOK"}}); err != nil || v != 7 {
		t.Errorf("StrOK = (%d, %v), want (7, nil)", v, err)
	}
	if v, _, err := readRegDWORD(mp, [][3]string{{winplat.HKLM, `SOFTWARE\Test`, "ExpOK"}}); err != nil || v != 9 {
		t.Errorf("ExpOK = (%d, %v), want (9, nil)", v, err)
	}

	// Regression: non-numeric REG_SZ and non-numeric types must NOT silently return 0, nil.
	if v, _, err := readRegDWORD(mp, [][3]string{{winplat.HKLM, `SOFTWARE\Test`, "StrBad"}}); err == nil {
		t.Errorf("StrBad = (%d, nil), want parse error", v)
	}
	if v, _, err := readRegDWORD(mp, [][3]string{{winplat.HKLM, `SOFTWARE\Test`, "Binary"}}); err == nil {
		t.Errorf("Binary = (%d, nil), want unsupported type error", v)
	}
	// Fallback to next candidate when first candidate is malformed.
	if v, _, err := readRegDWORD(mp, [][3]string{
		{winplat.HKLM, `SOFTWARE\Test`, "StrBad"},
		{winplat.HKLM, `SOFTWARE\Test`, "Dword"},
	}); err != nil || v != 42 {
		t.Errorf("fallback after StrBad = (%d, %v), want (42, nil)", v, err)
	}
	// Access-denied takes precedence over not-found.
	if _, _, err := readRegDWORD(sp, [][3]string{
		{winplat.HKLM, `SOFTWARE\Test`, "Missing"},
		{winplat.HKLM, `SOFTWARE\Test`, "Denied"},
	}); !errors.Is(err, os.ErrPermission) {
		t.Errorf("Denied precedence err = %v, want os.ErrPermission", err)
	}
}

func TestReadRegMultiStringEdges(t *testing.T) {
	mp := winplat.NewMemoryProvider()
	mp.SetRegValue(winplat.HKLM, `SOFTWARE\Test`, "Multi", winplat.RegValue{Type: winplat.RegMultiSZ, MultiString: []string{"a", "b"}})
	mp.SetRegValue(winplat.HKLM, `SOFTWARE\Test`, "Delim", winplat.RegValue{Type: winplat.RegSZ, StringVal: "a, b; c\nd\r\n e "})
	mp.SetRegValue(winplat.HKLM, `SOFTWARE\Test`, "Empty", winplat.RegValue{Type: winplat.RegSZ, StringVal: "   "})

	if got, _, err := readRegMultiString(mp, winplat.HKLM, `SOFTWARE\Test`, "Multi"); err != nil || len(got) != 2 || got[0] != "a" {
		t.Errorf("Multi = (%v, %v)", got, err)
	}
	if got, _, err := readRegMultiString(mp, winplat.HKLM, `SOFTWARE\Test`, "Delim"); err != nil || len(got) != 5 || got[4] != "e" {
		t.Errorf("Delim = (%v, %v)", got, err)
	}
	if got, _, err := readRegMultiString(mp, winplat.HKLM, `SOFTWARE\Test`, "Empty"); err != nil || got != nil {
		t.Errorf("Empty = (%v, %v), want (nil, nil)", got, err)
	}
	if _, _, err := readRegMultiString(mp, winplat.HKLM, `SOFTWARE\Test`, "Missing"); err == nil {
		t.Error("expected error for missing value")
	}
}

func TestExtractServiceExecutablePath(t *testing.T) {
	cases := []struct {
		name string
		raw  string
		want string
	}{
		{"empty", "   ", ""},
		{"quoted with spaces", `"C:\Program Files\My App\svc.exe" --flag`, `C:\Program Files\My App\svc.exe`},
		{"unterminated leading quote", `"C:\Program Files\My App\svc.exe`, `C:\Program Files\My App\svc.exe`},
		{"unterminated quote with flag", `"C:\Program Files\My App\svc.exe --flag`, `C:\Program Files\My App\svc.exe`},
		{"standard unquoted", `C:\Windows\System32\svchost.exe -k netsvcs`, `C:\Windows\System32\svchost.exe`},
		{"uppercase exe", `C:\Tools\AGENT.EXE	--run`, `C:\Tools\AGENT.EXE`},
		{"embedded dot-exe in dir", `C:\Tools\foo.exe-dir\svc.exe --arg`, `C:\Tools\foo.exe-dir\svc.exe`},
		{"embedded dot-exe in prefix", `C:\Tools\app.exe.bak\agent.exe`, `C:\Tools\app.exe.bak\agent.exe`},
		{"no exe with space", `C:\Tools\wrapper --run`, `C:\Tools\wrapper`},
		{"bare path", `C:\Tools\wrapper`, `C:\Tools\wrapper`},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := extractServiceExecutablePath(tc.raw); got != tc.want {
				t.Errorf("extractServiceExecutablePath(%q) = %q, want %q", tc.raw, got, tc.want)
			}
		})
	}
}

func TestIsStandardSystemDLLRef(t *testing.T) {
	cases := []struct {
		dll  string
		want bool
	}{
		{"", true},
		{"   ", true},
		{"sclogon.dll", true},
		{`%SystemRoot%\System32\cryptdll.dll`, true},
		{`C:\Windows\System32\winsta.dll`, true},
		{`%WINDIR%\System32\sub\helper.dll`, true},
		{`C:\Temp\evil.dll`, false},
		// Regression: traversal out of System32 must never be treated as standard.
		{`C:\Windows\System32\..\..\Temp\evil.dll`, false},
		{`%SystemRoot%\System32\..\evil.dll`, false},
		{`C:\Windows\System32\..`, false},
		{`C:\Windows\System32/../../Temp/evil.dll`, false},
	}
	for _, tc := range cases {
		if got := isStandardSystemDLLRef(tc.dll); got != tc.want {
			t.Errorf("isStandardSystemDLLRef(%q) = %v, want %v", tc.dll, got, tc.want)
		}
	}
}

func TestParseFlexibleDateAndASRAction(t *testing.T) {
	dates := []struct {
		in   string
		ok   bool
		year int
	}{
		{"", false, 0},
		{"not-a-date", false, 0},
		{"2026-04-01T12:30:00Z", true, 2026},
		{"2025-11-15 08:00:00", true, 2025},
		{"2025-10-05", true, 2025},
		{"03/14/2025", true, 2025},
		{"3/4/2025", true, 2025},
		{"20250921", true, 2025},
	}
	for _, tc := range dates {
		got, ok := parseFlexibleDate(tc.in)
		if ok != tc.ok || (ok && got.Year() != tc.year) {
			t.Errorf("parseFlexibleDate(%q) = (%v, %v), want ok=%v year=%d", tc.in, got, ok, tc.ok, tc.year)
		}
	}

	actions := map[uint32]string{0: "disabled", 1: "block", 2: "audit", 6: "warn", 99: "disabled"}
	for code, want := range actions {
		if got := asrActionString(code); got != want {
			t.Errorf("asrActionString(%d) = %q, want %q", code, got, want)
		}
	}
}

func TestCollectPatchAge(t *testing.T) {
	now := time.Date(2026, 4, 20, 12, 0, 0, 0, time.UTC)
	c := PlatformBootCollector{Provider: winplat.NewMemoryProvider()}

	// No timestamps -> unknown.
	var b1 domain.Batch
	c.collectPatchAge(&b1, "host-1", c.Descriptor().ID, now)
	if len(b1.Observations) != 1 || b1.Observations[0].State != domain.Unknown {
		t.Fatalf("empty patch age = %+v, want single Unknown observation", b1.Observations)
	}

	// WU timestamp newer than hotfix -> uses WU age (5 days).
	mp := winplat.NewMemoryProvider()
	mp.HotFixes = []winplat.HotFixInfo{{HotFixID: "KB5001", InstalledOn: "04/01/2026"}}
	mp.SetRegValue(winplat.HKLM, `SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\Results\Install`, "LastSuccessTime", winplat.RegValue{Type: winplat.RegSZ, StringVal: "2026-04-15 12:00:00"})
	c2 := PlatformBootCollector{Provider: mp}
	var b2 domain.Batch
	c2.collectPatchAge(&b2, "host-1", c2.Descriptor().ID, now)
	if len(b2.Observations) != 1 || b2.Observations[0].Value != "5" {
		t.Fatalf("WU newer patch age = %+v, want 5 days", b2.Observations)
	}

	// Future timestamp clamped to 0.
	mp.HotFixes = []winplat.HotFixInfo{{HotFixID: "KB9999", InstalledOn: "2026-04-25"}}
	var b3 domain.Batch
	c2.collectPatchAge(&b3, "host-1", c2.Descriptor().ID, now)
	if len(b3.Observations) != 1 || b3.Observations[0].Value != "0" {
		t.Fatalf("future patch age = %+v, want 0 days", b3.Observations)
	}
}

func TestWinFileHelpers(t *testing.T) {
	f := toDomainWinFile("host-1", "", winplat.FileEntry{
		Path:  `C:\Program Files\App\`,
		IsDir: true,
		RawSD: []byte{1, 2, 3},
	}, "S-1-5-18")
	if f.Kind != "directory" || f.ACL != domain.Observed || f.OwnerPrincipal == nil || f.OwnerPrincipal.ID != "S-1-5-18" {
		t.Errorf("toDomainWinFile(observed) = %+v", f)
	}
	f2 := toDomainWinFile("host-1", "config", winplat.FileEntry{Path: `C:\App\cfg.ini`}, "")
	if f2.Kind != "config" || f2.ACL != domain.Unknown || f2.OwnerPrincipal != nil {
		t.Errorf("toDomainWinFile(unknown) = %+v", f2)
	}
	if got := winDirBaseName(`C:\Windows\System32\drivers`); got != "drivers" {
		t.Errorf("winDirBaseName(backslash) = %q, want drivers", got)
	}
	if got := winDirBaseName(`foo/bar`); got != "bar" {
		t.Errorf("winDirBaseName(slash) = %q, want bar", got)
	}
}

func TestExploitProtectionDeniedSEHOPStaysUnknown(t *testing.T) {
	mp := winplat.NewMemoryProvider()
	const kernelKey = `SYSTEM\CurrentControlSet\Control\Session Manager\kernel`
	mp.SetRegValue(winplat.HKLM, kernelKey, "MitigationOptions", winplat.RegValue{Type: winplat.RegQWORD, QWORD: 0x1})
	sp := selectiveDeniedProvider{MemoryProvider: mp, deniedName: "DisableExceptionChainValidation"}

	c := WorkstationPolicyStorageCollector{Provider: sp, HostID: "h"}
	var b domain.Batch
	c.collectExecutionHardening(&b, "h", time.Date(2026, 4, 20, 12, 0, 0, 0, time.UTC))

	for _, o := range b.Observations {
		if o.Key == "win.exec.exploit_protection_hardened" {
			if o.State != domain.Unknown {
				t.Fatalf("exploit_protection_hardened = (%s, %q), want Unknown when SEHOP key is access-denied", o.State, o.Value)
			}
			return
		}
	}
	t.Fatal("missing win.exec.exploit_protection_hardened observation")
}

func TestIsLoopbackAddrAndDockerConfigExposure(t *testing.T) {
	// isLoopbackAddr must validate real IP addresses, not "127." string prefixes.
	for _, tc := range []struct {
		addr string
		want bool
	}{
		{"127.0.0.1", true},
		{"127.0.0.2", true},
		{"::1", true},
		{"[::1]", true},
		{"::ffff:127.0.0.1", true},
		{"0.0.0.0", false},
		{"127.evil.example.com", false},
		{"127.0.0.999", false},
		{"", false},
	} {
		if got := isLoopbackAddr(tc.addr); got != tc.want {
			t.Errorf("isLoopbackAddr(%q) = %v, want %v", tc.addr, got, tc.want)
		}
	}

	// Collect through WorkloadsVirtAccountsCollector to exercise daemon.json parsing end-to-end.
	const dockerCfgPath = `C:\ProgramData\docker\config\daemon.json`
	cases := []struct {
		name string
		cfg  string
		want string
	}{
		{
			name: "loopback and wildcard together must detect exposure",
			cfg:  `{"hosts": ["tcp://127.0.0.1:2375", "tcp://0.0.0.0:2375"]}`,
			want: "true",
		},
		{
			name: "ipv6 loopback only is not exposed",
			cfg:  `{"hosts": ["tcp://[::1]:2375"]}`,
			want: "false",
		},
		{
			name: "localhost only is not exposed",
			cfg:  `{"hosts": ["tcp://localhost:2375"]}`,
			want: "false",
		},
		{
			name: "empty host wildcard tcp://:2375 is exposed",
			cfg:  `{"hosts": ["tcp://:2375"]}`,
			want: "true",
		},
		{
			name: "named pipe and loopback only is not exposed",
			cfg:  `{"hosts": ["npipe:////./pipe/docker_engine", "tcp://127.0.0.1:2375"]}`,
			want: "false",
		},
		{
			name: "malformed json referencing :2375 fails conservative",
			cfg:  `{ "hosts": [ "tcp://0.0.0.0:2375" `,
			want: "true",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			mp := winplat.NewMemoryProvider()
			mp.Services = []winplat.ServiceInfo{{Name: "docker", CurrentState: 4}}
			mp.SetFileContent(dockerCfgPath, []byte(tc.cfg))
			b := WorkloadsVirtAccountsCollector{Provider: mp, HostID: "h", Now: func() time.Time { return time.Date(2026, 4, 20, 12, 0, 0, 0, time.UTC) }}.Collect(context.Background())
			for _, o := range b.Observations {
				if o.Key == "win.wkl.docker.unauth_tcp_exposed" {
					if o.State != domain.Observed || o.Value != tc.want {
						t.Fatalf("unauth_tcp_exposed = (%s, %q), want (observed, %q)", o.State, o.Value, tc.want)
					}
					return
				}
			}
			t.Fatal("missing win.wkl.docker.unauth_tcp_exposed")
		})
	}
}

func TestDockerHyperVIsolationAppCertAndWinRMSubkey(t *testing.T) {
	now := time.Date(2026, 4, 20, 12, 0, 0, 0, time.UTC)

	// 1. docker daemon.json Hyper-V isolation must inspect exec-opts, not raw text.
	const dockerCfgPath = `C:\ProgramData\docker\config\daemon.json`
	mp1 := winplat.NewMemoryProvider()
	mp1.Services = []winplat.ServiceInfo{{Name: "docker", CurrentState: 4}}
	mp1.SetFileContent(dockerCfgPath, []byte(`{"debug": false, "labels": ["note=isolation=hyperv"]}`))
	b1 := WorkloadsVirtAccountsCollector{Provider: mp1, HostID: "h", Now: func() time.Time { return now }}.Collect(context.Background())
	for _, o := range b1.Observations {
		if o.Key == "win.virt.container_hyperv_isolation" {
			if o.State != domain.Observed || o.Value != "false" {
				t.Errorf("label text mentioning isolation=hyperv gave (%s, %q), want (observed, \"false\")", o.State, o.Value)
			}
		}
	}

	mp1b := winplat.NewMemoryProvider()
	mp1b.Services = []winplat.ServiceInfo{{Name: "docker", CurrentState: 4}}
	mp1b.SetFileContent(dockerCfgPath, []byte(`{"exec-opts": ["isolation = HyperV"]}`))
	b1b := WorkloadsVirtAccountsCollector{Provider: mp1b, HostID: "h", Now: func() time.Time { return now }}.Collect(context.Background())
	for _, o := range b1b.Observations {
		if o.Key == "win.virt.container_hyperv_isolation" {
			if o.State != domain.Observed || o.Value != "true" {
				t.Errorf("exec-opts isolation=HyperV gave (%s, %q), want (observed, \"true\")", o.State, o.Value)
			}
		}
	}

	// 2. AppCertDlls REG_MULTI_SZ value must be counted as tampered.
	const appCertKey = `SYSTEM\CurrentControlSet\Control\Session Manager\AppCertDlls`
	mp2 := winplat.NewMemoryProvider()
	mp2.SetRegValue(winplat.HKLM, appCertKey, "EvilMulti", winplat.RegValue{Type: winplat.RegMultiSZ, MultiString: []string{`C:\temp\evil.dll`}})
	var b2 domain.Batch
	PersistenceIntegritySSHCollector{Provider: mp2, HostID: "h"}.collectKnownAndAppCertDLLs(&b2, "h", now)
	if len(b2.Observations) != 1 || b2.Observations[0].Value != "1" {
		t.Errorf("AppCertDlls REG_MULTI_SZ gave %+v, want count \"1\"", b2.Observations)
	}

	// 3. WinRM listener subkey token parsing.
	if !isWinRMHTTPListenerSubkey("Address=*,Transport=HTTP") {
		t.Error("expected Address=*,Transport=HTTP to be detected as HTTP listener")
	}
	if !isWinRMHTTPListenerSubkey("Address=*,Transport=HTTP,Transport=HTTPS") {
		t.Error("expected combined HTTP+HTTPS listener subkey to be detected as HTTP listener")
	}
	if isWinRMHTTPListenerSubkey("Address=*,Transport=HTTPS") {
		t.Error("expected Address=*,Transport=HTTPS not to be flagged as HTTP listener")
	}
}

func TestExploitProtectionCorruptSEHOPStaysUnknown(t *testing.T) {
	mp := winplat.NewMemoryProvider()
	const kernelKey = `SYSTEM\CurrentControlSet\Control\Session Manager\kernel`
	mp.SetRegValue(winplat.HKLM, kernelKey, "MitigationOptions", winplat.RegValue{Type: winplat.RegQWORD, QWORD: 0x1})
	mp.SetRegValue(winplat.HKLM, kernelKey, "DisableExceptionChainValidation", winplat.RegValue{Type: 3 /* REG_BINARY */, Bytes: []byte{0x01}})

	c := WorkstationPolicyStorageCollector{Provider: mp, HostID: "h"}
	var b domain.Batch
	c.collectExecutionHardening(&b, "h", time.Date(2026, 4, 20, 12, 0, 0, 0, time.UTC))

	for _, o := range b.Observations {
		if o.Key == "win.exec.exploit_protection_hardened" {
			if o.State != domain.Unknown {
				t.Fatalf("exploit_protection_hardened = (%s, %q), want Unknown when SEHOP key has unsupported type", o.State, o.Value)
			}
			return
		}
	}
	t.Fatal("missing win.exec.exploit_protection_hardened observation")
}

type wrappedErrProvider struct {
	*winplat.MemoryProvider
	deniedName string
	wrapKey    string
	wrapErr    error
}

func (w wrappedErrProvider) ReadValue(root, subkey, name string) (winplat.RegValue, error) {
	if name == w.deniedName {
		return winplat.RegValue{}, errors.New("access is denied")
	}
	return w.MemoryProvider.ReadValue(root, subkey, name)
}

func (w wrappedErrProvider) EnumValues(root, subkey string) ([]winplat.RegValue, error) {
	if w.wrapKey != "" && subkey == w.wrapKey {
		return nil, w.wrapErr
	}
	return w.MemoryProvider.EnumValues(root, subkey)
}

func TestAppInitDeniedAndWrappedRebootNotFound(t *testing.T) {
	now := time.Date(2026, 4, 20, 12, 0, 0, 0, time.UTC)
	const (
		win32Key  = `SOFTWARE\Microsoft\Windows NT\CurrentVersion\Windows`
		rebootKey = `SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired`
	)
	mp := winplat.NewMemoryProvider()
	mp.SetRegValue(winplat.HKLM, win32Key, "LoadAppInit_DLLs", winplat.RegValue{Type: winplat.RegDWORD, DWORD: 0})
	p := wrappedErrProvider{
		MemoryProvider: mp,
		deniedName:     "AppInit_DLLs",
		wrapKey:        rebootKey,
		wrapErr:        fmt.Errorf("open key: %w", winplat.ErrNotFound),
	}

	b := HardeningStorageServicesCollector{Provider: p, HostID: "h", Now: func() time.Time { return now }}.Collect(context.Background())
	byKey := map[string]domain.Observation{}
	for _, o := range b.Observations {
		byKey[o.Key] = o
	}
	if o := byKey["win.pers.appinit_dlls_disabled"]; o.State != domain.Unknown {
		t.Errorf("appinit_dlls_disabled with denied AppInit_DLLs = (%s, %q), want Unknown", o.State, o.Value)
	}
	if o := byKey["win.pkg.pending_security_reboot"]; o.State != domain.Observed || o.Value != "false" {
		t.Errorf("pending_security_reboot with wrapped ErrNotFound = (%s, %q), want (observed, \"false\")", o.State, o.Value)
	}
}

func TestIsBroadDefenderExclusionAccuracy(t *testing.T) {
	broad := []string{
		"*",
		"**",
		`C:\`,
		`D:\`,
		`E:\`,
		`C:/`,
		`C:\*`,
		`C:\Windows`,
		`C:\Windows\*`,
		`C:/Windows/`,
		`C:\Windows\System32`,
		`C:\Users`,
		`C:\Users\*`,
		`C:\ProgramData`,
		`C:\Temp`,
		`C:\Windows\Temp`,
		`%SystemRoot%`,
		`%UserProfile%`,
		`%TEMP%`,
		`*.js`,
		`*.exe`,
		`*.dll`,
		`*.ps1`,
		`*.bat`,
		`*.msi`,
		`*.vbs`,
		`*.docx`,
	}
	for _, ex := range broad {
		if !isBroadDefenderExclusion(ex) {
			t.Errorf("isBroadDefenderExclusion(%q) = false, want true", ex)
		}
	}

	narrow := []string{
		"",
		"   ",
		`C:\Program Files\Vendor\App\cache`,
		`C:\Users\alice\src\myproj\build`,
		`C:\Program Files\Vendor\App\*.log`,
		`*.customlongextension`,
	}
	for _, ex := range narrow {
		if isBroadDefenderExclusion(ex) {
			t.Errorf("isBroadDefenderExclusion(%q) = true, want false", ex)
		}
	}
}
