package windows

import (
	"bytes"
	"errors"
	"testing"
	"time"
)

func TestIsBlockedRegistryPath(t *testing.T) {
	blocked := [][2]string{
		{HKLM, "SAM"},
		{HKLM, `SAM\Domains\Account\Users`},
		{"HKEY_LOCAL_MACHINE", `sam/domains`},
		{HKLM, "SECURITY"},
		{HKLM, `SECURITY\Policy\Secrets`},
		{HKLM, `SECURITY\Cache`},
		{HKLM, `SYSTEM\CurrentControlSet\Control\Lsa\Secrets`},
		{HKLM, `SYSTEM\ControlSet001\Control\Lsa\Secrets\NL$KM`},
		{HKLM, `SYSTEM\CurrentControlSet\Control\Lsa\JD`},
		{HKLM, `SYSTEM\CurrentControlSet\Control\Lsa\Skew1`},
		{HKLM, `SYSTEM\CurrentControlSet\Control\Lsa\GBG`},
		{HKLM, `SYSTEM\CurrentControlSet\Control\Lsa\Data`},
		{HKLM, `SYSTEM\CurrentControlSet\Control\Lsa\Policy\Secrets`},
		{HKLM, `SYSTEM\CurrentControlSet\Control\Lsa\Policy\PolSecretEncryptionKey`},
	}
	for _, tc := range blocked {
		if !IsBlockedRegistryPath(tc[0], tc[1]) {
			t.Errorf("IsBlockedRegistryPath(%q, %q) = false, want true", tc[0], tc[1])
		}
	}

	allowed := [][2]string{
		{HKLM, `SYSTEM\CurrentControlSet\Control\Lsa`},
		{HKLM, `SYSTEM\CurrentControlSet\Control\Lsa\RunAsPPL`},
		{HKLM, `SOFTWARE\Microsoft\Windows NT\CurrentVersion`},
		{HKLM, `SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters`},
		{HKCU, `SOFTWARE\Microsoft\Windows\CurrentVersion\Lxss`},
		{HKCU, "SAM"},
		{HKLM, ""},
		{HKLM, `SYSTEM\ControlSetABC\Control\Lsa\Secrets`},
	}
	for _, tc := range allowed {
		if IsBlockedRegistryPath(tc[0], tc[1]) {
			t.Errorf("IsBlockedRegistryPath(%q, %q) = true, want false", tc[0], tc[1])
		}
	}
}

func TestNormalizeRegRoot(t *testing.T) {
	cases := map[string]string{
		"HKEY_LOCAL_MACHINE":  HKLM,
		"hklm":                HKLM,
		"HKEY_CURRENT_USER":   HKCU,
		"HKEY_CLASSES_ROOT":   HKCR,
		"HKEY_USERS":          HKU,
		"HKEY_CURRENT_CONFIG": HKCC,
		"custom":              "CUSTOM",
	}
	for in, want := range cases {
		if got := NormalizeRegRoot(in); got != want {
			t.Errorf("NormalizeRegRoot(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestCleanWinPath(t *testing.T) {
	cases := []struct {
		in   string
		want string
	}{
		{"", ""},
		{`c:/Windows//System32\..\System32\.\cmd.exe`, `C:\Windows\System32\cmd.exe`},
		{`\\?\C:\Program Files\App\svc.exe`, `C:\Program Files\App\svc.exe`},
		{`\??\C:\Windows\System32\drivers\foo.sys`, `C:\Windows\System32\drivers\foo.sys`},
		{`\\?\UNC\server\share\dir\..\file.txt`, `\\server\share\file.txt`},
		{`\\server\share\..\..\..\escape.txt`, `\\server\share\escape.txt`},
		{`C:\`, `C:\`},
		{`C:\..\..\Windows`, `C:\Windows`},
		{`\Windows\System32`, `\Windows\System32`},
		{`foo\bar\..\baz`, `foo\baz`},
		{`..`, `..`},
		{`.`, `.`},
		{`C:relative\dir`, `C:\relative\dir`},
	}
	for _, tc := range cases {
		if got := CleanWinPath(tc.in); got != tc.want {
			t.Errorf("CleanWinPath(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
}

func TestIsSystemRoot(t *testing.T) {
	yes := []string{
		`C:\Windows`,
		`c:\windows\System32\svchost.exe`,
		`D:/Windows/SysWOW64/cmd.exe`,
		`%SystemRoot%\System32\lsass.exe`,
		`%WINDIR%`,
		`\SystemRoot\System32\drivers\ntfs.sys`,
	}
	for _, p := range yes {
		if !IsSystemRoot(p) {
			t.Errorf("IsSystemRoot(%q) = false, want true", p)
		}
	}

	no := []string{
		"",
		`C:\WindowsOld\cmd.exe`,
		`C:\Program Files\App\app.exe`,
		`\\server\share\Windows`,
		`Windows\System32`,
	}
	for _, p := range no {
		if IsSystemRoot(p) {
			t.Errorf("IsSystemRoot(%q) = true, want false", p)
		}
	}
}

func TestServicePathHelpers(t *testing.T) {
	extractCases := []struct {
		cmd      string
		wantPath string
		unquoted bool
	}{
		{``, ``, false},
		{`"C:\Program Files\Vendor App\svc.exe" --daemon`, `C:\Program Files\Vendor App\svc.exe`, false},
		{`"C:\Program Files\Unclosed\svc.exe`, `C:\Program Files\Unclosed\svc.exe`, false},
		{`C:\Program Files\Vendor App\svc.exe -k netsvcs`, `C:\Program Files\Vendor App\svc.exe`, true},
		{`C:\Windows\System32\svchost.exe -k LocalServiceNetworkRestricted`, `C:\Windows\System32\svchost.exe`, false},
		{`\SystemRoot\System32\drivers\tcpip.sys`, `C:\Windows\System32\drivers\tcpip.sys`, false},
		{`\??\C:\Windows\System32\drivers\my.sys`, `C:\Windows\System32\drivers\my.sys`, false},
		{`%SystemRoot%\System32\services.exe`, `C:\Windows\System32\services.exe`, false},
		{`%WINDIR%\System32\spoolsv.exe`, `C:\Windows\System32\spoolsv.exe`, false},
		{`System32\drivers\volmgr.sys`, `C:\Windows\System32\drivers\volmgr.sys`, false},
		{`SysWOW64\helper.exe /run`, `C:\Windows\SysWOW64\helper.exe`, false},
		{`C:\Program Files\My App\daemon -flag`, `C:\Program`, true},
		{`C:\Tools\myservice --port 8080`, `C:\Tools\myservice`, false},
		{`C:\Tools\standalone`, `C:\Tools\standalone`, false},
	}

	for _, tc := range extractCases {
		if got := ExtractServiceBinaryPath(tc.cmd); got != tc.wantPath {
			t.Errorf("ExtractServiceBinaryPath(%q) = %q, want %q", tc.cmd, got, tc.wantPath)
		}
		if got := IsUnquotedServicePath(tc.cmd); got != tc.unquoted {
			t.Errorf("IsUnquotedServicePath(%q) = %v, want %v", tc.cmd, got, tc.unquoted)
		}
	}
}

func TestMemoryProvider(t *testing.T) {
	mp := NewMemoryProvider()
	mp.OS = OSInfo{
		ProductName:  "Windows 11 Pro",
		MajorVersion: 10,
		MinorVersion: 0,
		BuildNumber:  22631,
		UBR:          4169,
		Hostname:     "WORKSTATION01",
	}
	if got := mp.OS.FormatBuildString(); got != "10.0.22631.4169" {
		t.Errorf("FormatBuildString = %q", got)
	}
	noUBR := OSInfo{MajorVersion: 10, MinorVersion: 0, BuildNumber: 20348}
	if got := noUBR.FormatBuildString(); got != "10.0.20348" {
		t.Errorf("FormatBuildString(no UBR) = %q", got)
	}

	// Registry 64-bit and 32-bit views + blocklist enforcement.
	mp.SetRegValue(HKLM, `SOFTWARE\Vendor\App1`, "Version", RegValue{Type: RegSZ, StringVal: "1.2.3"})
	mp.SetRegValue(HKLM, `SOFTWARE\Vendor\App1`, "Flags", RegValue{Type: RegDWORD, DWORD: 7})
	mp.SetRegValue(HKLM, `SOFTWARE\Vendor\App2`, "List", RegValue{Type: RegMultiSZ, MultiString: []string{"a", "b"}})
	mp.SetRegValue(HKLM, `SOFTWARE\Vendor\App2`, "Blob", RegValue{Type: RegBinary, Bytes: []byte{1, 2, 3}})
	mp.SetRegValue32(HKLM, `SOFTWARE\Vendor\App32`, "Version", RegValue{Type: RegSZ, StringVal: "0.9"})
	mp.SetRegKeySD(HKLM, `SOFTWARE\Vendor\App1`, []byte{1, 0, 4, 0x80})

	v64, err := mp.ReadValue("HKEY_LOCAL_MACHINE", `software/vendor/app1`, "Version")
	if err != nil || v64.StringVal != "1.2.3" {
		t.Fatalf("ReadValue = (%+v, %v)", v64, err)
	}
	if _, err := mp.ReadValue(HKLM, `SOFTWARE\Vendor\Missing`, "X"); !errors.Is(err, ErrNotFound) {
		t.Errorf("missing ReadValue err = %v, want ErrNotFound", err)
	}
	if _, err := mp.ReadValue(HKLM, `SAM\Domains`, "F"); !errors.Is(err, ErrBlockedRegistryPath) {
		t.Errorf("blocked ReadValue err = %v, want ErrBlockedRegistryPath", err)
	}
	if _, err := mp.ReadValue32(HKLM, `SECURITY\Cache`, "NL$1"); !errors.Is(err, ErrBlockedRegistryPath) {
		t.Errorf("blocked ReadValue32 err = %v", err)
	}
	if _, err := mp.EnumSubkeys(HKLM, `SYSTEM\CurrentControlSet\Control\Lsa\Secrets`); !errors.Is(err, ErrBlockedRegistryPath) {
		t.Errorf("blocked EnumSubkeys err = %v", err)
	}
	if _, err := mp.EnumValues(HKLM, `SECURITY`); !errors.Is(err, ErrBlockedRegistryPath) {
		t.Errorf("blocked EnumValues err = %v", err)
	}
	if _, err := mp.GetKeySD(HKLM, `SAM`); !errors.Is(err, ErrBlockedRegistryPath) {
		t.Errorf("blocked GetKeySD err = %v", err)
	}

	v32, err := mp.ReadValue32(HKLM, `SOFTWARE\Vendor\App32`, "Version")
	if err != nil || v32.StringVal != "0.9" {
		t.Fatalf("ReadValue32 = (%+v, %v)", v32, err)
	}
	if _, err := mp.ReadValue32(HKLM, `SOFTWARE\Vendor\App1`, "Version"); !errors.Is(err, ErrNotFound) {
		t.Errorf("64-bit key unexpectedly visible in 32-bit view")
	}

	subs, err := mp.EnumSubkeys(HKLM, `SOFTWARE\Vendor`)
	if err != nil || len(subs) != 2 || subs[0] != "App1" || subs[1] != "App2" {
		t.Fatalf("EnumSubkeys = (%v, %v)", subs, err)
	}
	subs32, err := mp.EnumSubkeys32(HKLM, `SOFTWARE\Vendor`)
	if err != nil || len(subs32) != 1 || subs32[0] != "App32" {
		t.Fatalf("EnumSubkeys32 = (%v, %v)", subs32, err)
	}
	emptySubs, err := mp.EnumSubkeys(HKLM, `SOFTWARE\DoesNotExist`)
	if err != nil || len(emptySubs) != 0 {
		t.Fatalf("empty EnumSubkeys = (%v, %v)", emptySubs, err)
	}

	vals, err := mp.EnumValues(HKLM, `SOFTWARE\Vendor\App1`)
	if err != nil || len(vals) != 2 || vals[0].Name != "Flags" || vals[1].Name != "Version" {
		t.Fatalf("EnumValues = (%+v, %v)", vals, err)
	}

	sd, err := mp.GetKeySD(HKLM, `SOFTWARE\Vendor\App1`)
	if err != nil || !bytes.Equal(sd, []byte{1, 0, 4, 0x80}) {
		t.Fatalf("GetKeySD = (%v, %v)", sd, err)
	}
	if _, err := mp.GetKeySD(HKLM, `SOFTWARE\Vendor\NoSD`); !errors.Is(err, ErrNotFound) {
		t.Errorf("missing GetKeySD err = %v", err)
	}

	// Filesystem methods.
	now := time.Now().UTC().Truncate(time.Second)
	mp.AddFile(FileEntry{Path: `C:\Apps`, IsDir: true, ModTime: now})
	mp.AddFile(FileEntry{Path: `C:\Apps\tool.exe`, Size: 128, ModTime: now, RawSD: []byte{0xAA, 0xBB}})
	mp.AddFile(FileEntry{Path: `C:\Apps\readme.txt`, Size: 10, ModTime: now})
	mp.AddFile(FileEntry{Path: `C:\Apps\sub\nested.dll`, Size: 50, ModTime: now})
	mp.SetFileContent(`C:\Apps\readme.txt`, []byte("0123456789"))

	st, err := mp.StatFile(`c:/apps/tool.exe`)
	if err != nil || st.Name != "tool.exe" || st.Size != 128 {
		t.Fatalf("StatFile = (%+v, %v)", st, err)
	}
	if _, err := mp.StatFile(`C:\Missing`); !errors.Is(err, ErrNotFound) {
		t.Errorf("missing StatFile err = %v", err)
	}
	entries, err := mp.ReadDir(`C:\Apps`, 10)
	if err != nil || len(entries) != 2 {
		t.Fatalf("ReadDir = (%+v, %v), want 2 direct children", entries, err)
	}
	limited, err := mp.ReadDir(`C:\Apps`, 1)
	if err != nil || len(limited) != 1 {
		t.Fatalf("ReadDir(limit=1) = (%+v, %v)", limited, err)
	}
	content, err := mp.ReadFileBounded(`C:\Apps\readme.txt`, 4)
	if err != nil || string(content) != "0123" {
		t.Fatalf("ReadFileBounded = (%q, %v)", string(content), err)
	}
	if _, err := mp.ReadFileBounded(`C:\Apps\missing.txt`, 4); !errors.Is(err, ErrNotFound) {
		t.Errorf("missing ReadFileBounded err = %v", err)
	}
	fsd, err := mp.GetFileSD(`C:\Apps\tool.exe`)
	if err != nil || !bytes.Equal(fsd, []byte{0xAA, 0xBB}) {
		t.Fatalf("GetFileSD = (%v, %v)", fsd, err)
	}
	if _, err := mp.GetFileSD(`C:\Apps\readme.txt`); !errors.Is(err, ErrNotFound) {
		t.Errorf("GetFileSD without SD err = %v", err)
	}

	// Services, Sockets, Processes, Apps, HotFixes, EventChannels, WSL, Snapshot.
	mp.Services = []ServiceInfo{{Name: "Spooler", BinaryPath: `C:\Windows\System32\spoolsv.exe`, RawSD: []byte{1, 2}}}
	mp.Sockets = []SocketEntry{{Protocol: "tcp", LocalAddr: "0.0.0.0", LocalPort: 445, State: "LISTEN", PID: 4}}
	mp.Processes = []ProcessInfo{{PID: 100, Name: "lsass.exe", Elevated: true}}
	mp.Apps = []InstalledApp{{Name: "7-Zip", Version: "24.08", Scope: "HKLM"}}
	mp.HotFixes = []HotFixInfo{{HotFixID: "KB5043076", Source: "CBS"}}
	mp.EventChannels = []EventChannelInfo{{Name: "Security", Enabled: true, MaxSizeBytes: 20971520}}
	mp.WSLDistros = []WSLDistroMeta{{GUID: "{abc}", Name: "Ubuntu", Version: 2, IsDefault: true}}

	snap, err := mp.Snapshot()
	if err != nil {
		t.Fatalf("Snapshot failed: %v", err)
	}
	if snap.OS.Hostname != "WORKSTATION01" || len(snap.Services) != 1 || len(snap.Sockets) != 1 ||
		len(snap.Processes) != 1 || len(snap.Apps) != 1 || len(snap.HotFixes) != 1 ||
		len(snap.EventChannels) != 1 || len(snap.WSLDistros) != 1 {
		t.Fatalf("Snapshot mismatch: %+v", snap)
	}
}
