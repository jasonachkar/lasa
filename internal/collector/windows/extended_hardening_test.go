package windows

import (
	"context"
	"testing"
	"time"

	"github.com/jasonachkar/lasa/internal/domain"
	winplat "github.com/jasonachkar/lasa/internal/platform/windows"
)

func TestExtendedHardeningCollectorEmptyAndPopulated(t *testing.T) {
	now := time.Date(2026, 12, 21, 12, 0, 0, 0, time.UTC)

	// 1. Empty MemoryProvider must produce zero Observed values (zero false PASS).
	empty := winplat.NewMemoryProvider()
	cEmpty := ExtendedHardeningCollector{Provider: empty, HostID: "win-empty", Now: func() time.Time { return now }}
	bEmpty := cEmpty.Collect(context.Background())
	if len(bEmpty.Observations) != 128 {
		t.Fatalf("expected 128 observations from ExtendedHardeningCollector, got %d", len(bEmpty.Observations))
	}
	for _, o := range bEmpty.Observations {
		if o.State == domain.Observed && o.Key != "win.aud.sysmon_running" {
			t.Errorf("empty provider must not fabricate Observed for %s (got %q)", o.Key, o.Value)
		}
	}

	// 2. Populated provider produces Observed results for registry/service keys.
	mp := winplat.NewMemoryProvider()
	setDW := func(sub, name string, v uint32) {
		mp.SetRegValue(winplat.HKLM, sub, name, winplat.RegValue{Type: winplat.RegDWORD, DWORD: v})
	}
	setStr := func(sub, name, v string) {
		mp.SetRegValue(winplat.HKLM, sub, name, winplat.RegValue{Type: winplat.RegSZ, StringVal: v})
	}
	setDW(`SOFTWARE\Policies\Microsoft\Windows Defender\Windows Defender Exploit Guard\ASR\Rules`, "7674BA52-37EB-4A4F-A9A1-F0F9A1619A2C", 1)
	setDW(`SOFTWARE\Policies\Microsoft\Windows Defender\MpEngine`, "MpCloudBlockLevel", 2)
	setDW(`SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System`, "ConsentPromptBehaviorUser", 0)
	setStr(`SOFTWARE\Policies\Microsoft\Windows\NetworkProvider\HardenedPaths`, `\\*\SYSVOL`, "RequireMutualAuthentication=1,RequireIntegrity=1")
	setDW(`SOFTWARE\Policies\Microsoft\Windows NT\Printers\PointAndPrint`, "RestrictDriverInstallationToAdministrators", 1)
	setDW(`SOFTWARE\Policies\Microsoft\FVE`, "EncryptionMethodWithXtsOs", 7)
	setDW(`SYSTEM\CurrentControlSet\Control\SecurityProviders\SCHANNEL\Ciphers\NULL`, "Enabled", 0)
	mp.Services = []winplat.ServiceInfo{{Name: "Sysmon64", CurrentState: 4}}

	cPop := ExtendedHardeningCollector{Provider: mp, HostID: "win-pop", Now: func() time.Time { return now }}
	bPop := cPop.Collect(context.Background())
	byKey := map[string]domain.Observation{}
	for _, o := range bPop.Observations {
		byKey[o.Key] = o
	}
	for k, want := range map[string]string{
		"win.def.asr_adobe_child_process":       "block",
		"win.def.cloud_block_level":             "2",
		"win.acct.uac_consent_prompt_user_deny": "true",
		"win.smb.unc_hardened_sysvol":           "true",
		"win.smb.print_restrict_driver_admin":   "true",
		"win.stor.bitlocker_os_xts_aes256":      "true",
		"win.tls.null_cipher_disabled":          "true",
		"win.aud.sysmon_running":                "true",
	} {
		o, ok := byKey[k]
		if !ok || o.State != domain.Observed || o.Value != want {
			t.Errorf("key %s = %+v, want Observed=%q", k, o, want)
		}
	}
}

func TestExtendedHardeningAccuracyRegressions(t *testing.T) {
	now := time.Date(2026, 12, 21, 12, 0, 0, 0, time.UTC)
	collect := func(mp *winplat.MemoryProvider) map[string]domain.Observation {
		b := ExtendedHardeningCollector{Provider: mp, HostID: "win-reg", Now: func() time.Time { return now }}.Collect(context.Background())
		out := make(map[string]domain.Observation, len(b.Observations))
		for _, o := range b.Observations {
			out[o.Key] = o
		}
		return out
	}

	const (
		uncPol   = `SOFTWARE\Policies\Microsoft\Windows\NetworkProvider\HardenedPaths`
		lanSrv   = `SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters`
		remPol   = `SOFTWARE\Policies\Microsoft\Windows\RemovableStorageDevices`
		winlogon = `SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon`
	)

	// 1. Hardened UNC path must reject substring lookalikes and handle whitespace.
	mp1 := winplat.NewMemoryProvider()
	mp1.SetRegValue(winplat.HKLM, uncPol, `\\*\SYSVOL`, winplat.RegValue{Type: winplat.RegSZ, StringVal: "NoRequireMutualAuthentication=1,RequireIntegrity=1"})
	mp1.SetRegValue(winplat.HKLM, uncPol, `\\*\NETLOGON`, winplat.RegValue{Type: winplat.RegSZ, StringVal: "RequireMutualAuthentication = 1, RequireIntegrity = 1"})
	obs1 := collect(mp1)
	if o := obs1["win.smb.unc_hardened_sysvol"]; o.State != domain.Observed || o.Value != "false" {
		t.Errorf("lookalike UNC SYSVOL = %+v, want Observed=\"false\"", o)
	}
	if o := obs1["win.smb.unc_hardened_netlogon"]; o.State != domain.Observed || o.Value != "true" {
		t.Errorf("spaced UNC NETLOGON = %+v, want Observed=\"true\"", o)
	}

	mp1b := winplat.NewMemoryProvider()
	mp1b.SetRegValue(winplat.HKLM, uncPol, `\\*\SYSVOL`, winplat.RegValue{Type: winplat.RegSZ, StringVal: "RequireMutualAuthentication=10,RequireIntegrity=1"})
	if o := collect(mp1b)["win.smb.unc_hardened_sysvol"]; o.State != domain.Observed || o.Value != "false" {
		t.Errorf("value=10 UNC SYSVOL = %+v, want Observed=\"false\"", o)
	}

	// 2. Unexpected registry type for NullSessionPipes/Shares must NOT false-PASS as empty.
	mp2 := winplat.NewMemoryProvider()
	mp2.SetRegValue(winplat.HKLM, lanSrv, "NullSessionPipes", winplat.RegValue{Type: 3 /* REG_BINARY */, Bytes: []byte{0x01, 0x02}})
	mp2.SetRegValue(winplat.HKLM, lanSrv, "NullSessionShares", winplat.RegValue{Type: winplat.RegMultiSZ, MultiString: []string{"", "  "}})
	obs2 := collect(mp2)
	if o := obs2["win.smb.null_session_pipes_empty"]; o.State != domain.Unknown {
		t.Errorf("REG_BINARY NullSessionPipes = %+v, want Unknown", o)
	}
	if o := obs2["win.smb.null_session_shares_empty"]; o.State != domain.Observed || o.Value != "true" {
		t.Errorf("whitespace-only REG_MULTI_SZ NullSessionShares = %+v, want Observed=\"true\"", o)
	}

	// 3. Removable Deny_All=0 with Deny_Execute=1 must report Observed="true".
	mp3 := winplat.NewMemoryProvider()
	mp3.SetRegValue(winplat.HKLM, remPol, "Deny_All", winplat.RegValue{Type: winplat.RegDWORD, DWORD: 0})
	mp3.SetRegValue(winplat.HKLM, remPol+`\{53f5630d-b6bf-11d0-94f2-00a0c91efb8b}`, "Deny_Execute", winplat.RegValue{Type: winplat.RegDWORD, DWORD: 1})
	mp3.SetRegValue(winplat.HKLM, winlogon, "ScRemoveOption", winplat.RegValue{Type: winplat.RegSZ, StringVal: " 1 "})
	obs3 := collect(mp3)
	if o := obs3["win.stor.removable_deny_execute"]; o.State != domain.Observed || o.Value != "true" {
		t.Errorf("Deny_All=0 + Deny_Execute=1 = %+v, want Observed=\"true\"", o)
	}
	if o := obs3["win.acct.smartcard_removal_locks"]; o.State != domain.Observed || o.Value != "true" {
		t.Errorf("trimmed ScRemoveOption = %+v, want Observed=\"true\"", o)
	}
}

func TestNetworkMultiStringTLSAndDefenderExclusionEdgeCases(t *testing.T) {
	mp := winplat.NewMemoryProvider()
	const (
		lanSrv   = `SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters`
		schannel = `SYSTEM\CurrentControlSet\Control\SecurityProviders\SCHANNEL\Protocols`
	)
	mp.SetRegValue(winplat.HKLM, lanSrv, "NullSessionPipes", winplat.RegValue{Type: winplat.RegMultiSZ, MultiString: []string{"", "   "}})
	mp.SetRegValue(winplat.HKLM, lanSrv, "NullSessionShares", winplat.RegValue{Type: winplat.RegMultiSZ, MultiString: []string{"", "ipc$ ", " "}})
	mp.SetRegValue(winplat.HKLM, schannel+`\TLS 1.2\Server`, "Enabled", winplat.RegValue{Type: winplat.RegDWORD, DWORD: 0xFFFFFFFF})
	mp.SetRegValue(winplat.HKLM, schannel+`\TLS 1.3\Server`, "Enabled", winplat.RegValue{Type: winplat.RegDWORD, DWORD: 0xFFFFFFFF})

	b := (NetworkRemoteTLSCollector{Provider: mp, HostID: "win-edge"}).Collect(context.Background())
	obs := map[string]domain.Observation{}
	for _, o := range b.Observations {
		obs[o.Key] = o
	}
	if o := obs["win.smb.anonymous_pipes_shares_count"]; o.State != domain.Observed || o.Value != "1" {
		t.Errorf("anonymous_pipes_shares_count = (%s, %q), want (observed, \"1\")", o.State, o.Value)
	}
	if o := obs["win.tls.tls12_enabled"]; o.State != domain.Observed || o.Value != "true" {
		t.Errorf("tls12_enabled with 0xFFFFFFFF = (%s, %q), want (observed, \"true\")", o.State, o.Value)
	}
	if o := obs["win.tls.tls13_enabled"]; o.State != domain.Observed || o.Value != "true" {
		t.Errorf("tls13_enabled with 0xFFFFFFFF = (%s, %q), want (observed, \"true\")", o.State, o.Value)
	}
	for _, ex := range []string{`C:\Windows\**`, `"C:\"`, `C:\Users\**`} {
		if !isBroadDefenderExclusion(ex) {
			t.Errorf("isBroadDefenderExclusion(%q) = false, want true", ex)
		}
	}
}

func TestPersistenceSSHDMatchWinRMRunningAndCryptoRemoval(t *testing.T) {
	dirs := parseSSHDDirectives("PubkeyAuthentication = yes\nPasswordAuthentication=no\nSetEnv FOO=bar\nMatch User svc\n  PasswordAuthentication yes\n  AllowUsers svc\n")
	if dirs["pubkeyauthentication"] != "yes" {
		t.Errorf("pubkeyauthentication = %q, want \"yes\"", dirs["pubkeyauthentication"])
	}
	if dirs["passwordauthentication"] != "no" {
		t.Errorf("passwordauthentication = %q, want \"no\" (Match block must not override)", dirs["passwordauthentication"])
	}
	if dirs["allowusers"] != "" {
		t.Errorf("allowusers = %q, want empty (Match block leaked into global)", dirs["allowusers"])
	}
	if dirs["setenv"] != "FOO=bar" {
		t.Errorf("setenv = %q, want \"FOO=bar\"", dirs["setenv"])
	}

	dirsMatchOnly := parseSSHDDirectives("PubkeyAuthentication = yes\nMatch User svc\n  PasswordAuthentication no\n")
	if dirsMatchOnly["passwordauthentication"] != "" {
		t.Errorf("passwordauthentication = %q, want empty", dirsMatchOnly["passwordauthentication"])
	}
	if dirsMatchOnly["pubkeyauthentication"] != "yes" {
		t.Errorf("pubkeyauthentication = %q, want \"yes\"", dirsMatchOnly["pubkeyauthentication"])
	}

	for _, tc := range []struct {
		name string
		dirs map[string]string
		want bool
	}{
		{"removal list", map[string]string{"ciphers": "-aes128-cbc,aes256-cbc"}, true},
		{"add weak cipher", map[string]string{"ciphers": "+aes128-cbc"}, false},
		{"weak kex group-exchange-sha1", map[string]string{"kexalgorithms": "diffie-hellman-group-exchange-sha1"}, false},
		{"strong cipher", map[string]string{"ciphers": "aes256-gcm@openssh.com"}, true},
	} {
		if got := sshCryptoStrong(tc.dirs); got != tc.want {
			t.Errorf("sshCryptoStrong(%s) = %v, want %v", tc.name, got, tc.want)
		}
	}

	mp := winplat.NewMemoryProvider()
	mp.Services = []winplat.ServiceInfo{
		{Name: "WinRM", StartType: winplat.ServiceDisabled, CurrentState: 4},
	}
	mp.SetRegValue(winplat.HKLM, `SOFTWARE\Microsoft\Windows\CurrentVersion\WSMAN\Listener\Address=*,Transport=HTTP`, "Enabled", winplat.RegValue{Type: winplat.RegDWORD, DWORD: 1})

	b := (PersistenceIntegritySSHCollector{Provider: mp, HostID: "win-winrm"}).Collect(context.Background())
	obs := map[string]domain.Observation{}
	for _, o := range b.Observations {
		obs[o.Key] = o
	}
	if o := obs["win.rem.winrm_http_disabled"]; o.State != domain.Observed || o.Value != "false" {
		t.Errorf("winrm_http_disabled with running disabled WinRM + HTTP listener = (%s, %q), want (observed, \"false\")", o.State, o.Value)
	}
}

func TestBroadInboundFirewallRuleAndAuditCSVBOM(t *testing.T) {
	broad := []string{
		`v2.31|Action=Allow|Active=TRUE|Dir=In|LPort=0-65535|`,
		`v2.31|Action=Allow|Active=TRUE|Dir=In|LPort=1-65535|`,
		`v2.31|Action=Allow|Active=TRUE|Dir=In|RA4=0.0.0.0/0|`,
		`v2.31|Action=Allow|Active=TRUE|Dir=In|RA6=::/0|`,
		`v2.31|Action=Allow|Active=TRUE|Dir=In|App=any|`,
		`v2.31|Action=Allow|Active=TRUE|Dir=In|App=*|`,
	}
	for _, r := range broad {
		if !isBroadInboundFirewallRule(r) {
			t.Errorf("isBroadInboundFirewallRule(%q) = false, want true", r)
		}
	}
	scoped := []string{
		`v2.31|Action=Allow|Active=TRUE|Dir=In|Protocol=6|LPort=443|`,
		`v2.31|Action=Allow|Active=TRUE|Dir=In|RA4=10.0.0.0/8|`,
		`v2.31|Action=Allow|Active=TRUE|Dir=In|App=C:\Windows\System32\svchost.exe|`,
		`v2.31|Action=Block|Active=TRUE|Dir=In|`,
	}
	for _, r := range scoped {
		if isBroadInboundFirewallRule(r) {
			t.Errorf("isBroadInboundFirewallRule(%q) = true, want false", r)
		}
	}

	got := parseAuditCSV("\ufeffMachine Name,Policy Target,Subcategory,Subcategory GUID,Inclusion Setting,Exclusion Setting,Setting Value\r\n,System,Logon,{0CCE9215},Success and Failure,,3\r\n")
	if _, leaked := got["subcategory"]; leaked {
		t.Errorf("BOM-prefixed header leaked into parsed subcategories: %+v", got)
	}
	if got["logon"] != 3 {
		t.Errorf("parsed logon = %d, want 3", got["logon"])
	}
}
