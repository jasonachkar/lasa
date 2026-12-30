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
