package windows

import (
	"context"
	"encoding/binary"
	"testing"
	"time"

	"github.com/jasonachkar/lasa/internal/assessment"
	"github.com/jasonachkar/lasa/internal/collector"
	"github.com/jasonachkar/lasa/internal/domain"
	winplat "github.com/jasonachkar/lasa/internal/platform/windows"
)

func obsMap(batches ...domain.Batch) map[string]domain.Observation {
	out := make(map[string]domain.Observation)
	for _, b := range batches {
		for _, o := range b.Observations {
			out[o.Key] = o
		}
	}
	return out
}

func filetimeBytes(t time.Time) []byte {
	const epochDiff uint64 = 116444736000000000
	ft := uint64(t.UTC().UnixNano()/100) + epochDiff
	buf := make([]byte, 8)
	binary.LittleEndian.PutUint64(buf, ft)
	return buf
}

func setDWORD(p *winplat.MemoryProvider, root, subkey, name string, v uint32) {
	p.SetRegValue(root, subkey, name, winplat.RegValue{Type: winplat.RegDWORD, DWORD: v})
}

func setStr(p *winplat.MemoryProvider, root, subkey, name, v string) {
	p.SetRegValue(root, subkey, name, winplat.RegValue{Type: winplat.RegSZ, StringVal: v})
}

func setBytes(p *winplat.MemoryProvider, root, subkey, name string, v []byte) {
	p.SetRegValue(root, subkey, name, winplat.RegValue{Type: winplat.RegBinary, Bytes: v})
}

// TestHardeningCollectorsEmptyProviderZeroFalsePass verifies that when registry
// keys are absent on an empty provider, none of the four new Windows collectors
// fabricate passing observations for missing settings.
func TestHardeningCollectorsEmptyProviderZeroFalsePass(t *testing.T) {
	p := winplat.NewMemoryProvider()
	fixedNow := func() time.Time { return time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC) }

	collectors := []collector.Collector{
		AuthAccountsCollector{Provider: p, HostID: "h1", Now: fixedNow},
		DefenderExecAuditCollector{Provider: p, HostID: "h1", Now: fixedNow},
		NetworkRemoteTLSCollector{Provider: p, HostID: "h1", Now: fixedNow},
		HardeningStorageServicesCollector{Provider: p, HostID: "h1", Now: fixedNow},
	}

	var allObs []domain.Observation
	for _, col := range collectors {
		b := col.Collect(context.Background())
		allObs = append(allObs, b.Observations...)
	}

	// Keys that legitimately observe empty lists from MemoryProvider's zero-length slices
	// (e.g. ListServices/ListSockets/ListWSLDistros return nil, nil when empty) are excluded
	// from the strictly-missing-registry check; every registry-key-backed metric MUST be Unknown.
	registryKeys := []string{
		"win.acct.uac_enable_lua",
		"win.acct.uac_consent_prompt_admin",
		"win.auth.lm_compatibility_level",
		"win.auth.wdigest_use_logon_credential",
		"win.auth.lsa_run_as_ppl",
		"win.def.realtime_protection",
		"win.def.tamper_protection",
		"win.def.asr_lsass_credential_theft",
		"win.exec.smartscreen_enabled",
		"win.aud.powershell_scriptblock_logging",
		"win.fw.domain_enabled",
		"win.fw.public_inbound_default",
		"win.smb.v1_server_disabled",
		"win.smb.server_signing_required",
		"win.tls.tls10_disabled",
		"win.tls.tls12_enabled",
		"win.rem.rdp_disabled",
		"win.rem.winrm_basic_disabled",
		"win.pers.appinit_dlls_disabled",
		"win.pers.winlogon_shell_userinit_clean",
		"win.fs.clear_pagefile_at_shutdown",
		"win.stor.autorun_disabled",
		"win.pkg.always_install_elevated_disabled",
		"win.pol.telemetry_level",
		"win.dsk.dont_display_last_username",
	}
	byKey := make(map[string]domain.Observation, len(allObs))
	for _, o := range allObs {
		byKey[o.Key] = o
	}
	for _, k := range registryKeys {
		o, ok := byKey[k]
		if !ok {
			t.Errorf("missing expected observation for key %q", k)
			continue
		}
		if o.State != domain.Unknown {
			t.Errorf("key %q on empty provider got state=%s value=%q; want Unknown (no false PASS)", k, o.State, o.Value)
		}
	}
}

// TestHardeningCollectorsNilAndCancelled ensures nil providers and cancelled
// contexts return cleanly without panicking.
func TestHardeningCollectorsNilAndCancelled(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	for _, col := range []collector.Collector{
		AuthAccountsCollector{},
		DefenderExecAuditCollector{},
		NetworkRemoteTLSCollector{},
		HardeningStorageServicesCollector{},
	} {
		bNil := col.Collect(context.Background())
		if bNil.Coverage.Inconclusive == 0 {
			t.Errorf("%s nil provider: expected inconclusive coverage", col.Descriptor().ID)
		}
	}

	p := winplat.NewMemoryProvider()
	for _, col := range []collector.Collector{
		AuthAccountsCollector{Provider: p, HostID: "h1"},
		DefenderExecAuditCollector{Provider: p, HostID: "h1"},
		NetworkRemoteTLSCollector{Provider: p, HostID: "h1"},
		HardeningStorageServicesCollector{Provider: p, HostID: "h1"},
	} {
		bCan := col.Collect(ctx)
		if bCan.Coverage.Skipped == 0 {
			t.Errorf("%s cancelled ctx: expected skipped coverage", col.Descriptor().ID)
		}
	}
}

// TestHardeningCollectorsEndToEndAssessment verifies that populated hardened
// vs insecure fixtures flow cleanly from our 4 collectors into the real
// Windows control catalog evaluator and produce exact PASS vs FAIL outcomes.
func TestHardeningCollectorsEndToEndAssessment(t *testing.T) {
	now := time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)
	fixedNow := func() time.Time { return now }

	p := winplat.NewMemoryProvider()
	// Auth & Accounts (hardened)
	setDWORD(p, winplat.HKLM, `SYSTEM\CurrentControlSet\Control\Lsa`, "LimitBlankPasswordUse", 1)
	setDWORD(p, winplat.HKLM, `SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System`, "EnableLUA", 1)
	setDWORD(p, winplat.HKLM, `SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System`, "ConsentPromptBehaviorAdmin", 2)
	setDWORD(p, winplat.HKLM, `SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System`, "PromptOnSecureDesktop", 1)
	setDWORD(p, winplat.HKLM, `SYSTEM\CurrentControlSet\Control\Lsa`, "LmCompatibilityLevel", 5)
	setDWORD(p, winplat.HKLM, `SYSTEM\CurrentControlSet\Control\Lsa`, "NoLMHash", 1)
	setDWORD(p, winplat.HKLM, `SYSTEM\CurrentControlSet\Control\SecurityProviders\WDigest`, "UseLogonCredential", 0)
	setDWORD(p, winplat.HKLM, `SYSTEM\CurrentControlSet\Control\Lsa`, "RunAsPPL", 1)
	setDWORD(p, winplat.HKLM, `SYSTEM\CurrentControlSet\Control\Lsa`, "RestrictAnonymousSAM", 1)
	setDWORD(p, winplat.HKLM, `SYSTEM\CurrentControlSet\Control\Lsa`, "EveryoneIncludesAnonymous", 0)
	setStr(p, winplat.HKLM, `SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon`, "CachedLogonsCount", "2")

	// Defender, Exec, Audit (mix of hardened + one intentional FAIL: WSH enabled & broad exclusion)
	p.Services = []winplat.ServiceInfo{
		{Name: "WinDefend", CurrentState: 4, StartType: winplat.ServiceAutoStart},
		{Name: "Spooler", CurrentState: 1, StartType: winplat.ServiceDisabled},
		{Name: "RemoteRegistry", CurrentState: 1, StartType: winplat.ServiceDisabled},
		{Name: "TlntSvr", CurrentState: 4, StartType: winplat.ServiceAutoStart}, // intentional legacy insecure service
	}
	setDWORD(p, winplat.HKLM, `SOFTWARE\Microsoft\Windows Defender\Real-Time Protection`, "DisableRealtimeMonitoring", 0)
	setDWORD(p, winplat.HKLM, `SOFTWARE\Microsoft\Windows Defender\Features`, "TamperProtection", 5)
	setDWORD(p, winplat.HKLM, `SOFTWARE\Policies\Microsoft\Windows Defender\Windows Defender Exploit Guard\ASR\Rules`, "9E6C4E1F-7D60-472F-BA1A-A39EF669E4B2", 1)
	setStr(p, winplat.HKLM, `SOFTWARE\Microsoft\Windows Defender\Exclusions\Paths`, `C:\`, "0")
	setBytes(p, winplat.HKLM, `SOFTWARE\Microsoft\Windows Defender\Signature Updates`, "AVSignatureApplied", filetimeBytes(now.Add(-24*time.Hour)))
	setDWORD(p, winplat.HKLM, `SOFTWARE\Policies\Microsoft\Windows\System`, "EnableSmartScreen", 1)
	setDWORD(p, winplat.HKLM, `SYSTEM\CurrentControlSet\Control\Session Manager`, "CWDIllegalInDllSearch", 0xFFFFFFFF)
	setDWORD(p, winplat.HKLM, `SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging`, "EnableScriptBlockLogging", 1)
	p.EventChannels = []winplat.EventChannelInfo{
		{Name: "Security", Enabled: true, MaxSizeBytes: 256 * 1024 * 1024},
		{Name: "System", Enabled: true, MaxSizeBytes: 64 * 1024 * 1024},
		{Name: "Application", Enabled: true, MaxSizeBytes: 64 * 1024 * 1024},
	}

	// Firewall, SMB, TLS, Remote
	for _, prof := range []string{"DomainProfile", "StandardProfile", "PublicProfile"} {
		sub := `SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\` + prof
		setDWORD(p, winplat.HKLM, sub, "EnableFirewall", 1)
		setDWORD(p, winplat.HKLM, sub, "DefaultInboundAction", 1)
		setDWORD(p, winplat.HKLM, sub, "DefaultOutboundAction", 1)
		setDWORD(p, winplat.HKLM, sub+`\Logging`, "LogDroppedPackets", 1)
		setDWORD(p, winplat.HKLM, sub+`\Logging`, "LogFileSize", 32768)
	}
	p.Sockets = []winplat.SocketEntry{
		{Protocol: "tcp", LocalAddr: "0.0.0.0", LocalPort: 3389, State: "LISTEN"},
		{Protocol: "tcp", LocalAddr: "127.0.0.1", LocalPort: 445, State: "LISTEN"}, // loopback must NOT count as exposed
	}
	setDWORD(p, winplat.HKLM, `SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters`, "SMB1", 0)
	setDWORD(p, winplat.HKLM, `SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters`, "RequireSecuritySignature", 1)
	setDWORD(p, winplat.HKLM, `SYSTEM\CurrentControlSet\Control\SecurityProviders\SCHANNEL\Protocols\TLS 1.0\Server`, "Enabled", 0)
	setDWORD(p, winplat.HKLM, `SYSTEM\CurrentControlSet\Control\SecurityProviders\SCHANNEL\Protocols\TLS 1.2\Server`, "Enabled", 1)
	setDWORD(p, winplat.HKLM, `SYSTEM\CurrentControlSet\Control\Terminal Server`, "fDenyTSConnections", 0) // RDP enabled -> FAIL
	setDWORD(p, winplat.HKLM, `SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp`, "UserAuthentication", 1)

	// Hardening / Persistence / Storage / Software / WSL
	setDWORD(p, winplat.HKLM, `SOFTWARE\Microsoft\Windows NT\CurrentVersion\Windows`, "LoadAppInit_DLLs", 0)
	setStr(p, winplat.HKLM, `SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon`, "Shell", "explorer.exe")
	setStr(p, winplat.HKLM, `SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon`, "Userinit", `C:\Windows\system32\userinit.exe,`)
	setDWORD(p, winplat.HKLM, `SOFTWARE\Policies\Microsoft\Windows\Installer`, "AlwaysInstallElevated", 0)
	setDWORD(p, winplat.HKLM, `SOFTWARE\Microsoft\Windows Script Host\Settings`, "Enabled", 1) // WSH enabled -> FAIL
	p.WSLDistros = []winplat.WSLDistroMeta{{Name: "Ubuntu-24.04", Version: 2}, {Name: "LegacyDebian", Version: 1}}

	b1 := AuthAccountsCollector{Provider: p, HostID: "h1", Now: fixedNow}.Collect(context.Background())
	b2 := DefenderExecAuditCollector{Provider: p, HostID: "h1", Now: fixedNow}.Collect(context.Background())
	b3 := NetworkRemoteTLSCollector{Provider: p, HostID: "h1", Now: fixedNow}.Collect(context.Background())
	b4 := HardeningStorageServicesCollector{Provider: p, HostID: "h1", Now: fixedNow}.Collect(context.Background())

	snap := domain.Snapshot{
		Host: domain.Host{ID: "h1", OS: "windows", Architecture: "amd64"},
		Observations: append(append(append(append([]domain.Observation{},
			b1.Observations...), b2.Observations...), b3.Observations...), b4.Observations...),
	}

	controls, _, _ := assessment.Evaluate(&snap, assessment.Options{Baseline: "windows-workstation"})
	byID := make(map[string]domain.ControlResult, len(controls))
	for _, c := range controls {
		byID[c.ID] = c
	}

	// Verify key PASS controls.
	for _, id := range []string{
		"LASA-WIN-ACCT-014", // UAC EnableLUA
		"LASA-WIN-AUTH-001", // LmCompatibilityLevel >= 5
		"LASA-WIN-AUTH-005", // WDigest UseLogonCredential == 0
		"LASA-WIN-AUTH-006", // LSA RunAsPPL
		"LASA-WIN-DEF-001",  // WinDefend running
		"LASA-WIN-DEF-002",  // Real-Time Protection
		"LASA-WIN-DEF-005",  // Tamper Protection
		"LASA-WIN-DEF-011",  // ASR LSASS credential theft == block
		"LASA-WIN-DEF-018",  // Signature age <= 3 days
		"LASA-WIN-FW-001",   // Domain firewall enabled
		"LASA-WIN-FW-012",   // Exposed SMB == 0 (loopback ignored)
		"LASA-WIN-SMB-001",  // SMBv1 server disabled
		"LASA-WIN-TLS-002",  // TLS 1.0 disabled
		"LASA-WIN-AUD-010",  // Security log >= 196608 KB
		"LASA-WIN-AUD-013",  // PowerShell ScriptBlock logging
		"LASA-WIN-PERS-008", // AppInit_DLLs disabled
		"LASA-WIN-PKG-008",  // AlwaysInstallElevated disabled
	} {
		cr, ok := byID[id]
		if !ok {
			t.Fatalf("control %s not found in evaluation results", id)
		}
		if cr.Status != domain.ControlPass {
			t.Errorf("control %s got %s (actual=%q, reason=%q); want PASS", id, cr.Status, cr.Actual, cr.Reason)
		}
	}

	// Verify intentional FAIL controls.
	for _, id := range []string{
		"LASA-WIN-DEF-017",  // Broad exclusion C:\
		"LASA-WIN-FW-013",   // Exposed RDP on 0.0.0.0:3389
		"LASA-WIN-REM-001",  // RDP enabled
		"LASA-WIN-SVC-009",  // Legacy insecure service TlntSvr
		"LASA-WIN-PKG-010",  // WSH enabled
		"LASA-WIN-VIRT-005", // Legacy WSL v1 count == 1
	} {
		cr, ok := byID[id]
		if !ok {
			t.Fatalf("control %s not found in evaluation results", id)
		}
		if cr.Status != domain.ControlFail {
			t.Errorf("control %s got %s (actual=%q, reason=%q); want FAIL", id, cr.Status, cr.Actual, cr.Reason)
		}
	}

	// Double-check obsMap count is substantial (>85 distinct metrics collected across the 4 collectors).
	m := obsMap(b1, b2, b3, b4)
	if len(m) < 85 {
		t.Errorf("expected >= 85 distinct Windows observations from the 4 new collectors, got %d", len(m))
	}
}
