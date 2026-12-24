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
