package darwin

import (
	"context"
	"testing"

	"github.com/jasonachkar/lasa/internal/domain"
	darwinplat "github.com/jasonachkar/lasa/internal/platform/darwin"
)

func TestNativeInspectorUnwrapsWrappersAndFeedsAllFiveCollectors(t *testing.T) {
	host := makeHardenedMacFixture()
	host.SIPData = &darwinplat.SIPInfo{
		Config:               0,
		Enabled:              true,
		FSProtection:         true,
		KextSigning:          true,
		DebugRestrictions:    true,
		DTraceNVRAMProtected: true,
	}
	host.BootSecData = &darwinplat.BootSecurityInfo{
		PolicyKnown:      true,
		Policy:           "full",
		BootArgsObserved: true,
		UnsafeBootArgs:   0,
	}
	host.FileVaultData = &darwinplat.FileVaultInfo{
		Enabled:                true,
		State:                  "encrypted",
		UnencryptedDataVolumes: 0,
		DataVolumesChecked:     1,
	}
	host.PFData = &darwinplat.PFInfo{Enabled: true}
	host.TrustStoreData = &darwinplat.TrustStoreInfo{}
	host.GatekeeperDB = &darwinplat.GatekeeperDBInfo{Overrides: 0}
	host.AuthDB = &darwinplat.AuthDBInfo{UnexpectedHooks: 0}
	host.TCCDB = &darwinplat.TCCAuditInfo{}

	wrapped := &gapHost{HostReader: host}
	if _, ok := nativeInspector(wrapped); !ok {
		t.Fatalf("expected nativeInspector to unwrap *gapHost")
	}

	snap := runAllCollectors(context.Background(), host, host.HostID())
	byKey := make(map[string]domain.Observation, len(snap.Observations))
	for _, o := range snap.Observations {
		byKey[o.Key] = o
	}

	want := map[string]string{
		"macos.platform.secure_boot.policy":                  "full",
		"macos.gatekeeper.override_bypass_count":             "0",
		"macos.storage.filevault.enabled":                    "true",
		"macos.storage.filevault.state":                      "encrypted",
		"macos.storage.apfs.unencrypted_data_volumes":        "0",
		"macos.privacy.tcc.fda_untrusted_count":              "0",
		"macos.privacy.tcc.accessibility_untrusted_count":    "0",
		"macos.privacy.tcc.screen_recording_untrusted_count": "0",
		"macos.privacy.tcc.input_monitoring_untrusted_count": "0",
		"macos.privacy.tcc.automation_untrusted_count":       "0",
		"macos.privacy.tcc.av_untrusted_count":               "0",
		"macos.firewall.pf.enabled":                          "true",
		"macos.startup.authdb.unexpected_hooks_count":        "0",
		"macos.certs.unexpected_custom_roots_count":          "0",
		"macos.certs.expired_trusted_count":                  "0",
		"macos.certs.weak_sig_alg_count":                     "0",
		"macos.certs.weak_key_size_count":                    "0",
		"macos.certs.unmanaged_mitm_roots_count":             "0",
		"macos.certs.codesign_trust_override_count":          "0",
	}
	for k, w := range want {
		o, ok := byKey[k]
		if !ok {
			t.Errorf("missing observation %s", k)
			continue
		}
		if o.State != domain.Observed || o.Value != w {
			t.Errorf("%s: got state=%s val=%q (lim=%v), want Observed %q", k, o.State, o.Value, o.Limitations, w)
		}
	}
}
