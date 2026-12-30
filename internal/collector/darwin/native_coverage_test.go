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

func TestV4CollectorCFPreferencesPowerUUIDAndVersionedDefaults(t *testing.T) {
	// 1. CFPreferences fallback + PowerManagement host-UUID plist + verified macOS 13+ defaults.
	mh := darwinplat.NewMemoryHost()
	mh.SysctlData = darwinplat.SysctlInfo{
		Machine:          "arm64",
		OSProductVersion: "15.3.1",
	}
	mh.Prefs = map[string]map[string]string{
		"com.apple.SoftwareUpdate": {"AutomaticDownload": "true"},
		"com.apple.LaunchServices": {"LSQuarantine": "true"},
		"com.apple.sharingd":       {"DiscoverableMode": "Contacts Only"},
	}
	mh.Dirs["/Library/Preferences"] = []string{"com.apple.PowerManagement.1234-ABCD.plist"}
	mh.Files["/Library/Preferences/com.apple.PowerManagement.1234-ABCD.plist"] = xmlPlist(`
		<key>AC Power</key><dict><key>Wake On LAN</key><integer>0</integer><key>Hibernate Mode</key><integer>25</integer></dict>`)

	b := (V4Collector{Host: mh, HostID: "mac-cfpref"}).Collect(context.Background())
	byKey := make(map[string]domain.Observation, len(b.Observations))
	for _, o := range b.Observations {
		byKey[o.Key] = o
	}

	if o := byKey["mac4.pl.com_apple_softwareupdate.automaticdownload"]; o.State != domain.Observed || o.Value != "true" || o.Source != "cfprefs:com.apple.SoftwareUpdate" {
		t.Errorf("expected CFPreferences SoftwareUpdate.AutomaticDownload=true, got %+v", o)
	}
	if o := byKey["mac4.pl.com_apple_powermanagement.womp"]; o.State != domain.Observed || o.Value != "0" {
		t.Errorf("expected UUID PowerManagement WOMP=0, got %+v", o)
	}
	if o := byKey["mac4.pl.com_apple_powermanagement.hibernatemode"]; o.State != domain.Observed || o.Value != "25" {
		t.Errorf("expected UUID PowerManagement HibernateMode=25, got %+v", o)
	}
	// Documented default on macOS 15+: SHOWFULLNAME defaults to false (derived, not fabricated PASS).
	if o := byKey["mac4.pl.com_apple_loginwindow.showfullname"]; o.State != domain.Observed || o.Value != "false" || !o.Derived || o.Assurance != domain.AssuranceDeclaredConfig {
		t.Errorf("expected derived default SHOWFULLNAME=false on macOS 15, got %+v", o)
	}
	// Absent audit plist with no /etc/security/audit_control -> NotApplicable.
	if o := byKey["mac4.pl.com_apple_security_audit.expire_after"]; o.State != domain.NotApplicable {
		t.Errorf("expected absent audit.plist without audit_control to be NotApplicable, got %+v", o)
	}

	// 2. Empty MemoryHost (OSProductVersion == "") must NOT receive documented defaults.
	empty := darwinplat.NewMemoryHost()
	eb := (V4Collector{Host: empty, HostID: "mac-empty"}).Collect(context.Background())
	for _, o := range eb.Observations {
		if o.Key == "mac4.pl.com_apple_loginwindow.showfullname" && o.State != domain.Unknown {
			t.Fatalf("empty fixture must not receive macOS defaults, got %+v", o)
		}
	}
}
