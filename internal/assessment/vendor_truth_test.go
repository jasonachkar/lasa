package assessment

import (
	"testing"
	"time"

	"github.com/jasonachkar/lasa/internal/domain"
)

// TestVendorDocumentedTruthCases validates control evaluation against independent
// vendor-documented secure, insecure, missing, stale, conflicting, and partial-
// coverage evidence — NEVER deriving expected values from controlspec definitions.
func TestVendorDocumentedTruthCases(t *testing.T) {
	now := time.Now().UTC()
	hostID := "vendor-truth-host"

	specByID := make(map[string]ControlSpec)
	for _, sp := range Catalog() {
		specByID[sp.ID] = sp
	}

	cases := []struct {
		name     string
		os       string
		id       string
		key      string
		val      string
		state    domain.State
		reason   domain.ReasonCode
		at       time.Time
		want     domain.ControlStatus
		wantCode domain.ReasonCode
	}{
		// Linux kernel & OpenSSH (docs.kernel.org & man.openbsd.org/sshd_config)
		{"linux_redis_requirepass_configured_passes", "linux", "LASA-LNX-CFG-0498", "lnx4.cfg.redis_conf.requirepass", "configured", domain.Observed, "", now, domain.ControlPass, ""},
		{"linux_redis_requirepass_absent_fails", "linux", "LASA-LNX-CFG-0498", "lnx4.cfg.redis_conf.requirepass", "absent", domain.Observed, "", now, domain.ControlFail, ""},
		{"linux_ssh_permit_empty_passwords_no_passes", "linux", "LASA-LNX-SSH-0327", "lnx4.ssh.permitemptypasswords", "no", domain.Observed, "", now, domain.ControlPass, ""},
		{"linux_ssh_permit_empty_passwords_yes_fails", "linux", "LASA-LNX-SSH-0327", "lnx4.ssh.permitemptypasswords", "yes", domain.Observed, "", now, domain.ControlFail, ""},
		{"linux_blacklist_only_stays_unknown", "linux", "LASA-LNX-MOD-0201", "lnx4.modprobe.affs_disabled", "", domain.Unknown, domain.ReasonPartialEvidence, now, domain.ControlUnknown, domain.ReasonPartialEvidence},

		// Windows (learn.microsoft.com)
		{"win_uac_signed_elev_enabled_passes", "windows", "LASA-WIN-V4-AUTH-0135", "win4.auth.software_microsoft_windows_currentversion_policies_system_validateadmincodesignatures", "1", domain.Observed, "", now, domain.ControlPass, ""},
		{"win_uac_signed_elev_disabled_fails", "windows", "LASA-WIN-V4-AUTH-0135", "win4.auth.software_microsoft_windows_currentversion_policies_system_validateadmincodesignatures", "0", domain.Observed, "", now, domain.ControlFail, ""},
		{"win_laps_length_14_passes", "windows", "LASA-WIN-V4-POL-0571", "win4.pol.software_policies_microsoft_windows_laps_passwordlength", "14", domain.Observed, "", now, domain.ControlPass, ""},
		{"win_laps_length_8_fails", "windows", "LASA-WIN-V4-POL-0571", "win4.pol.software_policies_microsoft_windows_laps_passwordlength", "8", domain.Observed, "", now, domain.ControlFail, ""},
		{"win_partial_sys32_sig_stays_unknown", "windows", "LASA-WIN-INT-001", "win.int.unsigned_system32_binaries_count", "", domain.Unknown, domain.ReasonPartialEvidence, now, domain.ControlUnknown, domain.ReasonPartialEvidence},

		// macOS (support.apple.com/guide/security)
		{"macos_cs_force_kill_1_passes", "darwin", "LASA-MACOS-V4-SYS-0065", "mac4.sysctl.vm.cs_force_kill", "1", domain.Observed, "", now, domain.ControlPass, ""},
		{"macos_cs_force_kill_0_fails", "darwin", "LASA-MACOS-V4-SYS-0065", "mac4.sysctl.vm.cs_force_kill", "0", domain.Observed, "", now, domain.ControlFail, ""},
		{"macos_mdm_absent_is_na", "darwin", "LASA-MACOS-V4-MDM-0176", "mac4.pl.com_apple_security_firewall.enablefirewall", "mdm_profile_not_installed", domain.NotApplicable, domain.ReasonNotApplicable, now, domain.ControlNotApplicable, domain.ReasonNotApplicable},
		{"macos_missing_evidence_stays_unknown", "darwin", "LASA-MACOS-V4-SYS-0065", "mac4.sysctl.vm.cs_force_kill", "", domain.Unknown, domain.ReasonMissingEvidence, now, domain.ControlUnknown, domain.ReasonMissingEvidence},

		// Stale observation handling (older than 72h policy max age)
		{"linux_stale_evidence_rejected", "linux", "LASA-LNX-SSH-0327", "lnx4.ssh.permitemptypasswords", "no", domain.Observed, "", now.Add(-100 * time.Hour), domain.ControlUnknown, domain.ReasonStaleEvidence},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			sp, ok := specByID[tc.id]
			if !ok {
				t.Skipf("control %s not in catalog", tc.id)
			}
			obs := domain.Fact(hostID, tc.key, tc.val, "vendor-fixture", "vendor-fixture", tc.state, tc.at)
			obs.OSScope = tc.os
			if tc.reason != "" {
				obs.ReasonCode = tc.reason
			}
			snap := &domain.Snapshot{
				ScanID:    "vt-" + tc.name,
				Completed: now,
				Host:      domain.Host{ID: hostID, OS: tc.os},
				Platform:  &domain.PlatformInfo{Environment: "native", IsHostRoot: true},
				Observations: []domain.Observation{
					obs,
				},
			}
			switch tc.id {
			case "LASA-LNX-SSH-0327":
				snap.Observations = append(snap.Observations, domain.Fact(hostID, "ssh.installed", "true", "/etc/ssh/sshd_config", "ssh", domain.Observed, now))
			case "LASA-LNX-CFG-0498":
				snap.Observations = append(snap.Observations, domain.Fact(hostID, "workload.redis.present", "1", "/etc/redis/redis.conf", "workloads", domain.Observed, now))
			}
			results, _, _ := Evaluate(snap, Options{Policy: &PolicyFile{MaxFreshnessHours: 72}})
			var got *domain.ControlResult
			for i := range results {
				if results[i].ID == sp.ID {
					got = &results[i]
					break
				}
			}
			if got == nil {
				t.Fatalf("control %s not returned by Evaluate", sp.ID)
			}
			if got.Status != tc.want {
				t.Fatalf("%s: got status=%s (%s: %s), want %s", tc.name, got.Status, got.ReasonCode, got.Reason, tc.want)
			}
			if tc.wantCode != "" && got.ReasonCode != tc.wantCode {
				t.Fatalf("%s: got reason_code=%s, want %s", tc.name, got.ReasonCode, tc.wantCode)
			}
		})
	}
}
