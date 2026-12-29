package assessment

import (
	"fmt"
	"slices"
	"strconv"
	"strings"

	"github.com/jasonachkar/lasa/internal/domain"
)

/*
macOS Security Control Catalog — Canonical Observation Key Taxonomy
===================================================================

Every control in DarwinCatalog() evaluates normalized macOS observations using
the canonical prefix `macos.<domain>.<metric>`. Missing, empty, unreadable, or
TCC-restricted observations NEVER evaluate to PASS; they yield UNKNOWN with an
explicit reason and low confidence. Controls whose prerequisites are explicitly
observed as absent evaluate to NOT_APPLICABLE.

Domain 1 — macos-platform (LASA-MACOS-BOOT-001..018):
  macos.platform.arch                                  ("arm64" | "x86_64")
  macos.platform.os_supported                          (bool)
  macos.platform.autoupdate.check_enabled              (bool)
  macos.platform.autoupdate.download_enabled           (bool)
  macos.platform.autoupdate.os_install_enabled         (bool)
  macos.platform.autoupdate.critical_install_enabled   (bool)
  macos.platform.secure_boot.policy                    ("full" | "reduced" | "permissive")
  macos.platform.t2.secure_boot                        ("full" | "medium" | "none")
  macos.platform.t2.external_boot_allowed              (bool)
  macos.platform.efi.firmware_password_enabled         (bool)
  macos.platform.sip.enabled                           (bool)
  macos.platform.sip.fs_protection                     (bool)
  macos.platform.sip.kext_signing                      (bool)
  macos.platform.sip.debug_restrictions                (bool)
  macos.platform.sip.dtrace_nvram_protected            (bool)
  macos.platform.ssv.sealed                            (bool)
  macos.platform.kext.third_party_count                (int, expected 0)
  macos.platform.sysext.unverified_count               (int, expected 0)
  macos.platform.boot_args.unsafe_count                (int, expected 0)

Domain 2 — macos-gatekeeper (LASA-MACOS-GK-001..012):
  macos.gatekeeper.enabled                             (bool)
  macos.gatekeeper.assessment_policy                   ("app_store" | "identified_developers" | "anywhere")
  macos.gatekeeper.quarantine_enforced                 (bool)
  macos.gatekeeper.xprotect.installed                  (bool)
  macos.gatekeeper.xprotect.current                    (bool)
  macos.gatekeeper.xprotect_remediator.present         (bool)
  macos.gatekeeper.xprotect_behavioral.active          (bool)
  macos.gatekeeper.mrt.metadata_valid                  (bool)
  macos.gatekeeper.apps.unsigned_count                 (int, expected 0)
  macos.gatekeeper.apps.adhoc_signed_count             (int, expected 0)
  macos.gatekeeper.apps.unnotarized_count              (int, expected 0)
  macos.gatekeeper.override_bypass_count               (int, expected 0)

Domain 3 — macos-accounts (LASA-MACOS-ACCT-001..018):
  macos.accounts.root_enabled                          (bool)
  macos.accounts.autologin_enabled                     (bool)
  macos.accounts.guest_enabled                         (bool)
  macos.accounts.guest_shares_enabled                  (bool)
  macos.accounts.admin_count                           (int, expected 1..2)
  macos.accounts.pwpolicy.min_length                   (int, expected >= 12)
  macos.accounts.pwpolicy.complexity_enabled           (bool)
  macos.accounts.pwpolicy.max_failed_attempts          (int, expected 1..5)
  macos.accounts.pwpolicy.history_count                (int, expected >= 5)
  macos.accounts.screenlock.idle_timeout_sec           (int, expected 1..1200)
  macos.accounts.screenlock.ask_password_delay_sec     (int, expected 0..5)
  macos.accounts.loginwindow.show_fullname             (bool)
  macos.accounts.loginwindow.password_hints_enabled    (bool)
  macos.accounts.fast_user_switching_enabled           (bool)
  macos.accounts.tokens.healthy                        (bool)
  macos.accounts.sudo.nopasswd_count                   (int, expected 0)
  macos.accounts.sudo.timestamp_timeout_min            (int, expected 0..5)
  macos.accounts.sudo.tty_tickets_enabled              (bool)

Domain 4 — macos-storage (LASA-MACOS-STOR-001..012):
  macos.storage.filevault.enabled                      (bool)
  macos.storage.filevault.state                        ("encrypted" | "encrypting" | "decrypting" | "off")
  macos.storage.filevault.recovery_escrowed            (bool)
  macos.storage.pmset.destroy_fv_key_on_standby        (bool)
  macos.storage.pmset.hibernate_mode                   ("25" | "3" | "0")
  macos.storage.apfs.unencrypted_data_volumes          (int, expected 0)
  macos.storage.timemachine.enabled                    (bool, applicability gate)
  macos.storage.timemachine.unencrypted_dest_count     (int, expected 0)
  macos.storage.external_media.automount_restricted    (bool)
  macos.storage.external_media.noexec_or_restricted    (bool)
  macos.storage.coredump.enabled                       (bool)
  macos.storage.swap.encrypted                         (bool)
  macos.storage.apfs.stale_snapshot_count              (int, expected 0)

Domain 5 — macos-privacy (LASA-MACOS-PRIV-001..012):
  macos.privacy.tcc.fda_untrusted_count                (int, expected 0)
  macos.privacy.tcc.accessibility_untrusted_count      (int, expected 0)
  macos.privacy.tcc.screen_recording_untrusted_count   (int, expected 0)
  macos.privacy.tcc.input_monitoring_untrusted_count   (int, expected 0)
  macos.privacy.tcc.automation_untrusted_count         (int, expected 0)
  macos.privacy.tcc.av_untrusted_count                 (int, expected 0)
  macos.privacy.location_services.unmanaged_enabled    (bool)
  macos.privacy.analytics.sharing_enabled              (bool)
  macos.privacy.siri.enabled                           (bool)
  macos.privacy.continuity.handoff_enabled             (bool)
  macos.privacy.icloud.desktop_docs_sync_enabled       (bool)
  macos.privacy.ads_spotlight_suggestions_enabled      (bool)

Domain 6 — macos-firewall (LASA-MACOS-FW-001..014):
  macos.firewall.alf.enabled                           (bool)
  macos.firewall.alf.stealth_mode                      (bool)
  macos.firewall.alf.block_all_incoming                (bool)
  macos.firewall.alf.logging_enabled                   (bool)
  macos.firewall.alf.allow_downloaded_signed           (bool)
  macos.firewall.alf.allow_builtin_signed              (bool)
  macos.firewall.alf.unsigned_exceptions_count         (int, expected 0)
  macos.firewall.alf.broad_exceptions_count            (int, expected 0)
  macos.firewall.pf.enabled                            (bool)
  macos.firewall.pf.config_valid                       (bool)
  macos.firewall.pf.default_inbound_block              (bool)
  macos.firewall.pf.unsafe_anchor_count                (int, expected 0)
  macos.firewall.exposed_non_loopback_count            (int, expected 0)
  macos.firewall.bonjour.advertising_disabled          (bool)

Domain 7 — macos-sharing (LASA-MACOS-SHR-001..014):
  macos.sharing.screen_sharing_enabled                 (bool)
  macos.sharing.remote_management_enabled              (bool)
  macos.sharing.file_sharing_enabled                   (bool)
  macos.sharing.smb_signing_required                   (bool)
  macos.sharing.printer_sharing_enabled                (bool)
  macos.sharing.internet_sharing_enabled               (bool)
  macos.sharing.content_caching_enabled                (bool)
  macos.sharing.media_sharing_enabled                  (bool)
  macos.sharing.bluetooth_sharing_enabled              (bool)
  macos.sharing.airdrop_mode                           ("off" | "contacts_only" | "everyone")
  macos.sharing.airplay_receiver_enabled               (bool)
  macos.sharing.remote_apple_events_enabled            (bool)
  macos.sharing.wake_on_lan_enabled                    (bool)
  macos.sharing.legacy_afp_dvd_enabled                 (bool)

Domain 8 — macos-ssh (LASA-MACOS-SSH-001..014):
  macos.ssh.remote_login_enabled                       (bool, also applicability gate for 002..013)
  macos.ssh.permit_root_login                          ("no")
  macos.ssh.password_authentication                    ("no")
  macos.ssh.permit_empty_passwords                     ("no")
  macos.ssh.kbd_interactive_auth                       ("no")
  macos.ssh.allow_list_configured                      (bool)
  macos.ssh.client_alive_interval                      (int, expected 1..300)
  macos.ssh.client_alive_count_max                     (int, expected 0..3)
  macos.ssh.weak_crypto_count                          (int, expected 0)
  macos.ssh.x11_forwarding                             ("no")
  macos.ssh.tcp_forwarding_disabled                    (bool)
  macos.ssh.max_auth_tries                             (int, expected 1..4)
  macos.ssh.host_key_perm_issues                       (int, expected 0)
  macos.ssh.authorized_keys_perm_issues                (int, expected 0)

Domain 9 — macos-launch (LASA-MACOS-LNCH-001..012):
  macos.launch.daemons.plist_perm_issues               (int, expected 0)
  macos.launch.daemons.binary_perm_issues              (int, expected 0)
  macos.launch.daemons.unsigned_binary_count           (int, expected 0)
  macos.launch.global_agents.plist_perm_issues         (int, expected 0)
  macos.launch.global_agents.unsafe_binary_count       (int, expected 0)
  macos.launch.user_agents.suspicious_path_count       (int, expected 0)
  macos.launch.user_agents.unsigned_count              (int, expected 0)
  macos.launch.privileged_helpers.unsigned_count       (int, expected 0)
  macos.launch.privileged_helpers.perm_issues          (int, expected 0)
  macos.launch.suspicious_triggers_count               (int, expected 0)
  macos.launch.unexpected_run_at_load_count            (int, expected 0)
  macos.launch.dyld_env_injection_count                (int, expected 0)

Domain 10 — macos-startup (LASA-MACOS-STRT-001..010):
  macos.startup.btm.unverified_count                   (int, expected 0)
  macos.startup.auth_plugins.unsafe_count              (int, expected 0)
  macos.startup.authdb.unexpected_hooks_count          (int, expected 0)
  macos.startup.cron_at.suspicious_jobs_count          (int, expected 0)
  macos.startup.periodic.perm_issues                   (int, expected 0)
  macos.startup.shell_profiles.perm_issues             (int, expected 0)
  macos.startup.emond.active_rules_count               (int, expected 0)
  macos.startup.plugins.unsigned_count                 (int, expected 0)
  macos.startup.pam.integrity_issues                   (int, expected 0)
  macos.startup.login_hooks.count                      (int, expected 0)

Domain 11 — macos-filesystem (LASA-MACOS-FS-001..014):
  macos.filesystem.applications.world_writable_count   (int, expected 0)
  macos.filesystem.applications.unowned_count          (int, expected 0)
  macos.filesystem.library.world_writable_count        (int, expected 0)
  macos.filesystem.local_prefix.perm_issues            (int, expected 0)
  macos.filesystem.path.writable_dirs_count            (int, expected 0)
  macos.filesystem.path.relative_entries_count         (int, expected 0)
  macos.filesystem.suid.unexpected_count               (int, expected 0)
  macos.filesystem.sgid.unexpected_count               (int, expected 0)
  macos.filesystem.world_writable_unsticky_count       (int, expected 0)
  macos.filesystem.sudoers.perm_issues                 (int, expected 0)
  macos.filesystem.ssh_config.perm_issues              (int, expected 0)
  macos.filesystem.bsd_flags.violation_count           (int, expected 0)
  macos.filesystem.privileged_symlink_issues           (int, expected 0)
  macos.filesystem.home_dirs.perm_issues               (int, expected 0)

Domain 12 — macos-apps (LASA-MACOS-APP-001..014):
  macos.apps.missing_hardened_runtime_count            (int, expected 0)
  macos.apps.get_task_allow_count                      (int, expected 0)
  macos.apps.disable_library_validation_count          (int, expected 0)
  macos.apps.allow_dyld_env_count                      (int, expected 0)
  macos.apps.allow_unsigned_exec_mem_count             (int, expected 0)
  macos.apps.unexpected_allow_jit_count                (int, expected 0)
  macos.apps.non_pie_count                             (int, expected 0)
  macos.apps.allow_stack_exec_count                    (int, expected 0)
  macos.apps.insecure_rpath_dylib_count                (int, expected 0)
  macos.apps.exec_heap_count                           (int, expected 0)
  macos.apps.non_native_arch_count                     (int, expected 0)
  macos.apps.bundle_symlink_escape_count               (int, expected 0)
  macos.apps.privileged_tools_unsigned_count           (int, expected 0)
  macos.apps.broken_seal_count                         (int, expected 0)

Domain 13 — macos-sandbox (LASA-MACOS-SBX-001..010):
  macos.sandbox.unsandboxed_desktop_apps_count         (int, expected 0)
  macos.sandbox.unrestricted_fs_exception_count        (int, expected 0)
  macos.sandbox.sensitive_ro_exception_count           (int, expected 0)
  macos.sandbox.unexpected_net_server_count            (int, expected 0)
  macos.sandbox.unexpected_hw_entitlement_count        (int, expected 0)
  macos.sandbox.unexpected_av_entitlement_count        (int, expected 0)
  macos.sandbox.broad_mach_ipc_exception_count         (int, expected 0)
  macos.sandbox.apple_events_escape_count              (int, expected 0)
  macos.sandbox.container_perm_issues                  (int, expected 0)
  macos.sandbox.group_container_perm_issues            (int, expected 0)

Domain 14 — macos-certs (LASA-MACOS-CERT-001..010):
  macos.certs.unexpected_custom_roots_count            (int, expected 0)
  macos.certs.expired_trusted_count                    (int, expected 0)
  macos.certs.weak_sig_alg_count                       (int, expected 0)
  macos.certs.weak_key_size_count                      (int, expected 0)
  macos.certs.system_keychain_perm_valid               (bool)
  macos.certs.user_keychain_perm_issues                (int, expected 0)
  macos.certs.unmanaged_mitm_roots_count               (int, expected 0)
  macos.certs.ats_global_bypass_count                  (int, expected 0)
  macos.certs.codesign_trust_override_count            (int, expected 0)
  macos.certs.smartcard.enforced                       (bool)

Domain 15 — macos-logging (LASA-MACOS-LOG-001..012):
  macos.logging.unified.private_data_redacted          (bool)
  macos.logging.unified.persistence_configured         (bool)
  macos.logging.auditd.supported                       (bool, applicability gate for 003..009)
  macos.logging.auditd.enabled                         (bool)
  macos.logging.audit_control.flags_auth_enabled       (bool)
  macos.logging.audit_control.flags_admin_file_enabled (bool)
  macos.logging.audit_control.retention_compliant      (bool)
  macos.logging.audit_control.minfree_pct              (int, expected >= 20)
  macos.logging.audit_control.perm_valid               (bool)
  macos.logging.audit_files.perm_issues                (int, expected 0)
  macos.logging.system_logs.perm_issues                (int, expected 0)
  macos.logging.crash_reports.exposure_issues          (int, expected 0)
  macos.logging.ntp.enabled                            (bool)

Domain 16 — macos-mdm (LASA-MACOS-MDM-001..010):
  macos.mdm.enrolled                                   (bool, also applicability gate for 002,004..008,010)
  macos.mdm.user_approved_or_supervised                (bool)
  macos.mdm.unsigned_profiles_count                    (int, expected 0)
  macos.mdm.policy.password_managed                    (bool)
  macos.mdm.policy.filevault_managed                   (bool)
  macos.mdm.policy.firewall_managed                    (bool)
  macos.mdm.policy.gatekeeper_managed                  (bool)
  macos.mdm.policy.update_deferral_days                (int, expected 0..30)
  macos.mdm.unmanaged_profile_drift_count              (int, expected 0)
  macos.mdm.profile_non_removable                      (bool)

Domain 17 — macos-software (LASA-MACOS-PKG-001..012):
  macos.software.apple_cve.critical_count              (int, expected 0)
  macos.software.apple_cve.high_count                  (int, expected 0)
  macos.software.safari.up_to_date                     (bool)
  macos.software.xcode_clt.installed                   (bool, applicability gate for 004)
  macos.software.xcode_clt.up_to_date                  (bool)
  macos.software.homebrew.installed                    (bool, applicability gate for 005..008)
  macos.software.homebrew.analytics_disabled           (bool)
  macos.software.homebrew.autoupdate_enabled           (bool)
  macos.software.homebrew.untrusted_taps_count         (int, expected 0)
  macos.software.homebrew.vulnerable_pkg_count         (int, expected 0)
  macos.software.alt_pkgmgr.installed                  (bool, applicability gate for 009)
  macos.software.alt_pkgmgr.vulnerable_count           (int, expected 0)
  macos.software.eol_runtimes_count                    (int, expected 0)
  macos.software.receipt_integrity_issues              (int, expected 0)
  macos.software.pending_security_updates_count        (int, expected 0)

Domain 18 — macos-browser (LASA-MACOS-BRW-001..010):
  macos.browser.safari.auto_open_safe_files            (bool)
  macos.browser.safari.fraudulent_warning_enabled      (bool)
  macos.browser.safari.block_popups                    (bool)
  macos.browser.safari.prevent_cross_site_tracking     (bool)
  macos.browser.third_party.installed                  (bool, applicability gate for 005)
  macos.browser.third_party.security_policy_compliant  (bool)
  macos.browser.extensions.policy_restricted           (bool)
  macos.browser.password_autofill_restricted           (bool)
  macos.browser.quarantine_preserved                   (bool)
  macos.browser.mail.remote_content_blocked            (bool)
  macos.browser.safari.show_full_url                   (bool)

Domain 19 — macos-workloads (LASA-MACOS-WKL-001..012):
  macos.workloads.container.present                    (bool, applicability gate for 001..002)
  macos.workloads.container.tcp_exposed                (bool)
  macos.workloads.container.socket_perm_issues         (int, expected 0)
  macos.workloads.db.sql_present                       (bool, applicability gate for 003)
  macos.workloads.db.sql_exposed_count                 (int, expected 0)
  macos.workloads.db.nosql_present                     (bool, applicability gate for 004)
  macos.workloads.db.nosql_exposed_count               (int, expected 0)
  macos.workloads.dev_http.non_loopback_count          (int, expected 0)
  macos.workloads.ssh.global_forward_agent_enabled     (bool)
  macos.workloads.ssh.private_key_perm_issues          (int, expected 0)
  macos.workloads.cloud_cli.cred_perm_issues           (int, expected 0)
  macos.workloads.git.credential_helper                (string, expected != "store")
  macos.workloads.ci_runner.present                    (bool, applicability gate for 010)
  macos.workloads.ci_runner.isolated                   (bool)
  macos.workloads.kubeconfig.present                   (bool, applicability gate for 011)
  macos.workloads.kubeconfig.perm_issues               (int, expected 0)
  macos.workloads.dev_secrets.perm_issues              (int, expected 0)

Domain 20 — macos-integrity (LASA-MACOS-INT-001..012):
  macos.integrity.hosts.unexpected_entries_count       (int, expected 0)
  macos.integrity.proxy.unexpected_config_count        (int, expected 0)
  macos.integrity.dyld_injection_count                 (int, expected 0)
  macos.integrity.shared_tmp.suspicious_count          (int, expected 0)
  macos.integrity.local_bin.unsigned_count             (int, expected 0)
  macos.integrity.deleted_running_exec_count           (int, expected 0)
  macos.integrity.clock_skew_anomalies_count           (int, expected 0)
  macos.integrity.ssv_violation_count                  (int, expected 0)
  macos.integrity.launchdaemon_hash_drift_count        (int, expected 0)
  macos.integrity.privileged_helper_tamper_count       (int, expected 0)
  macos.integrity.kext_cache_tamper_count              (int, expected 0)
  macos.integrity.unverified_root_ca_injection_count   (int, expected 0)
*/

// macOS baseline groups spanning all 8 macOS baselines plus shared cross-OS aliases.
var (
	darwinOS = []string{"darwin"}

	macAllBaselines = []string{
		"macos-personal", "macos-developer", "macos-enterprise", "macos-high-security",
		"macos-build-agent", "macos-vm", "macos-intel", "macos-apple-silicon",
		"workstation", "hardened", "general",
	}
	macPhysicalBaselines = []string{
		"macos-personal", "macos-developer", "macos-enterprise", "macos-high-security",
		"macos-build-agent", "macos-intel", "macos-apple-silicon",
		"workstation", "hardened", "general",
	}
	macWorkstationBaselines = []string{
		"macos-personal", "macos-developer", "macos-enterprise", "macos-high-security",
		"macos-intel", "macos-apple-silicon", "workstation", "hardened", "general",
	}
	macEnterpriseHardened = []string{
		"macos-enterprise", "macos-high-security", "macos-build-agent", "hardened",
	}
	macEnterpriseOnly = []string{
		"macos-enterprise", "macos-high-security",
	}
	macHighSecurityOnly = []string{
		"macos-high-security", "hardened",
	}
	macDeveloperBuild = []string{
		"macos-developer", "macos-build-agent", "macos-enterprise", "macos-high-security", "hardened",
	}
	macAppleSiliconBaselines = []string{
		"macos-apple-silicon", "macos-enterprise", "macos-high-security", "workstation", "hardened",
	}
	macIntelBaselines = []string{
		"macos-intel", "macos-enterprise", "macos-high-security", "workstation", "hardened",
	}
	macNonDevBaselines = []string{
		"macos-personal", "macos-enterprise", "macos-high-security", "workstation", "hardened",
	}
)

const macMissingEvidenceReason = "required macOS evidence not observed or restricted by TCC/permissions"

// DarwinCatalog returns the complete 380-control macOS security catalog across
// all 20 macOS security domains.
func DarwinCatalog() []ControlSpec {
	p1 := darwinCatalogPart1()
	p2 := darwinCatalogPart2()
	p3 := darwinCatalogPart3()
	p4 := darwinCatalogPart4()
	out := make([]ControlSpec, 0, len(p1)+len(p2)+len(p3)+len(p4))
	out = append(out, p1...)
	out = append(out, p2...)
	out = append(out, p3...)
	out = append(out, p4...)
	return withPowerProfiles(out)
}

// powerProfileKeys are observations that are configured per power source.
var powerProfileKeys = map[string]bool{
	"macos.storage.pmset.destroy_fv_key_on_standby": true,
	"macos.storage.pmset.hibernate_mode":            true,
	"macos.storage.pmset.display_sleep_min":         true,
	"macos.storage.pmset.system_sleep_configured":   true,
	"macos.storage.pmset.standby_enabled":           true,
	"macos.storage.pmset.tcp_keepalive_off":         true,
	"macos.storage.pmset.prioritize_net_sleep_off":  true,
	"macos.sharing.wake_on_lan_enabled":             true,
}

// withPowerProfiles reports one resource outcome per power source. Version 2
// of these rules requires every applicable profile to comply.
func withPowerProfiles(specs []ControlSpec) []ControlSpec {
	for i := range specs {
		key, _, _ := strings.Cut(specs[i].Expected, " ")
		if powerProfileKeys[key] {
			specs[i].Version = "2"
			specs[i].Evaluate = macEvalPower(key, specs[i].Evaluate)
		}
	}
	return specs
}

func macEvalPower(key string, evaluate func(*EvalContext) evalOutcome) func(*EvalContext) evalOutcome {
	return func(ctx *EvalContext) evalOutcome {
		out := evaluate(ctx)
		prefix := key + ".profile."
		var names []string
		for name := range ctx.Obs {
			if strings.HasPrefix(name, prefix) {
				names = append(names, name)
			}
		}
		slices.Sort(names)
		for _, name := range names {
			o, _ := ctx.read(name)
			scoped := *ctx
			scoped.Obs = map[string]domain.Observation{key: o}
			scoped.Conflicts = nil
			scoped.trace = nil
			res := evaluate(&scoped)
			if o.State != domain.Observed && len(o.Limitations) > 0 {
				res.Reason = o.Limitations[0]
			}
			slug := strings.TrimPrefix(name, prefix)
			profile := PowerProfileName(slug)
			out.ResourceOutcomes = append(out.ResourceOutcomes, domain.ResourceOutcome{
				ResourceID: "power-profile:" + slug, ResourceType: "power_profile", ResourceName: profile,
				Status: res.Status, Actual: res.Actual, Reason: res.Reason, Evidence: []string{o.ID},
			})
			out.Evidence = append(out.Evidence, o.ID)
		}
		if n := len(out.ResourceOutcomes); n > 0 {
			out.ResourceCoverage = &domain.ResourceCoverage{Discovered: n, Applicable: n, Evaluated: n}
		}
		return out
	}
}

// PowerProfileName names the macOS power source behind a profile key suffix.
func PowerProfileName(slug string) string {
	switch slug {
	case "ac_power":
		return "AC Power"
	case "battery_power":
		return "Battery Power"
	case "ups_power":
		return "UPS Power"
	}
	return "All power sources"
}

func appMacHardware(c *EvalContext) (bool, string) {
	if c.env() == "vm" {
		return false, "this Mac is a virtual machine; standby key handling belongs to the virtualization host"
	}
	return true, ""
}

// macApplicableIfObserved returns NOT_APPLICABLE when key is explicitly observed
// with a value different from want (attaching the proving observation ID). When
// key is missing or unobserved, the control remains applicable so evaluation
// surfaces UNKNOWN rather than hiding missing evidence behind NOT_APPLICABLE.
func macApplicableIfObserved(key, want, reason string) func(*EvalContext) (bool, string) {
	return func(ctx *EvalContext) (bool, string) {
		if strings.EqualFold(want, "true") {
			return checkBoolPresence(ctx, key, reason)
		}
		return checkObsNotEqual(ctx, key, want, reason)
	}
}

// macEvalObs evaluates a macOS observation with strict fail-closed semantics:
// missing, empty, unknown, or TCC-denied observations NEVER produce PASS.
func macEvalObsStrict(key string, check func(val string, evIDs []string) evalOutcome) func(*EvalContext) evalOutcome {
	return func(ctx *EvalContext) evalOutcome {
		o, ok := ctx.read(key)
		if !ok {
			if ctx != nil && ctx.Conflicts != nil {
				if cids, conflicted := ctx.Conflicts[key]; conflicted && len(cids) > 0 {
					return evalOutcome{
						Status:     domain.ControlUnknown,
						Actual:     "conflicting evidence",
						Reason:     fmt.Sprintf("conflicting macOS evidence for %s", key),
						ReasonCode: domain.ReasonConflictingEvidence,
						Confidence: "low",
						Evidence:   append([]string(nil), cids...),
					}
				}
			}
			return evalOutcome{
				Status:     domain.ControlUnknown,
				Actual:     "not collected",
				Reason:     fmt.Sprintf("%s (%s)", macMissingEvidenceReason, key),
				ReasonCode: domain.ReasonMissingEvidence,
				Confidence: "low",
			}
		}
		if bad, valid := validateObservation(ctx, key, o); !valid {
			return bad
		}
		evIDs := obsEvidenceIDs(ctx, key, o)
		return check(strings.TrimSpace(o.Value), evIDs)
	}
}

func macEvalObs(key string, check func(val string) (bool, string)) func(*EvalContext) evalOutcome {
	return macEvalObsStrict(key, func(val string, evIDs []string) evalOutcome {
		pass, reason := check(val)
		st := domain.ControlFail
		if pass {
			st = domain.ControlPass
		}
		return evalOutcome{
			Status:     st,
			Actual:     val,
			Reason:     reason,
			Confidence: "high",
			Evidence:   evIDs,
		}
	})
}

func macEvalBool(key string, want bool) func(*EvalContext) evalOutcome {
	return compare(key, "=", macEvalBoolRule(key, want), strconv.FormatBool(want))
}

func macEvalBoolRule(key string, want bool) func(*EvalContext) evalOutcome {
	return macEvalObsStrict(key, func(val string, evIDs []string) evalOutcome {
		got, ok := parseStrictBool(val)
		if !ok {
			return evalOutcome{Status: domain.ControlUnknown, Actual: val, Reason: fmt.Sprintf("observed non-boolean %s=%q, expected %t", key, val, want), ReasonCode: domain.ReasonParseError, Confidence: "low", Evidence: evIDs}
		}
		if got == want {
			return evalOutcome{Status: domain.ControlPass, Actual: val, Reason: fmt.Sprintf("observed %s=%t", key, got), Confidence: "high", Evidence: evIDs}
		}
		return evalOutcome{Status: domain.ControlFail, Actual: val, Reason: fmt.Sprintf("observed %s=%t, expected %t", key, got, want), Confidence: "high", Evidence: evIDs}
	})
}

func macEvalZero(key string) func(*EvalContext) evalOutcome {
	return compare(key, "=", macEvalZeroRule(key), "0")
}

func macEvalZeroRule(key string) func(*EvalContext) evalOutcome {
	return macEvalObsStrict(key, func(val string, evIDs []string) evalOutcome {
		n, ok := parseStrictNonNegInt(val)
		if !ok {
			return evalOutcome{Status: domain.ControlUnknown, Actual: val, Reason: fmt.Sprintf("observed invalid count %s=%q (expected non-negative integer)", key, val), ReasonCode: domain.ReasonParseError, Confidence: "low", Evidence: evIDs}
		}
		if n == 0 {
			return evalOutcome{Status: domain.ControlPass, Actual: val, Reason: fmt.Sprintf("observed %s=0", key), Confidence: "high", Evidence: evIDs}
		}
		return evalOutcome{Status: domain.ControlFail, Actual: val, Reason: fmt.Sprintf("observed %s=%d, expected 0", key, n), Confidence: "high", Evidence: evIDs}
	})
}

func macEvalMinInt(key string, minVal int) func(*EvalContext) evalOutcome {
	return compare(key, ">=", macEvalMinIntRule(key, minVal), itoa(minVal))
}

func macEvalMinIntRule(key string, minVal int) func(*EvalContext) evalOutcome {
	return macEvalObsStrict(key, func(val string, evIDs []string) evalOutcome {
		n, ok := parseStrictInt(val)
		if !ok {
			return evalOutcome{Status: domain.ControlUnknown, Actual: val, Reason: fmt.Sprintf("observed non-integer %s=%q, expected >= %d", key, val, minVal), ReasonCode: domain.ReasonParseError, Confidence: "low", Evidence: evIDs}
		}
		if n >= minVal {
			return evalOutcome{Status: domain.ControlPass, Actual: val, Reason: fmt.Sprintf("observed %s=%d (>= %d)", key, n, minVal), Confidence: "high", Evidence: evIDs}
		}
		return evalOutcome{Status: domain.ControlFail, Actual: val, Reason: fmt.Sprintf("observed %s=%d, expected >= %d", key, n, minVal), Confidence: "high", Evidence: evIDs}
	})
}

func macEvalMaxInt(key string, maxVal int) func(*EvalContext) evalOutcome {
	return compare(key, "<=", macEvalMaxIntRule(key, maxVal), itoa(maxVal))
}

func macEvalMaxIntRule(key string, maxVal int) func(*EvalContext) evalOutcome {
	return macEvalObsStrict(key, func(val string, evIDs []string) evalOutcome {
		n, ok := parseStrictInt(val)
		if !ok {
			return evalOutcome{Status: domain.ControlUnknown, Actual: val, Reason: fmt.Sprintf("observed non-integer %s=%q, expected 0..%d", key, val, maxVal), ReasonCode: domain.ReasonParseError, Confidence: "low", Evidence: evIDs}
		}
		if n >= 0 && n <= maxVal {
			return evalOutcome{Status: domain.ControlPass, Actual: val, Reason: fmt.Sprintf("observed %s=%d (0..%d)", key, n, maxVal), Confidence: "high", Evidence: evIDs}
		}
		return evalOutcome{Status: domain.ControlFail, Actual: val, Reason: fmt.Sprintf("observed %s=%d, expected 0..%d", key, n, maxVal), Confidence: "high", Evidence: evIDs}
	})
}

func macEvalRangeInt(key string, minVal, maxVal int) func(*EvalContext) evalOutcome {
	return compare(key, "between", macEvalRangeIntRule(key, minVal, maxVal), itoa(minVal), itoa(maxVal))
}

func macEvalRangeIntRule(key string, minVal, maxVal int) func(*EvalContext) evalOutcome {
	return macEvalObsStrict(key, func(val string, evIDs []string) evalOutcome {
		n, ok := parseStrictInt(val)
		if !ok {
			return evalOutcome{Status: domain.ControlUnknown, Actual: val, Reason: fmt.Sprintf("observed non-integer %s=%q, expected %d..%d", key, val, minVal, maxVal), ReasonCode: domain.ReasonParseError, Confidence: "low", Evidence: evIDs}
		}
		if n >= minVal && n <= maxVal {
			return evalOutcome{Status: domain.ControlPass, Actual: val, Reason: fmt.Sprintf("observed %s=%d (%d..%d)", key, n, minVal, maxVal), Confidence: "high", Evidence: evIDs}
		}
		return evalOutcome{Status: domain.ControlFail, Actual: val, Reason: fmt.Sprintf("observed %s=%d, expected %d..%d", key, n, minVal, maxVal), Confidence: "high", Evidence: evIDs}
	})
}

func macEvalEq(key, want string) func(*EvalContext) evalOutcome {
	return compare(key, "=", macEvalEqRule(key, want), want)
}

func macEvalEqRule(key, want string) func(*EvalContext) evalOutcome {
	_, wantIsInt := parseStrictInt(want)
	return macEvalObsStrict(key, func(val string, evIDs []string) evalOutcome {
		if wantIsInt {
			if _, ok := parseStrictInt(val); !ok {
				return evalOutcome{Status: domain.ControlUnknown, Actual: val, Reason: fmt.Sprintf("observed non-integer %s=%q, expected %s", key, val, want), ReasonCode: domain.ReasonParseError, Confidence: "low", Evidence: evIDs}
			}
		}
		if strings.EqualFold(val, want) {
			return evalOutcome{Status: domain.ControlPass, Actual: val, Reason: fmt.Sprintf("observed %s=%s", key, val), Confidence: "high", Evidence: evIDs}
		}
		return evalOutcome{Status: domain.ControlFail, Actual: val, Reason: fmt.Sprintf("observed %s=%s, expected %s", key, val, want), Confidence: "high", Evidence: evIDs}
	})
}

var macGitHelper = macEvalObsStrict(domain.GitHelperKey, func(val string, ids []string) evalOutcome {
	if !domain.IsGitHelperClass(val) {
		return evalOutcome{Status: domain.ControlUnknown, Reason: "Git helper classification is unavailable.", ReasonCode: domain.ReasonParseError, Confidence: "low", Evidence: ids}
	}
	out := evalOutcome{Status: domain.ControlPass, Reason: "No plaintext store helper was identified in the inspected user configuration.", Actual: val, Confidence: "high", Evidence: ids}
	if val == "store" {
		out.Status = domain.ControlFail
		out.Reason = "A user configuration selects the plaintext store helper."
	}
	return out
})

func macEvalNotEq(key, forbidden string) func(*EvalContext) evalOutcome {
	return compare(key, "!=", macEvalNotEqRule(key, forbidden), forbidden)
}

func macEvalNotEqRule(key, forbidden string) func(*EvalContext) evalOutcome {
	return macEvalObs(key, func(val string) (bool, string) {
		if !strings.EqualFold(val, forbidden) {
			return true, fmt.Sprintf("observed %s=%s (not %s)", key, val, forbidden)
		}
		return false, fmt.Sprintf("observed forbidden %s=%s", key, val)
	})
}

func macEvalOneOf(key string, allowed ...string) func(*EvalContext) evalOutcome {
	return compare(key, "one_of", macEvalOneOfRule(key, allowed...), allowed...)
}

func macEvalOneOfRule(key string, allowed ...string) func(*EvalContext) evalOutcome {
	return macEvalObs(key, func(val string) (bool, string) {
		for _, a := range allowed {
			if strings.EqualFold(val, a) {
				return true, fmt.Sprintf("observed %s=%s", key, val)
			}
		}
		return false, fmt.Sprintf("observed %s=%s, expected one of [%s]", key, val, strings.Join(allowed, ", "))
	})
}

// darwinCatalogPart1 defines 126 macOS security controls across Domains 1–9:
// macos-platform (18), macos-gatekeeper (12), macos-accounts (18),
// macos-storage (12), macos-privacy (12), macos-firewall (14),
// macos-sharing (14), macos-ssh (14), and macos-launch (12).
func darwinCatalogPart1() []ControlSpec {
	return []ControlSpec{
		// =====================================================================
		// DOMAIN 1: macos-platform (LASA-MACOS-BOOT-001 .. LASA-MACOS-BOOT-018)
		// =====================================================================
		{
			ID: "LASA-MACOS-BOOT-001", Version: "1", Domain: "macos-platform", Severity: "high",
			Title:        "Running macOS release is supported and receives Apple security updates",
			Expected:     "macos.platform.os_supported = true",
			Explanation:  "Verifies the installed macOS major version against Apple's actively maintained release window using SystemVersion.plist.",
			Impact:       "End-of-life macOS versions no longer receive kernel, WebKit, or security subsystem patches from Apple.",
			Remediation:  "Upgrade the Mac to a currently supported macOS release via System Settings > General > Software Update or managed MDM update enforcement.",
			Verification: "sw_vers -productVersion",
			References:   []string{"https://support.apple.com/en-us/100100", "https://pages.nist.gov/macos_security/"},
			Limitations:  []string{"Support lifecycle determination depends on the embedded Apple release lifecycle table bundled with LASA."},
			SupportedOS:  darwinOS, MandatoryIn: macAllBaselines, Applicable: appAlways,
			Evaluate: macEvalBool("macos.platform.os_supported", true),
		},
		{
			ID: "LASA-MACOS-BOOT-002", Version: "1", Domain: "macos-platform", Severity: "medium",
			Title:        "Automatic check for macOS software updates is enabled",
			Expected:     "macos.platform.autoupdate.check_enabled = true",
			Explanation:  "Inspects /Library/Preferences/com.apple.SoftwareUpdate AutomaticCheckEnabled and managed MDM preference domains.",
			Impact:       "Disabling update checks delays awareness and installation of security patches.",
			Remediation:  "Enable automatic update checks: sudo defaults write /Library/Preferences/com.apple.SoftwareUpdate AutomaticCheckEnabled -bool true.",
			Verification: "defaults read /Library/Preferences/com.apple.SoftwareUpdate AutomaticCheckEnabled",
			References:   []string{"https://support.apple.com/guide/security/welcome/web", "https://pages.nist.gov/macos_security/"},
			Limitations:  []string{"Organizations that patch solely through MDM DDM schedules should document an explicit baseline exception if local checks are suppressed."},
			SupportedOS:  darwinOS, MandatoryIn: macAllBaselines, Applicable: appAlways,
			Evaluate: macEvalBool("macos.platform.autoupdate.check_enabled", true),
		},
		{
			ID: "LASA-MACOS-BOOT-003", Version: "1", Domain: "macos-platform", Severity: "medium",
			Title:        "Automatic download of new macOS updates is enabled",
			Expected:     "macos.platform.autoupdate.download_enabled = true",
			Explanation:  "Checks AutomaticDownload in com.apple.SoftwareUpdate so security patches are staged before installation.",
			Impact:       "Security updates wait on manual downloads, prolonging exposure to publicly disclosed vulnerabilities.",
			Remediation:  "Enable automatic download: sudo defaults write /Library/Preferences/com.apple.SoftwareUpdate AutomaticDownload -bool true.",
			Verification: "defaults read /Library/Preferences/com.apple.SoftwareUpdate AutomaticDownload",
			References:   []string{"https://pages.nist.gov/macos_security/", "https://csrc.nist.gov/pubs/sp/800/53/r5/upd1/final"},
			Limitations:  []string{"Air-gapped or metered environments may stage updates through an internal caching server or MDM."},
			SupportedOS:  darwinOS, MandatoryIn: macWorkstationBaselines, Applicable: appAlways,
			Evaluate: macEvalBool("macos.platform.autoupdate.download_enabled", true),
		},
		{
			ID: "LASA-MACOS-BOOT-004", Version: "1", Domain: "macos-platform", Severity: "high",
			Title:        "Automatic installation of macOS system updates is enabled",
			Expected:     "macos.platform.autoupdate.os_install_enabled = true",
			Explanation:  "Checks AutomaticallyInstallMacOSUpdates in com.apple.SoftwareUpdate and managed profile overlays.",
			Impact:       "Uninstalled macOS updates leave known privilege escalation and remote code execution flaws unpatched.",
			Remediation:  "Enable automatic macOS update installation: sudo defaults write /Library/Preferences/com.apple.SoftwareUpdate AutomaticallyInstallMacOSUpdates -bool true.",
			Verification: "defaults read /Library/Preferences/com.apple.SoftwareUpdate AutomaticallyInstallMacOSUpdates",
			References:   []string{"https://support.apple.com/guide/security/welcome/web", "https://pages.nist.gov/macos_security/"},
			Limitations:  []string{"CI build agents that pin exact OS images may defer automatic OS installs via managed change control."},
			SupportedOS:  darwinOS, MandatoryIn: macWorkstationBaselines, Applicable: appAlways,
			Evaluate: macEvalBool("macos.platform.autoupdate.os_install_enabled", true),
		},
		{
			ID: "LASA-MACOS-BOOT-005", Version: "1", Domain: "macos-platform", Severity: "high",
			Title:        "Automatic installation of Rapid Security Responses and security data files is enabled",
			Expected:     "macos.platform.autoupdate.critical_install_enabled = true",
			Explanation:  "Verifies CriticalUpdateInstall and ConfigDataInstall in com.apple.SoftwareUpdate so XProtect data and Rapid Security Responses deploy promptly.",
			Impact:       "Disabling security data file updates prevents XProtect rules and emergency browser/kernel mitigations from arriving automatically.",
			Remediation:  "Enable critical and config data updates: sudo defaults write /Library/Preferences/com.apple.SoftwareUpdate CriticalUpdateInstall -bool true && sudo defaults write /Library/Preferences/com.apple.SoftwareUpdate ConfigDataInstall -bool true.",
			Verification: "defaults read /Library/Preferences/com.apple.SoftwareUpdate CriticalUpdateInstall && defaults read /Library/Preferences/com.apple.SoftwareUpdate ConfigDataInstall",
			References:   []string{"https://support.apple.com/guide/security/rapid-security-responses-sec947503048/web", "https://pages.nist.gov/macos_security/"},
			Limitations:  []string{"Requires network connectivity to Apple update endpoints or an internal caching proxy to receive updates."},
			SupportedOS:  darwinOS, MandatoryIn: macAllBaselines, Applicable: appAlways,
			Evaluate: macEvalBool("macos.platform.autoupdate.critical_install_enabled", true),
		},
		{
			ID: "LASA-MACOS-BOOT-006", Version: "1", Domain: "macos-platform", Severity: "critical",
			Title:        "Apple Silicon Startup Security Policy is set to Full Security",
			Expected:     "macos.platform.secure_boot.policy = full",
			Explanation:  "Checks Apple Silicon LocalPolicy / bputil security mode to confirm hardware-rooted Full Security boot verification.",
			Impact:       "Reduced or Permissive Security permits downgraded OS versions, unsigned kernel collections, or third-party kexts to weaken boot integrity.",
			Remediation:  "Boot into macOS Recovery, open Startup Security Utility, and set the boot volume policy to Full Security.",
			Verification: "bputil -d",
			References:   []string{"https://support.apple.com/guide/security/startup-security-policy-control-sec7d92dc49f/web", "https://attack.mitre.org/techniques/T1542/"},
			Limitations:  []string{"Applies only to Apple Silicon (arm64) hardware; reading detailed LocalPolicy fields may require root privileges."},
			SupportedOS:  darwinOS, MandatoryIn: macAppleSiliconBaselines,
			Applicable: macApplicableIfObserved("macos.platform.arch", "arm64", "Apple Silicon Startup Security Policy applies only to arm64 Macs"),
			Evaluate:   macEvalEq("macos.platform.secure_boot.policy", "full"),
		},
		{
			ID: "LASA-MACOS-BOOT-007", Version: "1", Domain: "macos-platform", Severity: "high",
			Title:        "Intel T2 Secure Boot is set to Full Security",
			Expected:     "macos.platform.t2.secure_boot = full",
			Explanation:  "Verifies the Apple T2 Security Chip Secure Boot setting on Intel-based Macs via NVRAM / nvram hardware state.",
			Impact:       "Medium or No Security allows older or unverified bootloaders and kernels to start on T2-equipped Intel Macs.",
			Remediation:  "Boot into macOS Recovery, launch Startup Security Utility, and select Full Security under Secure Boot.",
			Verification: "nvram 94b73556-2197-4702-82a8-3e1337dafbfb:AppleSecureBootPolicy",
			References:   []string{"https://support.apple.com/guide/security/startup-security-utility-on-intel-based-macs-sec7a4b5d0f2/web"},
			Limitations:  []string{"Applies only to Intel Macs equipped with the Apple T2 Security Chip."},
			SupportedOS:  darwinOS, MandatoryIn: macIntelBaselines,
			Applicable: macApplicableIfObserved("macos.platform.arch", "x86_64", "Intel T2 Secure Boot applies only to x86_64 Macs"),
			Evaluate:   macEvalEq("macos.platform.t2.secure_boot", "full"),
		},
		{
			ID: "LASA-MACOS-BOOT-008", Version: "1", Domain: "macos-platform", Severity: "high",
			Title:        "Booting from external or removable media is disallowed on Intel Macs",
			Expected:     "macos.platform.t2.external_boot_allowed = false",
			Explanation:  "Checks whether Startup Security Utility permits booting from external USB or Thunderbolt storage on Intel Macs.",
			Impact:       "Allowing external boot enables an attacker with physical access to boot an alternate OS and bypass local OS controls.",
			Remediation:  "Boot into macOS Recovery, open Startup Security Utility, and select Disallow booting from external or removable media.",
			Verification: "nvram 94b73556-2197-4702-82a8-3e1337dafbfb:AppleSecureBootPolicy",
			References:   []string{"https://support.apple.com/guide/security/startup-security-utility-on-intel-based-macs-sec7a4b5d0f2/web", "https://attack.mitre.org/techniques/T1542/"},
			Limitations:  []string{"Applies only to Intel-based Mac hardware; Apple Silicon governs external booting via Recovery LocalPolicy."},
			SupportedOS:  darwinOS, MandatoryIn: macIntelBaselines,
			Applicable: macApplicableIfObserved("macos.platform.arch", "x86_64", "Intel external boot restriction applies only to x86_64 Macs"),
			Evaluate:   macEvalBool("macos.platform.t2.external_boot_allowed", false),
		},
		{
			ID: "LASA-MACOS-BOOT-009", Version: "1", Domain: "macos-platform", Severity: "high",
			Title:        "EFI firmware password is enabled on Intel Macs",
			Expected:     "macos.platform.efi.firmware_password_enabled = true",
			Explanation:  "Queries firmwarepasswd -check to verify that an EFI firmware password protects Intel startup modes and Recovery.",
			Impact:       "Without an EFI firmware password, a physically present attacker can enter single-user mode, target disk mode, or Recovery without authorization.",
			Remediation:  "Set a firmware password via MDM SetFirmwarePassword command or in macOS Recovery using Startup Security Utility.",
			Verification: "sudo firmwarepasswd -check",
			References:   []string{"https://support.apple.com/guide/security/startup-security-utility-on-intel-based-macs-sec7a4b5d0f2/web", "https://pages.nist.gov/macos_security/"},
			Limitations:  []string{"Applies only to Intel Macs; Apple Silicon replaces firmware passwords with Recovery Lock and FileVault user authentication. Checking requires root."},
			SupportedOS:  darwinOS, MandatoryIn: macIntelBaselines,
			Applicable: macApplicableIfObserved("macos.platform.arch", "x86_64", "EFI firmware password applies only to x86_64 Intel Macs"),
			Evaluate:   macEvalBool("macos.platform.efi.firmware_password_enabled", true),
		},
		{
			ID: "LASA-MACOS-BOOT-010", Version: "1", Domain: "macos-platform", Severity: "critical",
			Title:        "System Integrity Protection (SIP) is enabled",
			Expected:     "macos.platform.sip.enabled = true",
			Explanation:  "Checks kernel CSR configuration via csrutil status / syscall to verify that System Integrity Protection is active.",
			Impact:       "Disabling SIP allows even compromised root processes to modify protected OS binaries, inject code into Apple processes, and tamper with security databases.",
			Remediation:  "Boot into macOS Recovery and run 'csrutil enable', then reboot normally.",
			Verification: "csrutil status",
			References:   []string{"https://support.apple.com/guide/security/system-integrity-protection-secb7ea06b49/web", "https://attack.mitre.org/techniques/T1562/001/"},
			Limitations:  []string{"macOS virtual machines may expose different Recovery workflows depending on the hypervisor."},
			SupportedOS:  darwinOS, MandatoryIn: macAllBaselines, Applicable: appAlways,
			Evaluate: macEvalBool("macos.platform.sip.enabled", true),
		},
		{
			ID: "LASA-MACOS-BOOT-011", Version: "1", Domain: "macos-platform", Severity: "critical",
			Title:        "SIP filesystem protection is enforced without overrides",
			Expected:     "macos.platform.sip.fs_protection = true",
			Explanation:  "Inspects the CSR_ALLOW_UNRESTRICTED_FS bit to confirm protected OS directories remain immutable even to root.",
			Impact:       "Allowing unrestricted filesystem writes lets privileged malware modify system paths and persistent OS components.",
			Remediation:  "Boot into macOS Recovery and run 'csrutil enable' without --without fs flags.",
			Verification: "csrutil status",
			References:   []string{"https://support.apple.com/guide/security/system-integrity-protection-secb7ea06b49/web"},
			Limitations:  []string{"Requires parsing detailed SIP configuration flags from csrutil or csr_get_active_config."},
			SupportedOS:  darwinOS, MandatoryIn: macAllBaselines, Applicable: appAlways,
			Evaluate: macEvalBool("macos.platform.sip.fs_protection", true),
		},
		{
			ID: "LASA-MACOS-BOOT-012", Version: "1", Domain: "macos-platform", Severity: "critical",
			Title:        "SIP kernel extension signing enforcement is active",
			Expected:     "macos.platform.sip.kext_signing = true",
			Explanation:  "Checks the CSR_ALLOW_UNTRUSTED_KEXTS bit to confirm unsigned kernel extensions cannot be loaded.",
			Impact:       "Disabling kext signing allows unsigned kernel rootkits to load into ring 0 and subvert every OS security boundary.",
			Remediation:  "Re-enable full SIP in macOS Recovery with 'csrutil enable'.",
			Verification: "csrutil status",
			References:   []string{"https://support.apple.com/guide/security/system-integrity-protection-secb7ea06b49/web", "https://attack.mitre.org/techniques/T1547/006/"},
			Limitations:  []string{"Reflects live kernel CSR state; pending Recovery changes take effect only after reboot."},
			SupportedOS:  darwinOS, MandatoryIn: macAllBaselines, Applicable: appAlways,
			Evaluate: macEvalBool("macos.platform.sip.kext_signing", true),
		},
		{
			ID: "LASA-MACOS-BOOT-013", Version: "1", Domain: "macos-platform", Severity: "high",
			Title:        "SIP process debugging restrictions are active",
			Expected:     "macos.platform.sip.debug_restrictions = true",
			Explanation:  "Verifies CSR_ALLOW_TASK_FOR_PID is clear so arbitrary processes cannot attach to or inject into Apple-protected processes.",
			Impact:       "Relaxing task_for_pid restrictions enables credential theft and TCC bypass by injecting into entitled system daemons.",
			Remediation:  "Restore full SIP in macOS Recovery with 'csrutil enable' without --without debug.",
			Verification: "csrutil status",
			References:   []string{"https://support.apple.com/guide/security/system-integrity-protection-secb7ea06b49/web", "https://attack.mitre.org/techniques/T1055/"},
			Limitations:  []string{"Kernel debugging workstations require an explicit policy exception if debug flags are intentionally enabled."},
			SupportedOS:  darwinOS, MandatoryIn: macAllBaselines, Applicable: appAlways,
			Evaluate: macEvalBool("macos.platform.sip.debug_restrictions", true),
		},
		{
			ID: "LASA-MACOS-BOOT-014", Version: "1", Domain: "macos-platform", Severity: "high",
			Title:        "SIP DTrace and NVRAM protections are active",
			Expected:     "macos.platform.sip.dtrace_nvram_protected = true",
			Explanation:  "Verifies CSR_ALLOW_UNRESTRICTED_DTRACE and CSR_ALLOW_UNRESTRICTED_NVRAM are both clear.",
			Impact:       "Unrestricted NVRAM allows tampering with boot-args, while unrestricted DTrace enables live kernel memory inspection.",
			Remediation:  "Restore default SIP protections in macOS Recovery using 'csrutil enable'.",
			Verification: "csrutil status",
			References:   []string{"https://support.apple.com/guide/security/system-integrity-protection-secb7ea06b49/web"},
			Limitations:  []string{"Evaluates active CSR flags reported by the running kernel."},
			SupportedOS:  darwinOS, MandatoryIn: macAllBaselines, Applicable: appAlways,
			Evaluate: macEvalBool("macos.platform.sip.dtrace_nvram_protected", true),
		},
		{
			ID: "LASA-MACOS-BOOT-015", Version: "1", Domain: "macos-platform", Severity: "critical",
			Title:        "Signed System Volume (SSV) is cryptographically sealed",
			Expected:     "macos.platform.ssv.sealed = true",
			Explanation:  "Checks diskutil apfs list and csrutil authenticated-root status to confirm the root OS volume is booted from a sealed cryptographic snapshot.",
			Impact:       "An unsealed system volume indicates authenticated-root verification was disabled, allowing persistent tampering with macOS OS files.",
			Remediation:  "Re-enable authenticated root in macOS Recovery ('csrutil authenticated-root enable') and reinstall macOS if the seal was broken.",
			Verification: "csrutil authenticated-root status && diskutil apfs list",
			References:   []string{"https://support.apple.com/guide/security/signed-system-volume-security-secd698747c9/web"},
			Limitations:  []string{"Applies to macOS 11 Big Sur and newer APFS system volumes."},
			SupportedOS:  darwinOS, MandatoryIn: macAllBaselines, Applicable: appAlways,
			Evaluate: macEvalBool("macos.platform.ssv.sealed", true),
		},
		{
			ID: "LASA-MACOS-BOOT-016", Version: "1", Domain: "macos-platform", Severity: "high",
			Title:        "Legacy third-party kernel extensions (kexts) are absent",
			Expected:     "macos.platform.kext.third_party_count = 0",
			Explanation:  "Audits loaded non-Apple kernel extensions via kmutil / kextstat to identify deprecated ring-0 third-party drivers.",
			Impact:       "Third-party kexts execute with full kernel privileges, widen attack surface, and require Reduced Security on Apple Silicon.",
			Remediation:  "Replace legacy kernel extensions with modern DriverKit or System Extensions and remove unused kext bundles from /Library/Extensions.",
			Verification: "kmutil showloaded --list-only | grep -v com.apple.",
			References:   []string{"https://support.apple.com/guide/security/kernel-extensions-sec8e454101b/web", "https://attack.mitre.org/techniques/T1547/006/"},
			Limitations:  []string{"Specialized hardware drivers without DriverKit equivalents may require an explicit baseline exception."},
			SupportedOS:  darwinOS, MandatoryIn: macEnterpriseHardened, Applicable: appAlways,
			Evaluate: macEvalZero("macos.platform.kext.third_party_count"),
		},
		{
			ID: "LASA-MACOS-BOOT-017", Version: "1", Domain: "macos-platform", Severity: "high",
			Title:        "System Extensions are properly signed and free of unverified or developer-mode overrides",
			Expected:     "macos.platform.sysext.unverified_count = 0",
			Explanation:  "Inspects systemextensionsctl list and developer mode state to detect unsigned, unverified, or unexpectedly activated system extensions.",
			Impact:       "Unverified Endpoint Security or Network Extensions can intercept all host traffic and process events.",
			Remediation:  "Disable systemextensionsctl developer mode in production and remove unapproved system extensions via their parent application.",
			Verification: "systemextensionsctl list && systemextensionsctl developer status",
			References:   []string{"https://developer.apple.com/documentation/systemextensions", "https://support.apple.com/guide/security/system-extensions-sec763354032/web"},
			Limitations:  []string{"Legitimate EDR/VPN system extensions pass when properly notarized, team-signed, and developer mode is off."},
			SupportedOS:  darwinOS, MandatoryIn: macAllBaselines, Applicable: appAlways,
			Evaluate: macEvalZero("macos.platform.sysext.unverified_count"),
		},
		{
			ID: "LASA-MACOS-BOOT-018", Version: "1", Domain: "macos-platform", Severity: "high",
			Title:        "Kernel boot arguments are free of unsafe debug or AMFI-disabling flags and Safe Boot is inactive",
			Expected:     "macos.platform.boot_args.unsafe_count = 0",
			Explanation:  "Inspects kern.bootargs and kern.safeboot sysctls for dangerous overrides such as amfi_get_out_of_my_way=1, cs_enforcement_disable=1, debug=, or Safe Boot mode.",
			Impact:       "AMFI or code-signing boot-arg overrides disable macOS signature enforcement across the entire system.",
			Remediation:  "Clear unsafe NVRAM boot-args via 'sudo nvram -d boot-args' (in Recovery if SIP-protected) and reboot into normal mode.",
			Verification: "sysctl kern.bootargs kern.safeboot",
			References:   []string{"https://support.apple.com/guide/security/protecting-code-integrity-sec3ad8e6e53/web", "https://attack.mitre.org/techniques/T1562/001/"},
			Limitations:  []string{"Empty kern.bootargs is expected on standard production Macs."},
			SupportedOS:  darwinOS, MandatoryIn: macAllBaselines, Applicable: appAlways,
			Evaluate: macEvalZero("macos.platform.boot_args.unsafe_count"),
		},

		// =====================================================================
		// DOMAIN 2: macos-gatekeeper (LASA-MACOS-GK-001 .. LASA-MACOS-GK-012)
		// =====================================================================
		{
			ID: "LASA-MACOS-GK-001", Version: "1", Domain: "macos-gatekeeper", Severity: "critical",
			Title:        "Gatekeeper master assessment policy is enabled",
			Expected:     "macos.gatekeeper.enabled = true",
			Explanation:  "Verifies spctl --status reports assessments enabled so downloaded software is checked for valid Developer ID signatures and notarization.",
			Impact:       "Disabling Gatekeeper allows untrusted, unsigned, or malicious downloaded applications to run without verification.",
			Remediation:  "Enable Gatekeeper: sudo spctl --master-enable (or enforce com.apple.systempolicy.control via MDM).",
			Verification: "spctl --status",
			References:   []string{"https://support.apple.com/guide/security/gatekeeper-and-runtime-protection-sec5599b66df/web", "https://attack.mitre.org/techniques/T1553/001/"},
			Limitations:  []string{"Command-line binaries without quarantine attributes may bypass Gatekeeper GUI checks unless notarization/AMFI applies."},
			SupportedOS:  darwinOS, MandatoryIn: macAllBaselines, Applicable: appAlways,
			Evaluate: macEvalBool("macos.gatekeeper.enabled", true),
		},
		{
			ID: "LASA-MACOS-GK-002", Version: "1", Domain: "macos-gatekeeper", Severity: "high",
			Title:        "Gatekeeper restricts applications to App Store or identified developers",
			Expected:     "macos.gatekeeper.assessment_policy in [app_store, identified_developers]",
			Explanation:  "Checks com.apple.systempolicy.control EnableAssessment and AllowIdentifiedDevelopers so 'Anywhere' execution is not permitted.",
			Impact:       "Permitting 'Anywhere' allows arbitrary unsigned applications from the internet to execute.",
			Remediation:  "Configure System Settings > Privacy & Security > Allow applications downloaded from to 'App Store' or 'App Store and identified developers'.",
			Verification: "spctl --status && defaults read /var/db/SystemPolicy-prefs.plist",
			References:   []string{"https://support.apple.com/guide/security/gatekeeper-and-runtime-protection-sec5599b66df/web", "https://pages.nist.gov/macos_security/"},
			Limitations:  []string{"High-security fleets may further restrict to app_store only via custom baseline policy."},
			SupportedOS:  darwinOS, MandatoryIn: macAllBaselines, Applicable: appAlways,
			Evaluate: macEvalOneOf("macos.gatekeeper.assessment_policy", "app_store", "identified_developers"),
		},
		{
			ID: "LASA-MACOS-GK-003", Version: "1", Domain: "macos-gatekeeper", Severity: "high",
			Title:        "LaunchServices quarantine extended attribute enforcement is active",
			Expected:     "macos.gatekeeper.quarantine_enforced = true",
			Explanation:  "Checks com.apple.LaunchServices LSQuarantine so files downloaded by browsers and mail clients receive com.apple.quarantine metadata.",
			Impact:       "Disabling LSQuarantine suppresses Gatekeeper and XProtect first-launch checks on downloaded payloads.",
			Remediation:  "Remove any override disabling quarantine: defaults delete com.apple.LaunchServices LSQuarantine (or set to true via MDM).",
			Verification: "defaults read com.apple.LaunchServices LSQuarantine",
			References:   []string{"https://support.apple.com/guide/security/gatekeeper-and-runtime-protection-sec5599b66df/web", "https://attack.mitre.org/techniques/T1553/001/"},
			Limitations:  []string{"Per-user preference overrides must be inspected for active user accounts where permissions allow."},
			SupportedOS:  darwinOS, MandatoryIn: macAllBaselines, Applicable: appAlways,
			Evaluate: macEvalBool("macos.gatekeeper.quarantine_enforced", true),
		},
		{
			ID: "LASA-MACOS-GK-004", Version: "1", Domain: "macos-gatekeeper", Severity: "critical",
			Title:        "XProtect malware signature bundle is installed",
			Expected:     "macos.gatekeeper.xprotect.installed = true",
			Explanation:  "Verifies the Apple XProtect.bundle YARA/signature database exists and is readable on disk.",
			Impact:       "Missing XProtect signatures remove Apple's built-in signature-based malware blocking at launch time.",
			Remediation:  "Trigger an immediate system data file update: sudo softwareupdate --background-critical.",
			Verification: "ls -la /Library/Apple/System/Library/CoreServices/XProtect.bundle",
			References:   []string{"https://support.apple.com/guide/security/protecting-against-malware-in-macos-sec469d47bd8/web"},
			Limitations:  []string{"Verifies bundle presence and structure; does not perform active malware scanning."},
			SupportedOS:  darwinOS, MandatoryIn: macAllBaselines, Applicable: appAlways,
			Evaluate: macEvalBool("macos.gatekeeper.xprotect.installed", true),
		},
		{
			ID: "LASA-MACOS-GK-005", Version: "1", Domain: "macos-gatekeeper", Severity: "high",
			Title:        "XProtect signature definitions are current",
			Expected:     "macos.gatekeeper.xprotect.current = true",
			Explanation:  "Compares XProtect.bundle CFBundleShortVersionString and modification timestamp against freshness expectations.",
			Impact:       "Stale XProtect definitions fail to block recently discovered macOS stealers and trojans.",
			Remediation:  "Run 'sudo softwareupdate --background-critical' and ensure ConfigDataInstall is enabled.",
			Verification: "defaults read /Library/Apple/System/Library/CoreServices/XProtect.bundle/Contents/Info.plist CFBundleShortVersionString",
			References:   []string{"https://support.apple.com/guide/security/protecting-against-malware-in-macos-sec469d47bd8/web"},
			Limitations:  []string{"Freshness assessment in offline mode relies on local bundle age relative to scan timestamp."},
			SupportedOS:  darwinOS, MandatoryIn: macAllBaselines, Applicable: appAlways,
			Evaluate: macEvalBool("macos.gatekeeper.xprotect.current", true),
		},
		{
			ID: "LASA-MACOS-GK-006", Version: "1", Domain: "macos-gatekeeper", Severity: "high",
			Title:        "XProtect Remediator background scanner is installed and operational",
			Expected:     "macos.gatekeeper.xprotect_remediator.present = true",
			Explanation:  "Verifies XProtect.app (XProtect Remediator) is present and scheduled for periodic background malware remediation.",
			Impact:       "Without XProtect Remediator, known macOS malware families already written to disk are not automatically cleaned.",
			Remediation:  "Update system data files using 'sudo softwareupdate --background-critical' and verify XProtect.app integrity.",
			Verification: "ls -la /Library/Apple/System/Library/CoreServices/XProtect.app",
			References:   []string{"https://support.apple.com/guide/security/protecting-against-malware-in-macos-sec469d47bd8/web"},
			Limitations:  []string{"Inspecting recent XProtect Remediator execution logs may require elevated Unified Logging access."},
			SupportedOS:  darwinOS, MandatoryIn: macAllBaselines, Applicable: appAlways,
			Evaluate: macEvalBool("macos.gatekeeper.xprotect_remediator.present", true),
		},
		{
			ID: "LASA-MACOS-GK-007", Version: "1", Domain: "macos-gatekeeper", Severity: "medium",
			Title:        "XProtect Behavioral Service (XPBS) is active",
			Expected:     "macos.gatekeeper.xprotect_behavioral.active = true",
			Explanation:  "Checks presence and service status of Apple's XProtect Behavioral Service (Bastion/XProtectBehaviorService) on supported macOS releases.",
			Impact:       "Missing or disabled behavioral protection reduces detection of suspicious runtime execution chains.",
			Remediation:  "Ensure macOS is updated to a supported release with SIP enabled and system data files current.",
			Verification: "launchctl print system/com.apple.XProtect.daemon.scan 2>/dev/null || ls /Library/Apple/System/Library/CoreServices/XProtect.app",
			References:   []string{"https://support.apple.com/guide/security/protecting-against-malware-in-macos-sec469d47bd8/web"},
			Limitations:  []string{"Exact XPBS daemon naming varies across macOS 13–15 releases."},
			SupportedOS:  darwinOS, MandatoryIn: macEnterpriseHardened, Applicable: appAlways,
			Evaluate: macEvalBool("macos.gatekeeper.xprotect_behavioral.active", true),
		},
		{
			ID: "LASA-MACOS-GK-008", Version: "1", Domain: "macos-gatekeeper", Severity: "medium",
			Title:        "Malware Removal Tool (MRT) and remediation metadata are consistent",
			Expected:     "macos.gatekeeper.mrt.metadata_valid = true",
			Explanation:  "Validates MRT.app metadata and Apple remediation component consistency without tampered bundles.",
			Impact:       "Corrupted or missing remediation metadata can indicate incomplete OS updates or security tool tampering.",
			Remediation:  "Run 'sudo softwareupdate --background-critical' and verify Apple security bundles are sealed.",
			Verification: "defaults read /Library/Apple/System/Library/CoreServices/MRT.app/Contents/Info.plist CFBundleShortVersionString",
			References:   []string{"https://support.apple.com/guide/security/protecting-against-malware-in-macos-sec469d47bd8/web"},
			Limitations:  []string{"Modern macOS relies primarily on XProtect Remediator; MRT metadata remains validated where installed."},
			SupportedOS:  darwinOS, MandatoryIn: macEnterpriseHardened, Applicable: appAlways,
			Evaluate: macEvalBool("macos.gatekeeper.mrt.metadata_valid", true),
		},
		{
			ID: "LASA-MACOS-GK-009", Version: "1", Domain: "macos-gatekeeper", Severity: "high",
			Title:        "No unsigned applications are installed in /Applications",
			Expected:     "macos.gatekeeper.apps.unsigned_count = 0",
			Explanation:  "Inspects Mach-O code signature load commands (LC_CODE_SIGNATURE) for application bundles under /Applications.",
			Impact:       "Unsigned applications provide no publisher accountability and cannot be verified for post-install tampering.",
			Remediation:  "Remove unsigned applications or replace them with Developer ID signed builds from the vendor.",
			Verification: "for a in /Applications/*.app; do codesign -v \"$a\" || echo \"UNSIGNED: $a\"; done",
			References:   []string{"https://developer.apple.com/documentation/security/code_signing_services", "https://cwe.mitre.org/data/definitions/347.html"},
			Limitations:  []string{"Inspects /Applications top-level bundles; user-local ~/Applications bundles may require additional scope."},
			SupportedOS:  darwinOS, MandatoryIn: macNonDevBaselines, Applicable: appAlways,
			Evaluate: macEvalZero("macos.gatekeeper.apps.unsigned_count"),
		},
		{
			ID: "LASA-MACOS-GK-010", Version: "1", Domain: "macos-gatekeeper", Severity: "high",
			Title:        "No ad-hoc signed third-party applications are installed in /Applications",
			Expected:     "macos.gatekeeper.apps.adhoc_signed_count = 0",
			Explanation:  "Detects applications signed solely with ad-hoc linker signatures (CS_ADHOC) lacking a trusted Apple or Developer ID certificate chain.",
			Impact:       "Ad-hoc signatures satisfy Apple Silicon arm64 execution requirements without proving publisher identity or Apple notarization.",
			Remediation:  "Replace ad-hoc signed software in /Applications with properly Developer ID signed and notarized releases.",
			Verification: "for a in /Applications/*.app; do codesign -dv \"$a\" 2>&1 | grep -q 'Signature=adhoc' && echo \"ADHOC: $a\"; done",
			References:   []string{"https://support.apple.com/guide/security/code-signing-requirements-sec9479035f1/web", "https://attack.mitre.org/techniques/T1553/002/"},
			Limitations:  []string{"Local developer builds in /Applications may intentionally be ad-hoc signed and should be scoped out on developer profiles."},
			SupportedOS:  darwinOS, MandatoryIn: macNonDevBaselines, Applicable: appAlways,
			Evaluate: macEvalZero("macos.gatekeeper.apps.adhoc_signed_count"),
		},
		{
			ID: "LASA-MACOS-GK-011", Version: "1", Domain: "macos-gatekeeper", Severity: "high",
			Title:        "Third-party applications in /Applications are Apple notarized",
			Expected:     "macos.gatekeeper.apps.unnotarized_count = 0",
			Explanation:  "Checks stapled notarization tickets and spctl assessment status for third-party applications in /Applications.",
			Impact:       "Unnotarized applications have not undergone Apple's automated malware and hardening checks.",
			Remediation:  "Update or replace unnotarized apps with notarized vendor releases.",
			Verification: "for a in /Applications/*.app; do spctl -a -vv \"$a\" 2>&1 | grep -q 'Notarized' || echo \"CHECK: $a\"; done",
			References:   []string{"https://developer.apple.com/documentation/security/notarizing_macos_software_before_distribution"},
			Limitations:  []string{"Offline scans rely on stapled notarization tickets; unstapled notarized apps cannot be verified online without network access."},
			SupportedOS:  darwinOS, MandatoryIn: macEnterpriseHardened, Applicable: appAlways,
			Evaluate: macEvalZero("macos.gatekeeper.apps.unnotarized_count"),
		},
		{
			ID: "LASA-MACOS-GK-012", Version: "1", Domain: "macos-gatekeeper", Severity: "medium",
			Title:        "Gatekeeper policy database contains no overly broad path or label bypasses",
			Expected:     "macos.gatekeeper.override_bypass_count = 0",
			Explanation:  "Audits custom spctl --list assessment rules for permissive allow rules targeting broad directories or disabled labels.",
			Impact:       "Custom Gatekeeper bypass rules allow arbitrary malicious payloads placed under whitelisted paths to run unchallenged.",
			Remediation:  "Remove unauthorized Gatekeeper rules with 'sudo spctl --remove --rule <id>' and manage allowances via MDM.",
			Verification: "spctl --list",
			References:   []string{"https://support.apple.com/guide/security/gatekeeper-and-runtime-protection-sec5599b66df/web"},
			Limitations:  []string{"Inspection of /var/db/SystemPolicy requires root privileges for complete visibility."},
			SupportedOS:  darwinOS, MandatoryIn: macEnterpriseHardened, Applicable: appAlways,
			Evaluate: macEvalZero("macos.gatekeeper.override_bypass_count"),
		},

		// =====================================================================
		// DOMAIN 3: macos-accounts (LASA-MACOS-ACCT-001 .. LASA-MACOS-ACCT-018)
		// =====================================================================
		{
			ID: "LASA-MACOS-ACCT-001", Version: "1", Domain: "macos-accounts", Severity: "critical",
			Title:        "macOS root user account is disabled",
			Expected:     "macos.accounts.root_enabled = false",
			Explanation:  "Checks Open Directory (dscl . -read /Users/root AuthenticationAuthority) to confirm the root user has no active password hash.",
			Impact:       "An enabled root account allows direct superuser login without individual accountability and increases credential brute-force risk.",
			Remediation:  "Disable the root account using 'sudo dsenableroot -d'.",
			Verification: "dscl . -read /Users/root AuthenticationAuthority",
			References:   []string{"https://support.apple.com/en-us/102367", "https://pages.nist.gov/macos_security/"},
			Limitations:  []string{"Evaluates local Open Directory root account state only."},
			SupportedOS:  darwinOS, MandatoryIn: macAllBaselines, Applicable: appAlways,
			Evaluate: macEvalBool("macos.accounts.root_enabled", false),
		},
		{
			ID: "LASA-MACOS-ACCT-002", Version: "1", Domain: "macos-accounts", Severity: "high",
			Title:        "Automatic login is disabled",
			Expected:     "macos.accounts.autologin_enabled = false",
			Explanation:  "Checks com.apple.loginwindow autoLoginUser and /etc/kcpassword to ensure no user logs in automatically at boot.",
			Impact:       "Automatic login bypasses local authentication on boot and undermines FileVault and screen-lock protections.",
			Remediation:  "Disable automatic login in System Settings > Users & Groups and remove /etc/kcpassword if present.",
			Verification: "defaults read /Library/Preferences/com.apple.loginwindow autoLoginUser",
			References:   []string{"https://pages.nist.gov/macos_security/", "https://cwe.mitre.org/data/definitions/287.html"},
			Limitations:  []string{"Reading /etc/kcpassword existence may require elevated permissions."},
			SupportedOS:  darwinOS, MandatoryIn: macAllBaselines, Applicable: appAlways,
			Evaluate: macEvalBool("macos.accounts.autologin_enabled", false),
		},
		{
			ID: "LASA-MACOS-ACCT-003", Version: "1", Domain: "macos-accounts", Severity: "high",
			Title:        "Guest user account is disabled",
			Expected:     "macos.accounts.guest_enabled = false",
			Explanation:  "Inspects com.apple.loginwindow GuestEnabled to verify unauthenticated guest logins are disabled.",
			Impact:       "Guest login grants unauthenticated physical users local system execution and network pivot capability.",
			Remediation:  "Disable Guest account: sudo defaults write /Library/Preferences/com.apple.loginwindow GuestEnabled -bool false.",
			Verification: "defaults read /Library/Preferences/com.apple.loginwindow GuestEnabled",
			References:   []string{"https://pages.nist.gov/macos_security/", "https://csrc.nist.gov/pubs/sp/800/53/r5/upd1/final"},
			Limitations:  []string{"Managed MDM profiles take precedence over local loginwindow plist values."},
			SupportedOS:  darwinOS, MandatoryIn: macAllBaselines, Applicable: appAlways,
			Evaluate: macEvalBool("macos.accounts.guest_enabled", false),
		},
		{
			ID: "LASA-MACOS-ACCT-004", Version: "1", Domain: "macos-accounts", Severity: "high",
			Title:        "Guest access to shared SMB and AFP folders is disabled",
			Expected:     "macos.accounts.guest_shares_enabled = false",
			Explanation:  "Checks com.apple.smb.server AllowGuestAccess and com.apple.AppleFileServer guestAccess.",
			Impact:       "Enabling guest file sharing exposes shared folders on the local network without authentication.",
			Remediation:  "Disable guest share access: sudo defaults write /Library/Preferences/SystemConfiguration/com.apple.smb.server AllowGuestAccess -bool false.",
			Verification: "defaults read /Library/Preferences/SystemConfiguration/com.apple.smb.server AllowGuestAccess",
			References:   []string{"https://pages.nist.gov/macos_security/", "https://cwe.mitre.org/data/definitions/306.html"},
			Limitations:  []string{"Checks system preference files; active SMB share ACLs are evaluated under sharing controls."},
			SupportedOS:  darwinOS, MandatoryIn: macAllBaselines, Applicable: appAlways,
			Evaluate: macEvalBool("macos.accounts.guest_shares_enabled", false),
		},
		{
			ID: "LASA-MACOS-ACCT-005", Version: "1", Domain: "macos-accounts", Severity: "medium",
			Title:        "Local administrator account count is minimized",
			Expected:     "macos.accounts.admin_count in 1..2",
			Explanation:  "Counts human local user accounts in the admin group (excluding root) via Open Directory.",
			Impact:       "Excessive local administrator accounts expand privilege-escalation targets and weaken least-privilege isolation.",
			Remediation:  "Demote non-administrative users to standard accounts in System Settings > Users & Groups or with 'sudo dseditgroup -o edit -d <user> -t user admin'.",
			Verification: "dscl . -read /Groups/admin GroupMembership",
			References:   []string{"https://csrc.nist.gov/pubs/sp/800/53/r5/upd1/final", "https://cwe.mitre.org/data/definitions/250.html"},
			Limitations:  []string{"Shared developer or lab Macs may legitimately require more than two admins via an explicit policy exception."},
			SupportedOS:  darwinOS, MandatoryIn: macEnterpriseHardened, Applicable: appAlways,
			Evaluate: macEvalRangeInt("macos.accounts.admin_count", 1, 2),
		},
		{
			ID: "LASA-MACOS-ACCT-006", Version: "1", Domain: "macos-accounts", Severity: "high",
			Title:        "Account password policy enforces minimum length of at least 12 characters",
			Expected:     "macos.accounts.pwpolicy.min_length >= 12",
			Explanation:  "Inspects pwpolicy -getaccountpolicies and MDM passcode payload for minimum password length.",
			Impact:       "Short local account passwords weaken FileVault volume unlock keys and offline password-cracking resistance.",
			Remediation:  "Enforce a minimum password length of 12 or more characters via MDM Passcode profile or pwpolicy.",
			Verification: "pwpolicy -getaccountpolicies",
			References:   []string{"https://pages.nist.gov/macos_security/", "https://pages.nist.gov/800-63-3/sp800-63b.html"},
			Limitations:  []string{"Existing accounts created before policy enforcement may retain shorter passwords until next rotation."},
			SupportedOS:  darwinOS, MandatoryIn: macEnterpriseHardened, Applicable: appAlways,
			Evaluate: macEvalMinInt("macos.accounts.pwpolicy.min_length", 12),
		},
		{
			ID: "LASA-MACOS-ACCT-007", Version: "1", Domain: "macos-accounts", Severity: "medium",
			Title:        "Account password policy enforces character complexity requirements",
			Expected:     "macos.accounts.pwpolicy.complexity_enabled = true",
			Explanation:  "Checks pwpolicy XML predicates or MDM Passcode complexity flags for alphanumeric/special character rules.",
			Impact:       "Simple or purely numeric passwords are trivial to guess against local login or FileVault unlock prompts.",
			Remediation:  "Deploy an MDM Passcode profile requiring alphanumeric passwords and complex characters.",
			Verification: "pwpolicy -getaccountpolicies",
			References:   []string{"https://pages.nist.gov/macos_security/", "https://cwe.mitre.org/data/definitions/521.html"},
			Limitations:  []string{"Organizations adopting NIST SP 800-63B long passphrases without composition rules may mark this control optional."},
			SupportedOS:  darwinOS, MandatoryIn: macEnterpriseOnly, Applicable: appAlways,
			Evaluate: macEvalBool("macos.accounts.pwpolicy.complexity_enabled", true),
		},
		{
			ID: "LASA-MACOS-ACCT-008", Version: "1", Domain: "macos-accounts", Severity: "high",
			Title:        "Account lockout threshold limits consecutive failed login attempts to at most 5",
			Expected:     "macos.accounts.pwpolicy.max_failed_attempts in 1..5",
			Explanation:  "Inspects policyAttributeMaximumFailedAuthentications in pwpolicy or maxFailedAttempts in MDM Passcode profiles.",
			Impact:       "Unlimited login attempts facilitate online password guessing on shared or network-reachable Macs.",
			Remediation:  "Configure maximum failed login attempts to 5 or fewer via MDM Passcode profile or pwpolicy.",
			Verification: "pwpolicy -getaccountpolicies",
			References:   []string{"https://pages.nist.gov/macos_security/", "https://attack.mitre.org/techniques/T1110/"},
			Limitations:  []string{"Verifies configured policy; Secure Enclave hardware anti-replay delays on Apple Silicon operate independently."},
			SupportedOS:  darwinOS, MandatoryIn: macEnterpriseHardened, Applicable: appAlways,
			Evaluate: macEvalRangeInt("macos.accounts.pwpolicy.max_failed_attempts", 1, 5),
		},
		{
			ID: "LASA-MACOS-ACCT-009", Version: "1", Domain: "macos-accounts", Severity: "medium",
			Title:        "Password history prevents reuse of at least the last 5 passwords",
			Expected:     "macos.accounts.pwpolicy.history_count >= 5",
			Explanation:  "Checks policyAttributePasswordHistoryDepth in pwpolicy or pinHistory in managed MDM profiles.",
			Impact:       "Lack of password history enables immediate cycling back to previously compromised passwords.",
			Remediation:  "Set password history depth to at least 5 via MDM Passcode profile or pwpolicy.",
			Verification: "pwpolicy -getaccountpolicies",
			References:   []string{"https://pages.nist.gov/macos_security/", "https://csrc.nist.gov/pubs/sp/800/53/r5/upd1/final"},
			Limitations:  []string{"Applies to local account password changes governed by Open Directory."},
			SupportedOS:  darwinOS, MandatoryIn: macEnterpriseOnly, Applicable: appAlways,
			Evaluate: macEvalMinInt("macos.accounts.pwpolicy.history_count", 5),
		},
		{
			ID: "LASA-MACOS-ACCT-010", Version: "1", Domain: "macos-accounts", Severity: "high",
			Title:        "Screen saver or display lock activates within 20 minutes of inactivity",
			Expected:     "macos.accounts.screenlock.idle_timeout_sec in 1..1200",
			Explanation:  "Checks com.apple.screensaver idleTime (and managed profile settings) to confirm an active idle timeout between 1 and 1200 seconds.",
			Impact:       "An unlocked unattended Mac allows immediate physical access to user sessions, keychains, and corporate data.",
			Remediation:  "Set screen lock idle time to 1200 seconds or less in System Settings > Lock Screen or via MDM com.apple.screensaver profile.",
			Verification: "defaults -currentHost read com.apple.screensaver idleTime",
			References:   []string{"https://pages.nist.gov/macos_security/", "https://csrc.nist.gov/pubs/sp/800/53/r5/upd1/final"},
			Limitations:  []string{"Per-user ByHost screen saver preferences require reading the active console user's domain."},
			SupportedOS:  darwinOS, MandatoryIn: macWorkstationBaselines, Applicable: appAlways,
			Evaluate: macEvalRangeInt("macos.accounts.screenlock.idle_timeout_sec", 1, 1200),
		},
		{
			ID: "LASA-MACOS-ACCT-011", Version: "1", Domain: "macos-accounts", Severity: "high",
			Title:        "Password is required immediately (<= 5 seconds) after sleep or screen saver begins",
			Expected:     "macos.accounts.screenlock.ask_password_delay_sec in 0..5",
			Explanation:  "Checks sysadminctl -screenLock status and com.apple.screensaver askForPassword / askForPasswordDelay.",
			Impact:       "A long grace period after display sleep allows an unauthorized person to wake the session without authenticating.",
			Remediation:  "Require password immediately after screen saver or display sleep in System Settings > Lock Screen or via MDM.",
			Verification: "sysadminctl -screenLock status",
			References:   []string{"https://pages.nist.gov/macos_security/", "https://support.apple.com/guide/security/welcome/web"},
			Limitations:  []string{"Screen lock grace period is evaluated per active user context."},
			SupportedOS:  darwinOS, MandatoryIn: macWorkstationBaselines, Applicable: appAlways,
			Evaluate: macEvalMaxInt("macos.accounts.screenlock.ask_password_delay_sec", 5),
		},
		{
			ID: "LASA-MACOS-ACCT-012", Version: "1", Domain: "macos-accounts", Severity: "medium",
			Title:        "Login window prompts for Name and Password instead of listing local accounts",
			Expected:     "macos.accounts.loginwindow.show_fullname = true",
			Explanation:  "Checks com.apple.loginwindow SHOWFULLNAME to ensure usernames are not enumerated on the login screen.",
			Impact:       "Displaying a clickable user list discloses valid account names to anyone with physical or screen-sharing access.",
			Remediation:  "Configure login window to Name and Password: sudo defaults write /Library/Preferences/com.apple.loginwindow SHOWFULLNAME -bool true.",
			Verification: "defaults read /Library/Preferences/com.apple.loginwindow SHOWFULLNAME",
			References:   []string{"https://pages.nist.gov/macos_security/"},
			Limitations:  []string{"FileVault pre-boot login on single-user personal Macs still displays FileVault-enabled users."},
			SupportedOS:  darwinOS, MandatoryIn: macEnterpriseHardened, Applicable: appAlways,
			Evaluate: macEvalBool("macos.accounts.loginwindow.show_fullname", true),
		},
		{
			ID: "LASA-MACOS-ACCT-013", Version: "1", Domain: "macos-accounts", Severity: "low",
			Title:        "Password hints are disabled at the login window",
			Expected:     "macos.accounts.loginwindow.password_hints_enabled = false",
			Explanation:  "Verifies com.apple.loginwindow RetriesUntilHint is set to 0 so hints are never shown after failed logins.",
			Impact:       "Password hints leak information about user passwords to physically present attackers.",
			Remediation:  "Disable password hints: sudo defaults write /Library/Preferences/com.apple.loginwindow RetriesUntilHint -int 0.",
			Verification: "defaults read /Library/Preferences/com.apple.loginwindow RetriesUntilHint",
			References:   []string{"https://pages.nist.gov/macos_security/", "https://cwe.mitre.org/data/definitions/521.html"},
			Limitations:  []string{"Checks system-wide loginwindow policy; per-user hints stored in Open Directory are suppressed when RetriesUntilHint is 0."},
			SupportedOS:  darwinOS, MandatoryIn: macWorkstationBaselines, Applicable: appAlways,
			Evaluate: macEvalBool("macos.accounts.loginwindow.password_hints_enabled", false),
		},
		{
			ID: "LASA-MACOS-ACCT-014", Version: "1", Domain: "macos-accounts", Severity: "medium",
			Title:        "Fast User Switching is disabled",
			Expected:     "macos.accounts.fast_user_switching_enabled = false",
			Explanation:  "Checks /Library/Preferences/.GlobalPreferences MultipleSessionEnabled to confirm Fast User Switching is disabled.",
			Impact:       "Fast User Switching keeps background user sessions and unlocked keychains resident in memory while another user operates the Mac.",
			Remediation:  "Disable Fast User Switching: sudo defaults write /Library/Preferences/.GlobalPreferences MultipleSessionEnabled -bool false.",
			Verification: "defaults read /Library/Preferences/.GlobalPreferences MultipleSessionEnabled",
			References:   []string{"https://pages.nist.gov/macos_security/"},
			Limitations:  []string{"Multi-user family personal Macs may choose to leave Fast User Switching enabled."},
			SupportedOS:  darwinOS, MandatoryIn: macEnterpriseHardened, Applicable: appAlways,
			Evaluate: macEvalBool("macos.accounts.fast_user_switching_enabled", false),
		},
		{
			ID: "LASA-MACOS-ACCT-015", Version: "1", Domain: "macos-accounts", Severity: "medium",
			Title:        "Secure Token and Bootstrap Token posture is healthy",
			Expected:     "macos.accounts.tokens.healthy = true",
			Explanation:  "Evaluates sysadminctl -secureTokenStatus and profiles status -type bootstraptoken to confirm cryptographic token health for FileVault and MDM management.",
			Impact:       "Broken Secure Token or missing Bootstrap Token prevents authorized FileVault management, OS updates on Apple Silicon, and account recovery.",
			Remediation:  "Grant Secure Token to designated admin accounts and escrow the Bootstrap Token via 'sudo profiles install -type bootstraptoken' on MDM-enrolled Macs.",
			Verification: "sudo profiles status -type bootstraptoken && sysadminctl -secureTokenStatus $(whoami)",
			References:   []string{"https://support.apple.com/guide/deployment/use-secure-and-bootstrap-tokens-dep24dbdcf9e/web"},
			Limitations:  []string{"Bootstrap Token applies primarily to MDM-enrolled Macs; Secure Token check requires querying active local users."},
			SupportedOS:  darwinOS, MandatoryIn: macEnterpriseOnly, Applicable: appAlways,
			Evaluate: macEvalBool("macos.accounts.tokens.healthy", true),
		},
		{
			ID: "LASA-MACOS-ACCT-016", Version: "1", Domain: "macos-accounts", Severity: "high",
			Title:        "No passwordless (NOPASSWD) sudo rules are configured",
			Expected:     "macos.accounts.sudo.nopasswd_count = 0",
			Explanation:  "Parses /etc/sudoers and /etc/sudoers.d/* for NOPASSWD directives granting unauthenticated root elevation.",
			Impact:       "NOPASSWD allows any compromised process in the user's session to silently escalate to root without credentials or Touch ID.",
			Remediation:  "Remove NOPASSWD entries using 'sudo visudo' and inspect files under /etc/sudoers.d/.",
			Verification: "sudo grep -rn 'NOPASSWD' /etc/sudoers /etc/sudoers.d/ 2>/dev/null || true",
			References:   []string{"https://attack.mitre.org/techniques/T1548/003/", "https://pages.nist.gov/macos_security/"},
			Limitations:  []string{"Inspecting /etc/sudoers and /etc/sudoers.d requires root privileges."},
			SupportedOS:  darwinOS, MandatoryIn: macAllBaselines, Applicable: appAlways,
			Evaluate: macEvalZero("macos.accounts.sudo.nopasswd_count"),
		},
		{
			ID: "LASA-MACOS-ACCT-017", Version: "1", Domain: "macos-accounts", Severity: "medium",
			Title:        "Sudo authentication cache timeout (timestamp_timeout) is 5 minutes or less",
			Expected:     "macos.accounts.sudo.timestamp_timeout_min in 0..5",
			Explanation:  "Checks Defaults timestamp_timeout in /etc/sudoers and /etc/sudoers.d/* so cached sudo privileges expire promptly.",
			Impact:       "Long or negative (infinite) sudo timeouts let subsequent processes hijack elevated privileges without re-authentication.",
			Remediation:  "Set 'Defaults timestamp_timeout=0' (or <= 5) in /etc/sudoers.d/security using visudo -f.",
			Verification: "sudo sudo -V | grep -i 'Authentication timestamp timeout'",
			References:   []string{"https://pages.nist.gov/macos_security/", "https://attack.mitre.org/techniques/T1548/003/"},
			Limitations:  []string{"Requires root access to parse /etc/sudoers and drop-in files reliably."},
			SupportedOS:  darwinOS, MandatoryIn: macEnterpriseHardened, Applicable: appAlways,
			Evaluate: macEvalMaxInt("macos.accounts.sudo.timestamp_timeout_min", 5),
		},
		{
			ID: "LASA-MACOS-ACCT-018", Version: "1", Domain: "macos-accounts", Severity: "medium",
			Title:        "Sudo enforces per-TTY authentication tickets (tty_tickets)",
			Expected:     "macos.accounts.sudo.tty_tickets_enabled = true",
			Explanation:  "Verifies sudoers does not disable tty_tickets (or set timestamp_type=global) so privilege tokens cannot be shared across terminals.",
			Impact:       "Global sudo timestamps allow a malicious background script to reuse a sudo authentication performed in another terminal window.",
			Remediation:  "Ensure 'Defaults !tty_tickets' and 'Defaults timestamp_type=global' are absent, and explicitly enforce 'Defaults timestamp_type=tty' in sudoers.",
			Verification: "sudo grep -rnE 'tty_tickets|timestamp_type' /etc/sudoers /etc/sudoers.d/ 2>/dev/null || true",
			References:   []string{"https://pages.nist.gov/macos_security/", "https://attack.mitre.org/techniques/T1548/003/"},
			Limitations:  []string{"Requires root privileges to inspect /etc/sudoers and /etc/sudoers.d/*."},
			SupportedOS:  darwinOS, MandatoryIn: macAllBaselines, Applicable: appAlways,
			Evaluate: macEvalBool("macos.accounts.sudo.tty_tickets_enabled", true),
		},

		// =====================================================================
		// DOMAIN 4: macos-storage (LASA-MACOS-STOR-001 .. LASA-MACOS-STOR-012)
		// =====================================================================
		{
			ID: "LASA-MACOS-STOR-001", Version: "1", Domain: "macos-storage", Severity: "critical",
			Title:        "FileVault full-disk encryption is enabled on the root APFS volume",
			Expected:     "macos.storage.filevault.enabled = true",
			Explanation:  "Checks fdesetup status and APFS Data volume encryption metadata to confirm FileVault is active.",
			Impact:       "Without FileVault, a lost or stolen Mac exposes user documents, credentials, SSH keys, and keychains via physical disk extraction.",
			Remediation:  "Enable FileVault in System Settings > Privacy & Security > FileVault or via 'sudo fdesetup enable' / MDM policy.",
			Verification: "fdesetup status",
			References:   []string{"https://support.apple.com/guide/security/volume-encryption-with-filevault-sec4c6dc1b6e/web", "https://pages.nist.gov/macos_security/"},
			Limitations:  []string{"Virtual machines on encrypted hosts may report FileVault disabled inside the guest."},
			SupportedOS:  darwinOS, MandatoryIn: macPhysicalBaselines, Applicable: appAlways,
			Evaluate: macEvalBool("macos.storage.filevault.enabled", true),
		},
		{
			ID: "LASA-MACOS-STOR-002", Version: "1", Domain: "macos-storage", Severity: "high",
			Title:        "FileVault volume encryption is complete and not paused or decrypting",
			Expected:     "macos.storage.filevault.state = encrypted",
			Explanation:  "Verifies FileVault has completed encryption and is neither stalled mid-conversion nor actively decrypting.",
			Impact:       "Incomplete or actively decrypting FileVault states leave blocks on storage unencrypted at rest.",
			Remediation:  "Keep the Mac powered on until FileVault encryption finishes, or re-enable FileVault if decryption was triggered.",
			Verification: "fdesetup status",
			References:   []string{"https://support.apple.com/guide/security/volume-encryption-with-filevault-sec4c6dc1b6e/web"},
			Limitations:  []string{"Recently provisioned Macs may temporarily report encrypting while initial conversion finishes."},
			SupportedOS:  darwinOS, MandatoryIn: macPhysicalBaselines, Applicable: appAlways,
			Evaluate: macEvalEq("macos.storage.filevault.state", "encrypted"),
		},
		{
			ID: "LASA-MACOS-STOR-003", Version: "1", Domain: "macos-storage", Severity: "medium",
			Title:        "FileVault recovery key escrow policy is configured",
			Expected:     "macos.storage.filevault.recovery_escrowed = true",
			Explanation:  "Checks for configured Personal Recovery Key (PRK) MDM escrow or Institutional Recovery Key (IRK) via fdesetup haspersonalrecoverykey / hasinstitutionalrecoverykey.",
			Impact:       "Unescrowed recovery keys risk permanent data loss or uncontrolled local recovery key handling on managed Macs.",
			Remediation:  "Configure FileVault PRK escrow in your MDM solution and rotate/escrow the recovery key using 'sudo fdesetup changerecovery -personal'.",
			Verification: "sudo fdesetup haspersonalrecoverykey && sudo fdesetup hasinstitutionalrecoverykey",
			References:   []string{"https://support.apple.com/guide/deployment/intro-to-filevault-dep82064ec40/web"},
			Limitations:  []string{"Verifies local PRK/IRK status and MDM escrow profile presence; cannot verify remote MDM server storage directly."},
			SupportedOS:  darwinOS, MandatoryIn: macEnterpriseOnly, Applicable: appAlways,
			Evaluate: macEvalBool("macos.storage.filevault.recovery_escrowed", true),
		},
		{
			ID: "LASA-MACOS-STOR-004", Version: "1", Domain: "macos-storage", Severity: "high",
			Title:        "FileVault key is evicted from memory on standby (DestroyFVKeyOnStandby)",
			Expected:     "macos.storage.pmset.destroy_fv_key_on_standby = true",
			Explanation:  "Checks DestroyFVKeyOnStandby for each power source in the PowerManagement preference files. LASA reads the files; it does not run pmset or observe where keys are held.",
			Impact:       "With the setting off, macOS is not asked to discard the FileVault key on standby. Whether that exposes key material depends on physical possession of the Mac, its actual standby behavior and its hardware protections.",
			Remediation:  "Change the source that governs the failing power source. Where managed preferences set it, change the MDM power settings. Otherwise set that source only with pmset (-b battery, -c power adapter, -u UPS). Unlocking from standby will then ask for the password.",
			Verification: "pmset -g custom",
			References:   []string{"https://support.apple.com/guide/security/volume-encryption-with-filevault-sec4c6dc1b6e/web", "https://pages.nist.gov/macos_security/"},
			Limitations:  []string{"Exposure depends on the Mac model. Apple silicon and T2 Macs protect volume keys with the Secure Enclave, so this setting alone does not show that keys are accessible in memory.", "Virtual machines are not applicable."},
			SupportedOS:  darwinOS, MandatoryIn: macHighSecurityOnly, Applicable: appMacHardware,
			Evaluate: macEvalBool("macos.storage.pmset.destroy_fv_key_on_standby", true),
		},
		{
			ID: "LASA-MACOS-STOR-005", Version: "1", Domain: "macos-storage", Severity: "medium",
			Title:        "Hibernate mode 25 is configured for high-security sleep protection",
			Expected:     "macos.storage.pmset.hibernate_mode = 25",
			Explanation:  "Checks pmset -g hibernatemode to confirm RAM contents are written to encrypted storage and RAM power is removed during sleep.",
			Impact:       "Standard sleep mode (hibernatemode=3) keeps RAM powered, increasing physical memory-extraction risk on lost laptops.",
			Remediation:  "Set hibernate mode 25 on high-security laptops: sudo pmset -a hibernatemode 25.",
			Verification: "pmset -g | grep hibernatemode",
			References:   []string{"https://pages.nist.gov/macos_security/"},
			Limitations:  []string{"Increases wake latency and is primarily targeted at high-security laptops rather than always-on desktops or build agents."},
			SupportedOS:  darwinOS, MandatoryIn: macHighSecurityOnly, Applicable: appAlways,
			Evaluate: macEvalEq("macos.storage.pmset.hibernate_mode", "25"),
		},
		{
			ID: "LASA-MACOS-STOR-006", Version: "1", Domain: "macos-storage", Severity: "high",
			Title:        "All local non-system APFS data volumes are encrypted",
			Expected:     "macos.storage.apfs.unencrypted_data_volumes = 0",
			Explanation:  "Audits mounted internal APFS volumes via diskutil apfs list to verify secondary data partitions are encrypted.",
			Impact:       "Unencrypted secondary APFS data volumes bypass FileVault protection for files stored outside the primary Data volume.",
			Remediation:  "Encrypt secondary APFS data volumes using 'diskutil apfs encryptVolume <device> -user disk' or migrate data into the FileVault-protected volume.",
			Verification: "diskutil apfs list",
			References:   []string{"https://support.apple.com/guide/security/volume-encryption-with-filevault-sec4c6dc1b6e/web"},
			Limitations:  []string{"System Preboot, Recovery, and VM APFS roles are excluded from user data volume checks."},
			SupportedOS:  darwinOS, MandatoryIn: macPhysicalBaselines, Applicable: appAlways,
			Evaluate: macEvalZero("macos.storage.apfs.unencrypted_data_volumes"),
		},
		{
			ID: "LASA-MACOS-STOR-007", Version: "1", Domain: "macos-storage", Severity: "high",
			Title:        "Time Machine backup destinations are encrypted",
			Expected:     "macos.storage.timemachine.unencrypted_dest_count = 0",
			Explanation:  "Inspects tmutil destinationinfo when Time Machine is enabled to verify every backup target uses encryption.",
			Impact:       "Unencrypted Time Machine drives store complete plaintext copies of FileVault-protected user files.",
			Remediation:  "Enable encryption on all Time Machine backup destinations in System Settings > General > Time Machine.",
			Verification: "tmutil destinationinfo",
			References:   []string{"https://support.apple.com/guide/mac-help/keep-your-time-machine-backup-disk-secure-mh21241/mac"},
			Limitations:  []string{"Applies only when Time Machine backups are configured on the host."},
			SupportedOS:  darwinOS, MandatoryIn: macWorkstationBaselines,
			Applicable: macApplicableIfObserved("macos.storage.timemachine.enabled", "true", "Time Machine is not enabled on this macOS host"),
			Evaluate:   macEvalZero("macos.storage.timemachine.unencrypted_dest_count"),
		},
		{
			ID: "LASA-MACOS-STOR-008", Version: "1", Domain: "macos-storage", Severity: "medium",
			Title:        "External removable media auto-mount is restricted",
			Expected:     "macos.storage.external_media.automount_restricted = true",
			Explanation:  "Checks com.apple.systemuiserver / MDM media access restrictions governing removable USB and Thunderbolt storage mounting.",
			Impact:       "Unrestricted removable media mounting increases data exfiltration and malicious peripheral risks.",
			Remediation:  "Enforce removable media access policies (read-only or deny external storage) via MDM com.apple.systemuiserver / MediaAccess payload.",
			Verification: "profiles show -output stdout-xml | grep -i media || true",
			References:   []string{"https://pages.nist.gov/macos_security/", "https://attack.mitre.org/techniques/T1052/001/"},
			Limitations:  []string{"Personal and developer workstations commonly require external USB drives."},
			SupportedOS:  darwinOS, MandatoryIn: macHighSecurityOnly, Applicable: appAlways,
			Evaluate: macEvalBool("macos.storage.external_media.automount_restricted", true),
		},
		{
			ID: "LASA-MACOS-STOR-009", Version: "1", Domain: "macos-storage", Severity: "medium",
			Title:        "External mounted volumes enforce noexec or nosuid/quarantine restrictions",
			Expected:     "macos.storage.external_media.noexec_or_restricted = true",
			Explanation:  "Checks mount flags on external volumes under /Volumes for nosuid/nodev/noexec or managed restriction policies.",
			Impact:       "Executing untrusted binaries or honoring SUID bits directly from removable media bypasses local install controls.",
			Remediation:  "Mount removable volumes with nosuid,nodev,noexec flags or restrict external execution via Endpoint Security / MDM policy.",
			Verification: "mount | grep '/Volumes/'",
			References:   []string{"https://csrc.nist.gov/pubs/sp/800/53/r5/upd1/final", "https://attack.mitre.org/techniques/T1091/"},
			Limitations:  []string{"Evaluates currently mounted external volumes and system mount policy at scan time."},
			SupportedOS:  darwinOS, MandatoryIn: macHighSecurityOnly, Applicable: appAlways,
			Evaluate: macEvalBool("macos.storage.external_media.noexec_or_restricted", true),
		},
		{
			ID: "LASA-MACOS-STOR-010", Version: "1", Domain: "macos-storage", Severity: "medium",
			Title:        "Kernel process core dumps are disabled",
			Expected:     "macos.storage.coredump.enabled = false",
			Explanation:  "Checks sysctl kern.coredump to confirm crashing processes do not write raw memory images to /cores.",
			Impact:       "Core dumps can persist plaintext credentials, TLS session keys, and application secrets onto disk.",
			Remediation:  "Disable core dumps: sudo sysctl -w kern.coredump=0 and persist via launchd / sysctl configuration.",
			Verification: "sysctl kern.coredump",
			References:   []string{"https://cwe.mitre.org/data/definitions/528.html", "https://csrc.nist.gov/pubs/sp/800/53/r5/upd1/final"},
			Limitations:  []string{"Reflects live kernel sysctl state; developer crash debugging hosts may intentionally enable core dumps."},
			SupportedOS:  darwinOS, MandatoryIn: macEnterpriseHardened, Applicable: appAlways,
			Evaluate: macEvalBool("macos.storage.coredump.enabled", false),
		},
		{
			ID: "LASA-MACOS-STOR-011", Version: "1", Domain: "macos-storage", Severity: "high",
			Title:        "Virtual memory swap files are encrypted",
			Expected:     "macos.storage.swap.encrypted = true",
			Explanation:  "Checks sysctl vm.swapusage (encrypted flag) to verify paged-out memory is protected with AES encryption.",
			Impact:       "Unencrypted swap files can leak sensitive application memory and credentials onto persistent storage.",
			Remediation:  "Ensure macOS default encrypted swap is active and FileVault is enabled.",
			Verification: "sysctl vm.swapusage",
			References:   []string{"https://support.apple.com/guide/security/volume-encryption-with-filevault-sec4c6dc1b6e/web"},
			Limitations:  []string{"macOS enables swap encryption by default; this control detects explicit overrides or unsupported states."},
			SupportedOS:  darwinOS, MandatoryIn: macAllBaselines, Applicable: appAlways,
			Evaluate: macEvalBool("macos.storage.swap.encrypted", true),
		},
		{
			ID: "LASA-MACOS-STOR-012", Version: "1", Domain: "macos-storage", Severity: "medium",
			Title:        "No excessive stale local APFS snapshots retain deleted sensitive data",
			Expected:     "macos.storage.apfs.stale_snapshot_count = 0",
			Explanation:  "Inspects tmutil listlocalsnapshots / and APFS snapshot metadata for unexpectedly aged local snapshots.",
			Impact:       "Stale local snapshots can retain deleted credentials or sensitive files long after users remove them.",
			Remediation:  "Prune expired local APFS snapshots with 'tmutil deletelocalsnapshots <date>' and review backup schedules.",
			Verification: "tmutil listlocalsnapshots /",
			References:   []string{"https://csrc.nist.gov/pubs/sp/800/53/r5/upd1/final"},
			Limitations:  []string{"Normal 24-hour Time Machine local snapshots are expected and excluded from stale counts."},
			SupportedOS:  darwinOS, MandatoryIn: macHighSecurityOnly, Applicable: appAlways,
			Evaluate: macEvalZero("macos.storage.apfs.stale_snapshot_count"),
		},

		// =====================================================================
		// DOMAIN 5: macos-privacy (LASA-MACOS-PRIV-001 .. LASA-MACOS-PRIV-012)
		// =====================================================================
		{
			ID: "LASA-MACOS-PRIV-001", Version: "1", Domain: "macos-privacy", Severity: "critical",
			Title:        "Full Disk Access (TCC) contains no unsigned or unexpected applications",
			Expected:     "macos.privacy.tcc.fda_untrusted_count = 0",
			Explanation:  "Audits system TCC.db and MDM PPPC profiles for kTCCServiceSystemPolicyAllFiles grants to unsigned, ad-hoc, or unexpected clients.",
			Impact:       "Full Disk Access allows a process to read Mail, Messages, Safari cookies, TCC databases, and protected user files across the disk.",
			Remediation:  "Revoke unnecessary Full Disk Access grants in System Settings > Privacy & Security > Full Disk Access.",
			Verification: "sudo sqlite3 '/Library/Application Support/com.apple.TCC/TCC.db' \"SELECT client,auth_value FROM access WHERE service='kTCCServiceSystemPolicyAllFiles';\"",
			References:   []string{"https://support.apple.com/guide/security/controlling-app-access-to-files-secddd1d86a6/web", "https://attack.mitre.org/techniques/T1005/"},
			Limitations:  []string{"Reading /Library/Application Support/com.apple.TCC/TCC.db requires Full Disk Access and root privileges; without them LASA reports UNKNOWN."},
			SupportedOS:  darwinOS, MandatoryIn: macAllBaselines, Applicable: appAlways,
			Evaluate: macEvalZero("macos.privacy.tcc.fda_untrusted_count"),
		},
		{
			ID: "LASA-MACOS-PRIV-002", Version: "1", Domain: "macos-privacy", Severity: "high",
			Title:        "Accessibility TCC permissions contain no unsigned or unexpected applications",
			Expected:     "macos.privacy.tcc.accessibility_untrusted_count = 0",
			Explanation:  "Inspects kTCCServiceAccessibility grants in system TCC.db and PPPC profiles.",
			Impact:       "Accessibility privileges enable synthetic keystrokes, UI manipulation, and silent approval of security prompts.",
			Remediation:  "Remove unauthorized apps from System Settings > Privacy & Security > Accessibility.",
			Verification: "sudo sqlite3 '/Library/Application Support/com.apple.TCC/TCC.db' \"SELECT client,auth_value FROM access WHERE service='kTCCServiceAccessibility';\"",
			References:   []string{"https://support.apple.com/guide/security/controlling-app-access-to-files-secddd1d86a6/web", "https://attack.mitre.org/techniques/T1056/"},
			Limitations:  []string{"Reading system TCC.db requires Full Disk Access; restricted scans report UNKNOWN rather than PASS."},
			SupportedOS:  darwinOS, MandatoryIn: macAllBaselines, Applicable: appAlways,
			Evaluate: macEvalZero("macos.privacy.tcc.accessibility_untrusted_count"),
		},
		{
			ID: "LASA-MACOS-PRIV-003", Version: "1", Domain: "macos-privacy", Severity: "high",
			Title:        "Screen Recording TCC permissions contain no unsigned or unexpected applications",
			Expected:     "macos.privacy.tcc.screen_recording_untrusted_count = 0",
			Explanation:  "Audits kTCCServiceScreenCapture grants in system TCC.db and managed PPPC profiles.",
			Impact:       "Unauthorized Screen Recording grants allow silent capture of credentials, tokens, and confidential desktop windows.",
			Remediation:  "Revoke unapproved apps in System Settings > Privacy & Security > Screen & System Audio Recording.",
			Verification: "sudo sqlite3 '/Library/Application Support/com.apple.TCC/TCC.db' \"SELECT client,auth_value FROM access WHERE service='kTCCServiceScreenCapture';\"",
			References:   []string{"https://attack.mitre.org/techniques/T1113/", "https://support.apple.com/guide/security/controlling-app-access-to-files-secddd1d86a6/web"},
			Limitations:  []string{"Requires Full Disk Access to read system TCC.db."},
			SupportedOS:  darwinOS, MandatoryIn: macAllBaselines, Applicable: appAlways,
			Evaluate: macEvalZero("macos.privacy.tcc.screen_recording_untrusted_count"),
		},
		{
			ID: "LASA-MACOS-PRIV-004", Version: "1", Domain: "macos-privacy", Severity: "high",
			Title:        "Input Monitoring TCC permissions contain no unsigned or unexpected applications",
			Expected:     "macos.privacy.tcc.input_monitoring_untrusted_count = 0",
			Explanation:  "Audits kTCCServiceListenEvent grants in system TCC.db for untrusted or unsigned binaries.",
			Impact:       "Input Monitoring grants allow keylogging of passwords and sensitive input across all applications.",
			Remediation:  "Remove unauthorized entries from System Settings > Privacy & Security > Input Monitoring.",
			Verification: "sudo sqlite3 '/Library/Application Support/com.apple.TCC/TCC.db' \"SELECT client,auth_value FROM access WHERE service='kTCCServiceListenEvent';\"",
			References:   []string{"https://attack.mitre.org/techniques/T1056/001/", "https://support.apple.com/guide/security/controlling-app-access-to-files-secddd1d86a6/web"},
			Limitations:  []string{"Requires Full Disk Access to inspect system TCC.db."},
			SupportedOS:  darwinOS, MandatoryIn: macAllBaselines, Applicable: appAlways,
			Evaluate: macEvalZero("macos.privacy.tcc.input_monitoring_untrusted_count"),
		},
		{
			ID: "LASA-MACOS-PRIV-005", Version: "1", Domain: "macos-privacy", Severity: "medium",
			Title:        "Automation (AppleEvents) TCC policy contains no unexpected privileged grants",
			Expected:     "macos.privacy.tcc.automation_untrusted_count = 0",
			Explanation:  "Audits kTCCServiceAppleEvents grants in user/system TCC databases and PPPC profiles, especially targeting Terminal, Finder, or System Events.",
			Impact:       "Abused AppleEvents automation permits one app to drive System Events, Terminal, or browsers to escalate access.",
			Remediation:  "Review and revoke unnecessary grants in System Settings > Privacy & Security > Automation.",
			Verification: "sqlite3 ~/Library/Application\\ Support/com.apple.TCC/TCC.db \"SELECT client,indirect_object_identifier FROM access WHERE service='kTCCServiceAppleEvents';\"",
			References:   []string{"https://attack.mitre.org/techniques/T1059/002/", "https://support.apple.com/guide/security/controlling-app-access-to-files-secddd1d86a6/web"},
			Limitations:  []string{"Reading user TCC.db requires Full Disk Access on modern macOS."},
			SupportedOS:  darwinOS, MandatoryIn: macEnterpriseHardened, Applicable: appAlways,
			Evaluate: macEvalZero("macos.privacy.tcc.automation_untrusted_count"),
		},
		{
			ID: "LASA-MACOS-PRIV-006", Version: "1", Domain: "macos-privacy", Severity: "medium",
			Title:        "Camera and Microphone TCC grants contain no unsigned or unverified applications",
			Expected:     "macos.privacy.tcc.av_untrusted_count = 0",
			Explanation:  "Audits kTCCServiceCamera and kTCCServiceMicrophone entries in TCC.db for unsigned or ad-hoc binaries.",
			Impact:       "Unauthorized camera or microphone grants enable covert audio/video surveillance.",
			Remediation:  "Revoke unrecognized entries in System Settings > Privacy & Security > Camera and Microphone.",
			Verification: "sqlite3 ~/Library/Application\\ Support/com.apple.TCC/TCC.db \"SELECT service,client FROM access WHERE service IN ('kTCCServiceCamera','kTCCServiceMicrophone');\"",
			References:   []string{"https://attack.mitre.org/techniques/T1123/", "https://attack.mitre.org/techniques/T1125/"},
			Limitations:  []string{"Requires Full Disk Access to read per-user TCC.db."},
			SupportedOS:  darwinOS, MandatoryIn: macWorkstationBaselines, Applicable: appAlways,
			Evaluate: macEvalZero("macos.privacy.tcc.av_untrusted_count"),
		},
		{
			ID: "LASA-MACOS-PRIV-007", Version: "1", Domain: "macos-privacy", Severity: "medium",
			Title:        "Location Services system policy is managed and not left broadly open",
			Expected:     "macos.privacy.location_services.unmanaged_enabled = false",
			Explanation:  "Checks locationd preference state and MDM restriction profiles governing system Location Services.",
			Impact:       "Uncontrolled Location Services can disclose physical workstation locations to third-party software.",
			Remediation:  "Restrict Location Services in System Settings > Privacy & Security > Location Services or enforce via MDM.",
			Verification: "sudo defaults read /var/db/locationd/Library/Preferences/ByHost/com.apple.locationd LocationServicesEnabled",
			References:   []string{"https://pages.nist.gov/macos_security/"},
			Limitations:  []string{"Reading /var/db/locationd preferences requires root privileges."},
			SupportedOS:  darwinOS, MandatoryIn: macHighSecurityOnly, Applicable: appAlways,
			Evaluate: macEvalBool("macos.privacy.location_services.unmanaged_enabled", false),
		},
		{
			ID: "LASA-MACOS-PRIV-008", Version: "1", Domain: "macos-privacy", Severity: "low",
			Title:        "Diagnostic and usage analytics sharing with Apple and third parties is disabled",
			Expected:     "macos.privacy.analytics.sharing_enabled = false",
			Explanation:  "Checks /Library/Application Support/CrashReporter/DiagnosticMessagesHistory.plist AutoSubmit and ThirdPartyDataSubmit.",
			Impact:       "Automated diagnostic uploads can transmit system metadata, filenames, or crash contexts outside organizational boundaries.",
			Remediation:  "Disable Share Mac Analytics and Share with App Developers in System Settings > Privacy & Security > Analytics & Improvements or via MDM.",
			Verification: "defaults read '/Library/Application Support/CrashReporter/DiagnosticMessagesHistory.plist' AutoSubmit",
			References:   []string{"https://pages.nist.gov/macos_security/"},
			Limitations:  []string{"Checks system-level diagnostic submission flags."},
			SupportedOS:  darwinOS, MandatoryIn: macEnterpriseHardened, Applicable: appAlways,
			Evaluate: macEvalBool("macos.privacy.analytics.sharing_enabled", false),
		},
		{
			ID: "LASA-MACOS-PRIV-009", Version: "1", Domain: "macos-privacy", Severity: "low",
			Title:        "Siri voice assistant and cloud audio submission are disabled",
			Expected:     "macos.privacy.siri.enabled = false",
			Explanation:  "Checks com.apple.assistant.support Assistant Enabled and managed MDM com.apple.applicationaccess allowAssistant.",
			Impact:       "Siri sends voice queries and context metadata to cloud services, which may violate regulated data-handling policies.",
			Remediation:  "Disable Siri in System Settings > Apple Intelligence & Siri or enforce allowAssistant=false via MDM.",
			Verification: "defaults read com.apple.assistant.support 'Assistant Enabled'",
			References:   []string{"https://pages.nist.gov/macos_security/"},
			Limitations:  []string{"Personal Mac users who rely on Siri should use the macos-personal baseline where this is optional."},
			SupportedOS:  darwinOS, MandatoryIn: macEnterpriseHardened, Applicable: appAlways,
			Evaluate: macEvalBool("macos.privacy.siri.enabled", false),
		},
		{
			ID: "LASA-MACOS-PRIV-010", Version: "1", Domain: "macos-privacy", Severity: "medium",
			Title:        "Handoff and Universal Clipboard Continuity features are disabled",
			Expected:     "macos.privacy.continuity.handoff_enabled = false",
			Explanation:  "Checks com.apple.coreservices.useractivityd ActivityAdvertisingAllowed and ActivityReceivingAllowed.",
			Impact:       "Universal Clipboard and Handoff can transfer copied secrets or work documents onto unmanaged personal devices signed into the same Apple Account.",
			Remediation:  "Disable Handoff in System Settings > General > AirDrop & Handoff or enforce allowActivityContinuation=false via MDM.",
			Verification: "defaults -currentHost read com.apple.coreservices.useractivityd ActivityAdvertisingAllowed",
			References:   []string{"https://pages.nist.gov/macos_security/"},
			Limitations:  []string{"Evaluated per active user domain and MDM overlay."},
			SupportedOS:  darwinOS, MandatoryIn: macEnterpriseHardened, Applicable: appAlways,
			Evaluate: macEvalBool("macos.privacy.continuity.handoff_enabled", false),
		},
		{
			ID: "LASA-MACOS-PRIV-011", Version: "1", Domain: "macos-privacy", Severity: "medium",
			Title:        "iCloud Drive Desktop and Documents folder synchronization is disabled",
			Expected:     "macos.privacy.icloud.desktop_docs_sync_enabled = false",
			Explanation:  "Checks com.apple.applicationaccess allowCloudDesktopAndDocuments and Mobile Documents sync state.",
			Impact:       "Automatic Desktop and Documents sync uploads local work files and credentials to personal iCloud storage outside enterprise DLP controls.",
			Remediation:  "Disable Desktop & Documents Folders under iCloud Drive settings or enforce allowCloudDesktopAndDocuments=false via MDM.",
			Verification: "profiles show -output stdout-xml | grep -i allowCloudDesktopAndDocuments || true",
			References:   []string{"https://pages.nist.gov/macos_security/", "https://csrc.nist.gov/pubs/sp/800/53/r5/upd1/final"},
			Limitations:  []string{"Personal Mac users may intentionally use iCloud Drive backup."},
			SupportedOS:  darwinOS, MandatoryIn: macEnterpriseHardened, Applicable: appAlways,
			Evaluate: macEvalBool("macos.privacy.icloud.desktop_docs_sync_enabled", false),
		},
		{
			ID: "LASA-MACOS-PRIV-012", Version: "1", Domain: "macos-privacy", Severity: "low",
			Title:        "Personalized Apple advertising and Spotlight web suggestions are disabled",
			Expected:     "macos.privacy.ads_spotlight_suggestions_enabled = false",
			Explanation:  "Inspects com.apple.AdLib allowApplePersonalizedAdvertising and Spotlight Siri Suggestions web query settings.",
			Impact:       "Spotlight web suggestions transmit local search terms externally as users search filenames and local content.",
			Remediation:  "Disable Personalized Ads and Spotlight Suggestions in System Settings or via MDM restrictions.",
			Verification: "defaults read com.apple.AdLib allowApplePersonalizedAdvertising",
			References:   []string{"https://pages.nist.gov/macos_security/"},
			Limitations:  []string{"Per-user preference keys require evaluating the active console user."},
			SupportedOS:  darwinOS, MandatoryIn: macHighSecurityOnly, Applicable: appAlways,
			Evaluate: macEvalBool("macos.privacy.ads_spotlight_suggestions_enabled", false),
		},

		// =====================================================================
		// DOMAIN 6: macos-firewall (LASA-MACOS-FW-001 .. LASA-MACOS-FW-014)
		// =====================================================================
		{
			ID: "LASA-MACOS-FW-001", Version: "1", Domain: "macos-firewall", Severity: "high",
			Title:        "macOS Application Layer Firewall (ALF) is enabled",
			Expected:     "macos.firewall.alf.enabled = true",
			Explanation:  "Checks /usr/libexec/ApplicationFirewall/socketfilterfw --getglobalstate and com.apple.alf globalstate (>= 1).",
			Impact:       "With ALF disabled, any locally started network daemon accepts inbound connections across Wi-Fi and Ethernet interfaces.",
			Remediation:  "Enable the firewall: sudo /usr/libexec/ApplicationFirewall/socketfilterfw --setglobalstate on.",
			Verification: "/usr/libexec/ApplicationFirewall/socketfilterfw --getglobalstate",
			References:   []string{"https://support.apple.com/guide/mac-help/block-connections-to-your-mac-with-a-firewall-mh34041/mac", "https://attack.mitre.org/techniques/T1562/004/"},
			Limitations:  []string{"ALF filters inbound application sockets; lower-layer packet filtering is evaluated separately via pf controls."},
			SupportedOS:  darwinOS, MandatoryIn: macAllBaselines, Applicable: appAlways,
			Evaluate: macEvalBool("macos.firewall.alf.enabled", true),
		},
		{
			ID: "LASA-MACOS-FW-002", Version: "1", Domain: "macos-firewall", Severity: "medium",
			Title:        "Application Firewall Stealth Mode is enabled",
			Expected:     "macos.firewall.alf.stealth_mode = true",
			Explanation:  "Checks socketfilterfw --getstealthmode and com.apple.alf stealthenabled.",
			Impact:       "Without Stealth Mode, the Mac replies to unsolicited ICMP pings and closed TCP/UDP probes, aiding network reconnaissance.",
			Remediation:  "Enable Stealth Mode: sudo /usr/libexec/ApplicationFirewall/socketfilterfw --setstealthmode on.",
			Verification: "/usr/libexec/ApplicationFirewall/socketfilterfw --getstealthmode",
			References:   []string{"https://pages.nist.gov/macos_security/", "https://support.apple.com/guide/mac-help/change-firewall-settings-on-mac-mh11783/mac"},
			Limitations:  []string{"Stealth Mode does not hide explicitly allowed listening services."},
			SupportedOS:  darwinOS, MandatoryIn: macWorkstationBaselines, Applicable: appAlways,
			Evaluate: macEvalBool("macos.firewall.alf.stealth_mode", true),
		},
		{
			ID: "LASA-MACOS-FW-003", Version: "1", Domain: "macos-firewall", Severity: "high",
			Title:        "Application Firewall Block All Incoming Connections mode is enabled",
			Expected:     "macos.firewall.alf.block_all_incoming = true",
			Explanation:  "Checks socketfilterfw --getblockall (com.apple.alf globalstate == 2) for strict inbound blocking on high-security hosts.",
			Impact:       "Allowing non-essential inbound connections expands network attack surface on untrusted networks.",
			Remediation:  "Enable Block All Incoming Connections: sudo /usr/libexec/ApplicationFirewall/socketfilterfw --setblockall on.",
			Verification: "/usr/libexec/ApplicationFirewall/socketfilterfw --getblockall",
			References:   []string{"https://support.apple.com/guide/mac-help/change-firewall-settings-on-mac-mh11783/mac"},
			Limitations:  []string{"Blocks legitimate inbound sharing, SSH, and peer-to-peer services; mandatory only in high-security baselines."},
			SupportedOS:  darwinOS, MandatoryIn: macHighSecurityOnly, Applicable: appAlways,
			Evaluate: macEvalBool("macos.firewall.alf.block_all_incoming", true),
		},
		{
			ID: "LASA-MACOS-FW-004", Version: "1", Domain: "macos-firewall", Severity: "medium",
			Title:        "Application Firewall logging is enabled",
			Expected:     "macos.firewall.alf.logging_enabled = true",
			Explanation:  "Verifies socketfilterfw --getloggingmode (com.apple.alf loggingenabled=1) records blocked and allowed connection decisions.",
			Impact:       "Without firewall logging, unauthorized inbound connection attempts go unrecorded during incident investigation.",
			Remediation:  "Enable firewall logging: sudo /usr/libexec/ApplicationFirewall/socketfilterfw --setloggingmode on --setloggingopt detail.",
			Verification: "/usr/libexec/ApplicationFirewall/socketfilterfw --getloggingmode",
			References:   []string{"https://pages.nist.gov/macos_security/", "https://csrc.nist.gov/pubs/sp/800/53/r5/upd1/final"},
			Limitations:  []string{"On macOS 15+, firewall events are emitted primarily to Unified Logging."},
			SupportedOS:  darwinOS, MandatoryIn: macEnterpriseHardened, Applicable: appAlways,
			Evaluate: macEvalBool("macos.firewall.alf.logging_enabled", true),
		},
		{
			ID: "LASA-MACOS-FW-005", Version: "1", Domain: "macos-firewall", Severity: "medium",
			Title:        "Application Firewall does not automatically allow all downloaded signed software",
			Expected:     "macos.firewall.alf.allow_downloaded_signed = false",
			Explanation:  "Checks socketfilterfw --getallowsigned for automatically allowing downloaded signed software.",
			Impact:       "Automatically permitting any Developer ID signed binary allows arbitrary third-party listeners to open inbound ports without approval.",
			Remediation:  "Disable automatic allowance for downloaded signed software: sudo /usr/libexec/ApplicationFirewall/socketfilterfw --setallowsignedapp off.",
			Verification: "/usr/libexec/ApplicationFirewall/socketfilterfw --getallowsigned",
			References:   []string{"https://pages.nist.gov/macos_security/"},
			Limitations:  []string{"May trigger user consent prompts when newly installed third-party apps listen on network sockets."},
			SupportedOS:  darwinOS, MandatoryIn: macEnterpriseHardened, Applicable: appAlways,
			Evaluate: macEvalBool("macos.firewall.alf.allow_downloaded_signed", false),
		},
		{
			ID: "LASA-MACOS-FW-006", Version: "1", Domain: "macos-firewall", Severity: "medium",
			Title:        "Application Firewall does not automatically allow all built-in software",
			Expected:     "macos.firewall.alf.allow_builtin_signed = false",
			Explanation:  "Checks socketfilterfw --getallowsigned for built-in signed software automatic inbound allowance.",
			Impact:       "Automatically allowing all built-in Apple binaries permits built-in interpreters or servers (such as Python/Apache/nc) to receive inbound connections.",
			Remediation:  "Disable automatic allowance for built-in software: sudo /usr/libexec/ApplicationFirewall/socketfilterfw --setallowsigned off.",
			Verification: "/usr/libexec/ApplicationFirewall/socketfilterfw --getallowsigned",
			References:   []string{"https://pages.nist.gov/macos_security/"},
			Limitations:  []string{"May affect built-in AirDrop or sharing features when explicitly enabled."},
			SupportedOS:  darwinOS, MandatoryIn: macHighSecurityOnly, Applicable: appAlways,
			Evaluate: macEvalBool("macos.firewall.alf.allow_builtin_signed", false),
		},
		{
			ID: "LASA-MACOS-FW-007", Version: "1", Domain: "macos-firewall", Severity: "high",
			Title:        "Application Firewall exception list contains no unsigned or invalidly signed apps",
			Expected:     "macos.firewall.alf.unsigned_exceptions_count = 0",
			Explanation:  "Cross-checks allowed applications in socketfilterfw --listapps against Mach-O code signature verification.",
			Impact:       "Allowing unsigned binaries through ALF permits tampered or ad-hoc executables to accept inbound network traffic.",
			Remediation:  "Remove unsigned firewall exceptions via 'sudo /usr/libexec/ApplicationFirewall/socketfilterfw --remove <path>'.",
			Verification: "/usr/libexec/ApplicationFirewall/socketfilterfw --listapps",
			References:   []string{"https://support.apple.com/guide/security/welcome/web"},
			Limitations:  []string{"Requires reading the ALF application list and inspecting target binary signatures."},
			SupportedOS:  darwinOS, MandatoryIn: macAllBaselines, Applicable: appAlways,
			Evaluate: macEvalZero("macos.firewall.alf.unsigned_exceptions_count"),
		},
		{
			ID: "LASA-MACOS-FW-008", Version: "1", Domain: "macos-firewall", Severity: "medium",
			Title:        "Application Firewall exception list contains no broad shell or interpreter binaries",
			Expected:     "macos.firewall.alf.broad_exceptions_count = 0",
			Explanation:  "Checks ALF allowlist entries for generic interpreters or shells (bash, zsh, python, node, ruby, nc, socat).",
			Impact:       "Whitelisting generic interpreters in ALF lets any script run by that interpreter open unrestricted network listeners.",
			Remediation:  "Remove shell and interpreter entries from ALF allow rules and bind development servers to 127.0.0.1.",
			Verification: "/usr/libexec/ApplicationFirewall/socketfilterfw --listapps",
			References:   []string{"https://cwe.mitre.org/data/definitions/284.html"},
			Limitations:  []string{"Developer baselines may permit scoped exceptions when documented in policy."},
			SupportedOS:  darwinOS, MandatoryIn: macNonDevBaselines, Applicable: appAlways,
			Evaluate: macEvalZero("macos.firewall.alf.broad_exceptions_count"),
		},
		{
			ID: "LASA-MACOS-FW-009", Version: "1", Domain: "macos-firewall", Severity: "high",
			Title:        "BSD Packet Filter (pf) is enabled",
			Expected:     "macos.firewall.pf.enabled = true",
			Explanation:  "Checks pfctl -s info to verify the kernel packet filter is active in addition to ALF.",
			Impact:       "ALF operates at the application layer and does not enforce IP/port/stateful packet-level filtering rules.",
			Remediation:  "Configure /etc/pf.conf (or a dedicated anchor) and enable pf via 'sudo pfctl -e -f /etc/pf.conf' and a LaunchDaemon.",
			Verification: "sudo pfctl -s info | head -n 5",
			References:   []string{"https://man.openbsd.org/pf.conf", "https://attack.mitre.org/techniques/T1562/004/"},
			Limitations:  []string{"Querying live pf kernel state requires root privileges."},
			SupportedOS:  darwinOS, MandatoryIn: macHighSecurityOnly, Applicable: appAlways,
			Evaluate: macEvalBool("macos.firewall.pf.enabled", true),
		},
		{
			ID: "LASA-MACOS-FW-010", Version: "1", Domain: "macos-firewall", Severity: "medium",
			Title:        "Packet Filter (pf) configuration syntax is valid",
			Expected:     "macos.firewall.pf.config_valid = true",
			Explanation:  "Validates /etc/pf.conf syntax using pfctl -nf /etc/pf.conf without mutating live rules.",
			Impact:       "Syntax errors in /etc/pf.conf prevent packet-filtering rules from loading at boot, silently leaving the host unfiltered.",
			Remediation:  "Fix syntax errors reported by 'sudo pfctl -nf /etc/pf.conf' and reload rules cleanly.",
			Verification: "sudo pfctl -nf /etc/pf.conf",
			References:   []string{"https://man.openbsd.org/pfctl"},
			Limitations:  []string{"Syntax check alone does not guarantee pf is currently enabled (verified by LASA-MACOS-FW-009)."},
			SupportedOS:  darwinOS, MandatoryIn: macEnterpriseHardened, Applicable: appAlways,
			Evaluate: macEvalBool("macos.firewall.pf.config_valid", true),
		},
		{
			ID: "LASA-MACOS-FW-011", Version: "1", Domain: "macos-firewall", Severity: "high",
			Title:        "Packet Filter (pf) enforces a default-block inbound policy",
			Expected:     "macos.firewall.pf.default_inbound_block = true",
			Explanation:  "Inspects active pf ruleset for a default 'block in all' or 'block drop in all' baseline rule with explicit stateful allows.",
			Impact:       "An enabled pf ruleset without default-deny inbound rules fails to block unexpected network services.",
			Remediation:  "Add 'block drop in all' with explicit loopback and established-state pass rules in your pf anchor.",
			Verification: "sudo pfctl -sr",
			References:   []string{"https://man.openbsd.org/pf.conf", "https://csrc.nist.gov/pubs/sp/800/53/r5/upd1/final"},
			Limitations:  []string{"Requires root privileges to inspect live pf kernel rules via pfctl -sr."},
			SupportedOS:  darwinOS, MandatoryIn: macHighSecurityOnly, Applicable: appAlways,
			Evaluate: macEvalBool("macos.firewall.pf.default_inbound_block", true),
		},
		{
			ID: "LASA-MACOS-FW-012", Version: "1", Domain: "macos-firewall", Severity: "medium",
			Title:        "Packet Filter (pf) anchor files are root-owned and non-writable by non-root",
			Expected:     "macos.firewall.pf.unsafe_anchor_count = 0",
			Explanation:  "Audits /etc/pf.conf and /etc/pf.anchors/* ownership and permissions to ensure unprivileged users cannot alter firewall rules.",
			Impact:       "Writable pf anchor files enable local privilege escalation or silent firewall bypass on reload.",
			Remediation:  "Set ownership to root:wheel and mode 0644 (or 0600) on /etc/pf.conf and /etc/pf.anchors/*.",
			Verification: "ls -la /etc/pf.conf /etc/pf.anchors/",
			References:   []string{"https://cwe.mitre.org/data/definitions/732.html"},
			Limitations:  []string{"Inspects standard /etc/pf.anchors paths and anchors referenced by /etc/pf.conf."},
			SupportedOS:  darwinOS, MandatoryIn: macAllBaselines, Applicable: appAlways,
			Evaluate: macEvalZero("macos.firewall.pf.unsafe_anchor_count"),
		},
		{
			ID: "LASA-MACOS-FW-013", Version: "1", Domain: "macos-firewall", Severity: "high",
			Title:        "No unexpected non-loopback listening network sockets are exposed",
			Expected:     "macos.firewall.exposed_non_loopback_count = 0",
			Explanation:  "Inspects active TCP/UDP listening sockets bound to wildcard (0.0.0.0, ::) or non-loopback interface addresses.",
			Impact:       "Unintended wildcard listeners expose internal services directly to peers on shared Wi-Fi or corporate LANs.",
			Remediation:  "Stop unneeded network services or reconfigure local daemons to bind strictly to 127.0.0.1 / ::1.",
			Verification: "lsof -nP -iTCP -sTCP:LISTEN",
			References:   []string{"https://csrc.nist.gov/pubs/sp/800/53/r5/upd1/final", "https://attack.mitre.org/techniques/T1046/"},
			Limitations:  []string{"Full process-to-socket attribution for root-owned daemons requires root privileges."},
			SupportedOS:  darwinOS, MandatoryIn: macEnterpriseHardened, Applicable: appAlways,
			Evaluate: macEvalZero("macos.firewall.exposed_non_loopback_count"),
		},
		{
			ID: "LASA-MACOS-FW-014", Version: "1", Domain: "macos-firewall", Severity: "medium",
			Title:        "Bonjour / mDNS multicast service advertising is disabled",
			Expected:     "macos.firewall.bonjour.advertising_disabled = true",
			Explanation:  "Checks /Library/Preferences/com.apple.mDNSResponder NoMulticastAdvertisements=true.",
			Impact:       "Bonjour advertising broadcasts hostname, OS model, and active sharing services on untrusted local networks.",
			Remediation:  "Disable multicast advertisements: sudo defaults write /Library/Preferences/com.apple.mDNSResponder.plist NoMulticastAdvertisements -bool true.",
			Verification: "defaults read /Library/Preferences/com.apple.mDNSResponder.plist NoMulticastAdvertisements",
			References:   []string{"https://pages.nist.gov/macos_security/"},
			Limitations:  []string{"Disabling Bonjour advertising can interfere with AirDrop, AirPlay, and local printer discovery."},
			SupportedOS:  darwinOS, MandatoryIn: macEnterpriseHardened, Applicable: appAlways,
			Evaluate: macEvalBool("macos.firewall.bonjour.advertising_disabled", true),
		},

		// =====================================================================
		// DOMAIN 7: macos-sharing (LASA-MACOS-SHR-001 .. LASA-MACOS-SHR-014)
		// =====================================================================
		{
			ID: "LASA-MACOS-SHR-001", Version: "1", Domain: "macos-sharing", Severity: "high",
			Title:        "Screen Sharing (VNC) service is disabled",
			Expected:     "macos.sharing.screen_sharing_enabled = false",
			Explanation:  "Checks launchctl status for com.apple.screensharing to confirm remote VNC screen access is disabled.",
			Impact:       "Enabled Screen Sharing exposes graphical login and desktop control over TCP/5900.",
			Remediation:  "Disable Screen Sharing in System Settings > General > Sharing or run 'sudo launchctl disable system/com.apple.screensharing'.",
			Verification: "launchctl print-disabled system | grep com.apple.screensharing",
			References:   []string{"https://pages.nist.gov/macos_security/", "https://attack.mitre.org/techniques/T1021/005/"},
			Limitations:  []string{"Remote GUI build/support Macs requiring VNC should restrict access via firewall and document an exception."},
			SupportedOS:  darwinOS, MandatoryIn: macAllBaselines, Applicable: appAlways,
			Evaluate: macEvalBool("macos.sharing.screen_sharing_enabled", false),
		},
		{
			ID: "LASA-MACOS-SHR-002", Version: "1", Domain: "macos-sharing", Severity: "high",
			Title:        "Remote Management (Apple Remote Desktop / ARD) is disabled",
			Expected:     "macos.sharing.remote_management_enabled = false",
			Explanation:  "Checks ARDAgent service status to verify Apple Remote Desktop management is inactive unless explicitly required.",
			Impact:       "Active Remote Management provides remote command execution, file transfer, and screen observation capabilities.",
			Remediation:  "Deactivate ARD: sudo /System/Library/CoreServices/RemoteManagement/ARDAgent.app/Contents/Resources/kickstart -deactivate -stop.",
			Verification: "ps aux | grep '[A]RDAgent'",
			References:   []string{"https://pages.nist.gov/macos_security/", "https://attack.mitre.org/techniques/T1021/005/"},
			Limitations:  []string{"Organizations relying on ARD for fleet helpdesk support should scope allowed users and document an exception."},
			SupportedOS:  darwinOS, MandatoryIn: macAllBaselines, Applicable: appAlways,
			Evaluate: macEvalBool("macos.sharing.remote_management_enabled", false),
		},
		{
			ID: "LASA-MACOS-SHR-003", Version: "1", Domain: "macos-sharing", Severity: "high",
			Title:        "File Sharing (SMB / smbd) is disabled",
			Expected:     "macos.sharing.file_sharing_enabled = false",
			Explanation:  "Checks launchd status for com.apple.smbd to verify local SMB file sharing is turned off.",
			Impact:       "Running smbd opens TCP/445 and exposes shared folders and authentication endpoints to the local network.",
			Remediation:  "Disable File Sharing in System Settings > General > Sharing or via 'sudo launchctl disable system/com.apple.smbd'.",
			Verification: "launchctl print-disabled system | grep com.apple.smbd",
			References:   []string{"https://pages.nist.gov/macos_security/", "https://attack.mitre.org/techniques/T1021/002/"},
			Limitations:  []string{"Evaluates local SMB server daemon state, not outbound SMB client connections."},
			SupportedOS:  darwinOS, MandatoryIn: macAllBaselines, Applicable: appAlways,
			Evaluate: macEvalBool("macos.sharing.file_sharing_enabled", false),
		},
		{
			ID: "LASA-MACOS-SHR-004", Version: "1", Domain: "macos-sharing", Severity: "medium",
			Title:        "SMB packet signing is required for SMB connections",
			Expected:     "macos.sharing.smb_signing_required = true",
			Explanation:  "Inspects /etc/nsmb.conf and system SMB configuration for signing_required=yes.",
			Impact:       "Without mandatory SMB signing, on-path attackers can tamper with or relay SMB sessions.",
			Remediation:  "Configure '[default]' with 'signing_required=yes' in /etc/nsmb.conf.",
			Verification: "cat /etc/nsmb.conf 2>/dev/null || true",
			References:   []string{"https://support.apple.com/en-us/102010", "https://attack.mitre.org/techniques/T1557/"},
			Limitations:  []string{"Applies to system-wide /etc/nsmb.conf; per-user ~/Library/Preferences/nsmb.conf overrides may also exist."},
			SupportedOS:  darwinOS, MandatoryIn: macEnterpriseHardened, Applicable: appAlways,
			Evaluate: macEvalBool("macos.sharing.smb_signing_required", true),
		},
		{
			ID: "LASA-MACOS-SHR-005", Version: "1", Domain: "macos-sharing", Severity: "medium",
			Title:        "Printer Sharing (remote CUPS sharing) is disabled",
			Expected:     "macos.sharing.printer_sharing_enabled = false",
			Explanation:  "Checks cupsctl _share_printers to confirm locally attached printers are not shared over the network.",
			Impact:       "Enabling Printer Sharing exposes CUPS IPP services (TCP/631) to remote peers on the network.",
			Remediation:  "Disable Printer Sharing: sudo cupsctl --no-share-printers.",
			Verification: "cupsctl | grep _share_printers",
			References:   []string{"https://pages.nist.gov/macos_security/"},
			Limitations:  []string{"Local printing to network printers remains unaffected when _share_printers=0."},
			SupportedOS:  darwinOS, MandatoryIn: macAllBaselines, Applicable: appAlways,
			Evaluate: macEvalBool("macos.sharing.printer_sharing_enabled", false),
		},
		{
			ID: "LASA-MACOS-SHR-006", Version: "1", Domain: "macos-sharing", Severity: "high",
			Title:        "Internet Sharing is disabled",
			Expected:     "macos.sharing.internet_sharing_enabled = false",
			Explanation:  "Checks /Library/Preferences/SystemConfiguration/com.apple.nat NAT Enabled state.",
			Impact:       "Internet Sharing bridges corporate networks onto ad-hoc Wi-Fi or USB interfaces, bypassing network access controls.",
			Remediation:  "Disable Internet Sharing in System Settings > General > Sharing or set NAT Enabled=false via MDM.",
			Verification: "defaults read /Library/Preferences/SystemConfiguration/com.apple.nat NAT 2>/dev/null || true",
			References:   []string{"https://pages.nist.gov/macos_security/"},
			Limitations:  []string{"Absence of com.apple.nat indicates Internet Sharing has never been configured."},
			SupportedOS:  darwinOS, MandatoryIn: macAllBaselines, Applicable: appAlways,
			Evaluate: macEvalBool("macos.sharing.internet_sharing_enabled", false),
		},
		{
			ID: "LASA-MACOS-SHR-007", Version: "1", Domain: "macos-sharing", Severity: "medium",
			Title:        "Content Caching service is disabled",
			Expected:     "macos.sharing.content_caching_enabled = false",
			Explanation:  "Checks AssetCacheManagerUtil status and com.apple.AssetCache Activated preference.",
			Impact:       "Content Caching opens network listening services to peer devices on the LAN and caches Apple payloads locally.",
			Remediation:  "Disable Content Caching: sudo AssetCacheManagerUtil deactivate.",
			Verification: "AssetCacheManagerUtil isActivated",
			References:   []string{"https://pages.nist.gov/macos_security/"},
			Limitations:  []string{"Dedicated office caching servers should explicitly exclude this control."},
			SupportedOS:  darwinOS, MandatoryIn: macWorkstationBaselines, Applicable: appAlways,
			Evaluate: macEvalBool("macos.sharing.content_caching_enabled", false),
		},
		{
			ID: "LASA-MACOS-SHR-008", Version: "1", Domain: "macos-sharing", Severity: "low",
			Title:        "Media Sharing is disabled",
			Expected:     "macos.sharing.media_sharing_enabled = false",
			Explanation:  "Checks com.apple.amp.mediasharingd home-sharing-enabled and public-sharing-enabled preferences.",
			Impact:       "Media Sharing broadcasts local media libraries over the local network.",
			Remediation:  "Disable Media Sharing in System Settings > General > Sharing.",
			Verification: "defaults read com.apple.amp.mediasharingd 2>/dev/null || true",
			References:   []string{"https://pages.nist.gov/macos_security/"},
			Limitations:  []string{"Per-user setting inspected for active console users."},
			SupportedOS:  darwinOS, MandatoryIn: macEnterpriseHardened, Applicable: appAlways,
			Evaluate: macEvalBool("macos.sharing.media_sharing_enabled", false),
		},
		{
			ID: "LASA-MACOS-SHR-009", Version: "1", Domain: "macos-sharing", Severity: "medium",
			Title:        "Bluetooth Sharing is disabled",
			Expected:     "macos.sharing.bluetooth_sharing_enabled = false",
			Explanation:  "Checks com.apple.Bluetooth PrefKeyServicesEnabled to confirm inbound OBEX file transfer over Bluetooth is disabled.",
			Impact:       "Bluetooth Sharing allows nearby devices to push files onto or browse shared folders on the Mac.",
			Remediation:  "Disable Bluetooth Sharing: defaults -currentHost write com.apple.Bluetooth PrefKeyServicesEnabled -bool false.",
			Verification: "defaults -currentHost read com.apple.Bluetooth PrefKeyServicesEnabled",
			References:   []string{"https://pages.nist.gov/macos_security/"},
			Limitations:  []string{"Does not disable Bluetooth audio or HID peripherals."},
			SupportedOS:  darwinOS, MandatoryIn: macAllBaselines, Applicable: appAlways,
			Evaluate: macEvalBool("macos.sharing.bluetooth_sharing_enabled", false),
		},
		{
			ID: "LASA-MACOS-SHR-010", Version: "1", Domain: "macos-sharing", Severity: "medium",
			Title:        "AirDrop discovery is restricted to Off or Contacts Only",
			Expected:     "macos.sharing.airdrop_mode in [off, contacts_only]",
			Explanation:  "Checks com.apple.sharingd DiscoverableMode and MDM allowAirDrop restriction.",
			Impact:       "Setting AirDrop to Everyone allows arbitrary nearby devices to send unsolicited files and phishing payloads.",
			Remediation:  "Set AirDrop to Off or Contacts Only in System Settings > General > AirDrop & Handoff, or disable via MDM allowAirDrop=false.",
			Verification: "defaults read com.apple.sharingd DiscoverableMode",
			References:   []string{"https://pages.nist.gov/macos_security/", "https://support.apple.com/guide/security/airdrop-security-sec2261183f4/web"},
			Limitations:  []string{"macOS 13.3+ automatically reverts Everyone to Contacts Only after 10 minutes; high-security profiles should disable AirDrop completely."},
			SupportedOS:  darwinOS, MandatoryIn: macAllBaselines, Applicable: appAlways,
			Evaluate: macEvalOneOf("macos.sharing.airdrop_mode", "off", "contacts_only"),
		},
		{
			ID: "LASA-MACOS-SHR-011", Version: "1", Domain: "macos-sharing", Severity: "medium",
			Title:        "AirPlay Receiver is disabled",
			Expected:     "macos.sharing.airplay_receiver_enabled = false",
			Explanation:  "Checks com.apple.controlcenter AirplayRecieverEnabled to confirm the Mac does not accept inbound AirPlay streams.",
			Impact:       "Enabled AirPlay Receiver exposes local network streaming and discovery services (TCP/5000, TCP/7000).",
			Remediation:  "Disable AirPlay Receiver in System Settings > General > AirDrop & Handoff or enforce via MDM.",
			Verification: "defaults -currentHost read com.apple.controlcenter AirplayRecieverEnabled 2>/dev/null || true",
			References:   []string{"https://pages.nist.gov/macos_security/"},
			Limitations:  []string{"Per-user setting unless locked by an MDM profile."},
			SupportedOS:  darwinOS, MandatoryIn: macEnterpriseHardened, Applicable: appAlways,
			Evaluate: macEvalBool("macos.sharing.airplay_receiver_enabled", false),
		},
		{
			ID: "LASA-MACOS-SHR-012", Version: "1", Domain: "macos-sharing", Severity: "high",
			Title:        "Remote Apple Events (eppc) service is disabled",
			Expected:     "macos.sharing.remote_apple_events_enabled = false",
			Explanation:  "Checks systemsetup -getremoteappleevents and launchd com.apple.AEServer status.",
			Impact:       "Remote Apple Events allows remote machines to dispatch AppleScript automation events over the network.",
			Remediation:  "Disable Remote Apple Events: sudo systemsetup -setremoteappleevents off.",
			Verification: "sudo systemsetup -getremoteappleevents",
			References:   []string{"https://pages.nist.gov/macos_security/", "https://attack.mitre.org/techniques/T1059/002/"},
			Limitations:  []string{"Querying systemsetup requires root privileges."},
			SupportedOS:  darwinOS, MandatoryIn: macAllBaselines, Applicable: appAlways,
			Evaluate: macEvalBool("macos.sharing.remote_apple_events_enabled", false),
		},
		{
			ID: "LASA-MACOS-SHR-013", Version: "1", Domain: "macos-sharing", Severity: "low",
			Title:        "Wake for Network Access (Wake-on-LAN) is disabled",
			Expected:     "macos.sharing.wake_on_lan_enabled = false",
			Explanation:  "Checks pmset -g womp (Wake on Magic Packet) across active power profiles.",
			Impact:       "Wake for Network Access allows remote network packets to wake a sleeping Mac into a network-reachable state.",
			Remediation:  "Disable Wake for Network Access: sudo pmset -a womp 0.",
			Verification: "pmset -g | grep womp",
			References:   []string{"https://pages.nist.gov/macos_security/"},
			Limitations:  []string{"Desktop build agents managed remotely may intentionally retain Wake for Network Access."},
			SupportedOS:  darwinOS, MandatoryIn: macHighSecurityOnly, Applicable: appAlways,
			Evaluate: macEvalBool("macos.sharing.wake_on_lan_enabled", false),
		},
		{
			ID: "LASA-MACOS-SHR-014", Version: "1", Domain: "macos-sharing", Severity: "medium",
			Title:        "Legacy AFP file server and DVD/CD Sharing are disabled",
			Expected:     "macos.sharing.legacy_afp_dvd_enabled = false",
			Explanation:  "Checks launchd status for com.apple.AppleFileServer and ODSAgent (DVD/CD Sharing).",
			Impact:       "Legacy AFP and optical drive sharing expose deprecated protocols with weak security guarantees.",
			Remediation:  "Disable legacy sharing services in System Settings > General > Sharing and unload com.apple.AppleFileServer if present.",
			Verification: "launchctl print-disabled system | grep -E 'AppleFileServer|ODSAgent' || true",
			References:   []string{"https://pages.nist.gov/macos_security/"},
			Limitations:  []string{"AFP server support was removed in newer macOS versions; absence is evaluated as compliant when verified."},
			SupportedOS:  darwinOS, MandatoryIn: macAllBaselines, Applicable: appAlways,
			Evaluate: macEvalBool("macos.sharing.legacy_afp_dvd_enabled", false),
		},

		// =====================================================================
		// DOMAIN 8: macos-ssh (LASA-MACOS-SSH-001 .. LASA-MACOS-SSH-014)
		// =====================================================================
		{
			ID: "LASA-MACOS-SSH-001", Version: "1", Domain: "macos-ssh", Severity: "high",
			Title:        "Remote Login (OpenSSH sshd) is disabled on workstation hosts",
			Expected:     "macos.ssh.remote_login_enabled = false",
			Explanation:  "Checks systemsetup -getremotelogin and launchd com.openssh.sshd state.",
			Impact:       "Enabling sshd on end-user Macs exposes remote shell authentication over TCP/22.",
			Remediation:  "Disable Remote Login: sudo systemsetup -setremotelogin off (or disable in System Settings > General > Sharing).",
			Verification: "sudo systemsetup -getremotelogin",
			References:   []string{"https://pages.nist.gov/macos_security/", "https://attack.mitre.org/techniques/T1021/004/"},
			Limitations:  []string{"Headless build agents and VMs that require SSH should follow hardened SSH controls LASA-MACOS-SSH-002..014."},
			SupportedOS:  darwinOS, MandatoryIn: macNonDevBaselines, Applicable: appAlways,
			Evaluate: macEvalBool("macos.ssh.remote_login_enabled", false),
		},
		{
			ID: "LASA-MACOS-SSH-002", Version: "1", Domain: "macos-ssh", Severity: "critical",
			Title:        "SSH server prohibits direct root login (PermitRootLogin no)",
			Expected:     "macos.ssh.permit_root_login = no",
			Explanation:  "Evaluates effective sshd -T output for permitrootlogin when Remote Login is enabled.",
			Impact:       "Permitting root SSH login enables direct superuser brute force and removes individual user attribution.",
			Remediation:  "Set 'PermitRootLogin no' in /etc/ssh/sshd_config.d/100-lasa-hardening.conf and restart sshd.",
			Verification: "sudo sshd -T | grep -i '^permitrootlogin '",
			References:   []string{"https://man.openbsd.org/sshd_config", "https://pages.nist.gov/macos_security/"},
			Limitations:  []string{"Applies when Remote Login (sshd) is enabled; running sshd -T requires root privileges."},
			SupportedOS:  darwinOS, MandatoryIn: macAllBaselines,
			Applicable: macApplicableIfObserved("macos.ssh.remote_login_enabled", "true", "Remote Login (sshd) is disabled on this macOS host"),
			Evaluate:   macEvalEq("macos.ssh.permit_root_login", "no"),
		},
		{
			ID: "LASA-MACOS-SSH-003", Version: "1", Domain: "macos-ssh", Severity: "high",
			Title:        "SSH server disables password authentication (PasswordAuthentication no)",
			Expected:     "macos.ssh.password_authentication = no",
			Explanation:  "Evaluates effective sshd -T output for passwordauthentication so key-based authentication is required.",
			Impact:       "Password-based SSH invites brute-force and credential-stuffing attacks.",
			Remediation:  "Set 'PasswordAuthentication no' in /etc/ssh/sshd_config.d/100-lasa-hardening.conf.",
			Verification: "sudo sshd -T | grep -i '^passwordauthentication '",
			References:   []string{"https://man.openbsd.org/sshd_config", "https://attack.mitre.org/techniques/T1110/"},
			Limitations:  []string{"Applies when Remote Login (sshd) is enabled."},
			SupportedOS:  darwinOS, MandatoryIn: macAllBaselines,
			Applicable: macApplicableIfObserved("macos.ssh.remote_login_enabled", "true", "Remote Login (sshd) is disabled on this macOS host"),
			Evaluate:   macEvalEq("macos.ssh.password_authentication", "no"),
		},
		{
			ID: "LASA-MACOS-SSH-004", Version: "1", Domain: "macos-ssh", Severity: "critical",
			Title:        "SSH server prohibits empty passwords (PermitEmptyPasswords no)",
			Expected:     "macos.ssh.permit_empty_passwords = no",
			Explanation:  "Evaluates effective sshd -T output for permitemptypasswords.",
			Impact:       "Allowing empty passwords permits trivial unauthenticated remote login to accounts lacking passwords.",
			Remediation:  "Set 'PermitEmptyPasswords no' in /etc/ssh/sshd_config.d/100-lasa-hardening.conf.",
			Verification: "sudo sshd -T | grep -i '^permitemptypasswords '",
			References:   []string{"https://man.openbsd.org/sshd_config", "https://cwe.mitre.org/data/definitions/287.html"},
			Limitations:  []string{"Applies when Remote Login (sshd) is enabled."},
			SupportedOS:  darwinOS, MandatoryIn: macAllBaselines,
			Applicable: macApplicableIfObserved("macos.ssh.remote_login_enabled", "true", "Remote Login (sshd) is disabled on this macOS host"),
			Evaluate:   macEvalEq("macos.ssh.permit_empty_passwords", "no"),
		},
		{
			ID: "LASA-MACOS-SSH-005", Version: "1", Domain: "macos-ssh", Severity: "high",
			Title:        "SSH server disables keyboard-interactive / challenge-response password fallback",
			Expected:     "macos.ssh.kbd_interactive_auth = no",
			Explanation:  "Evaluates effective sshd -T output for kbdinteractiveauthentication / challengeresponseauthentication.",
			Impact:       "On macOS, keyboard-interactive authentication via PAM can still accept account passwords even when PasswordAuthentication is no.",
			Remediation:  "Set 'KbdInteractiveAuthentication no' in /etc/ssh/sshd_config.d/100-lasa-hardening.conf (unless explicitly paired with hardware MFA PAM).",
			Verification: "sudo sshd -T | grep -i '^kbdinteractiveauthentication '",
			References:   []string{"https://man.openbsd.org/sshd_config", "https://pages.nist.gov/macos_security/"},
			Limitations:  []string{"Hosts enforcing PAM hardware MFA via keyboard-interactive should document an exception."},
			SupportedOS:  darwinOS, MandatoryIn: macAllBaselines,
			Applicable: macApplicableIfObserved("macos.ssh.remote_login_enabled", "true", "Remote Login (sshd) is disabled on this macOS host"),
			Evaluate:   macEvalEq("macos.ssh.kbd_interactive_auth", "no"),
		},
		{
			ID: "LASA-MACOS-SSH-006", Version: "1", Domain: "macos-ssh", Severity: "high",
			Title:        "SSH server restricts login via AllowUsers or AllowGroups",
			Expected:     "macos.ssh.allow_list_configured = true",
			Explanation:  "Checks sshd configuration and macOS com.apple.access_ssh group membership for explicit user/group login restrictions.",
			Impact:       "Without an explicit allowlist, every local or directory user account can attempt SSH login.",
			Remediation:  "Restrict Remote Login to specific users in System Settings > Sharing > Remote Login or configure AllowUsers/AllowGroups in sshd_config.",
			Verification: "sudo sshd -T | grep -iE '^(allowusers|allowgroups) ' && dscl . -read /Groups/com.apple.access_ssh 2>/dev/null || true",
			References:   []string{"https://man.openbsd.org/sshd_config", "https://csrc.nist.gov/pubs/sp/800/53/r5/upd1/final"},
			Limitations:  []string{"Applies when Remote Login (sshd) is enabled."},
			SupportedOS:  darwinOS, MandatoryIn: macEnterpriseHardened,
			Applicable: macApplicableIfObserved("macos.ssh.remote_login_enabled", "true", "Remote Login (sshd) is disabled on this macOS host"),
			Evaluate:   macEvalBool("macos.ssh.allow_list_configured", true),
		},
		{
			ID: "LASA-MACOS-SSH-007", Version: "1", Domain: "macos-ssh", Severity: "medium",
			Title:        "SSH server enforces idle keepalive timeout (ClientAliveInterval 1..300)",
			Expected:     "macos.ssh.client_alive_interval in 1..300",
			Explanation:  "Checks effective sshd -T clientaliveinterval to terminate unresponsive or abandoned SSH sessions.",
			Impact:       "Abandoned SSH sessions remain open indefinitely, increasing hijacking risk.",
			Remediation:  "Set 'ClientAliveInterval 300' (or lower) in /etc/ssh/sshd_config.d/100-lasa-hardening.conf.",
			Verification: "sudo sshd -T | grep -i '^clientaliveinterval '",
			References:   []string{"https://pages.nist.gov/macos_security/", "https://man.openbsd.org/sshd_config"},
			Limitations:  []string{"Applies when Remote Login (sshd) is enabled."},
			SupportedOS:  darwinOS, MandatoryIn: macEnterpriseHardened,
			Applicable: macApplicableIfObserved("macos.ssh.remote_login_enabled", "true", "Remote Login (sshd) is disabled on this macOS host"),
			Evaluate:   macEvalRangeInt("macos.ssh.client_alive_interval", 1, 300),
		},
		{
			ID: "LASA-MACOS-SSH-008", Version: "1", Domain: "macos-ssh", Severity: "medium",
			Title:        "SSH server limits missed keepalives (ClientAliveCountMax <= 3)",
			Expected:     "macos.ssh.client_alive_count_max in 0..3",
			Explanation:  "Checks effective sshd -T clientalivecountmax to bound total idle disconnect duration.",
			Impact:       "High ClientAliveCountMax values stretch idle session disconnect intervals excessively.",
			Remediation:  "Set 'ClientAliveCountMax 0' (or <= 3) in /etc/ssh/sshd_config.d/100-lasa-hardening.conf.",
			Verification: "sudo sshd -T | grep -i '^clientalivecountmax '",
			References:   []string{"https://pages.nist.gov/macos_security/", "https://man.openbsd.org/sshd_config"},
			Limitations:  []string{"Applies when Remote Login (sshd) is enabled."},
			SupportedOS:  darwinOS, MandatoryIn: macEnterpriseHardened,
			Applicable: macApplicableIfObserved("macos.ssh.remote_login_enabled", "true", "Remote Login (sshd) is disabled on this macOS host"),
			Evaluate:   macEvalMaxInt("macos.ssh.client_alive_count_max", 3),
		},
		{
			ID: "LASA-MACOS-SSH-009", Version: "1", Domain: "macos-ssh", Severity: "high",
			Title:        "SSH server disables weak ciphers, MACs, and key exchange algorithms",
			Expected:     "macos.ssh.weak_crypto_count = 0",
			Explanation:  "Audits effective sshd -T ciphers, macs, and kexalgorithms for deprecated CBC/RC4/3DES/SHA-1/diffie-hellman-group1 algorithms.",
			Impact:       "Weak SSH cryptographic primitives permit downgrade or decryption attacks on remote sessions.",
			Remediation:  "Restrict Ciphers, MACs, and KexAlgorithms in /etc/ssh/sshd_config.d/100-lasa-hardening.conf to AEAD/EtM and modern curve/group algorithms.",
			Verification: "sudo sshd -T | grep -iE '^(ciphers|macs|kexalgorithms) '",
			References:   []string{"https://pages.nist.gov/macos_security/", "https://cwe.mitre.org/data/definitions/327.html"},
			Limitations:  []string{"Applies when Remote Login (sshd) is enabled."},
			SupportedOS:  darwinOS, MandatoryIn: macAllBaselines,
			Applicable: macApplicableIfObserved("macos.ssh.remote_login_enabled", "true", "Remote Login (sshd) is disabled on this macOS host"),
			Evaluate:   macEvalZero("macos.ssh.weak_crypto_count"),
		},
		{
			ID: "LASA-MACOS-SSH-010", Version: "1", Domain: "macos-ssh", Severity: "medium",
			Title:        "SSH server disables X11 forwarding (X11Forwarding no)",
			Expected:     "macos.ssh.x11_forwarding = no",
			Explanation:  "Checks effective sshd -T x11forwarding setting.",
			Impact:       "X11 forwarding widens attack surface and allows remote X11 clients to capture display/keystroke input if XQuartz is installed.",
			Remediation:  "Set 'X11Forwarding no' in /etc/ssh/sshd_config.d/100-lasa-hardening.conf.",
			Verification: "sudo sshd -T | grep -i '^x11forwarding '",
			References:   []string{"https://man.openbsd.org/sshd_config"},
			Limitations:  []string{"Applies when Remote Login (sshd) is enabled."},
			SupportedOS:  darwinOS, MandatoryIn: macAllBaselines,
			Applicable: macApplicableIfObserved("macos.ssh.remote_login_enabled", "true", "Remote Login (sshd) is disabled on this macOS host"),
			Evaluate:   macEvalEq("macos.ssh.x11_forwarding", "no"),
		},
		{
			ID: "LASA-MACOS-SSH-011", Version: "1", Domain: "macos-ssh", Severity: "medium",
			Title:        "SSH server disables TCP port forwarding and GatewayPorts",
			Expected:     "macos.ssh.tcp_forwarding_disabled = true",
			Explanation:  "Checks effective sshd -T allowtcpforwarding=no and gatewayports=no.",
			Impact:       "Permitting SSH port forwarding allows compromised SSH accounts to tunnel through network segmentation boundaries.",
			Remediation:  "Set 'AllowTcpForwarding no' and 'GatewayPorts no' in /etc/ssh/sshd_config.d/100-lasa-hardening.conf.",
			Verification: "sudo sshd -T | grep -iE '^(allowtcpforwarding|gatewayports) '",
			References:   []string{"https://man.openbsd.org/sshd_config", "https://attack.mitre.org/techniques/T1572/"},
			Limitations:  []string{"Jump hosts or developer tunneling workflows may require an explicit exception."},
			SupportedOS:  darwinOS, MandatoryIn: macHighSecurityOnly,
			Applicable: macApplicableIfObserved("macos.ssh.remote_login_enabled", "true", "Remote Login (sshd) is disabled on this macOS host"),
			Evaluate:   macEvalBool("macos.ssh.tcp_forwarding_disabled", true),
		},
		{
			ID: "LASA-MACOS-SSH-012", Version: "1", Domain: "macos-ssh", Severity: "medium",
			Title:        "SSH server restricts authentication attempts per connection (MaxAuthTries <= 4)",
			Expected:     "macos.ssh.max_auth_tries in 1..4",
			Explanation:  "Evaluates effective sshd -T maxauthtries to limit per-connection credential probing.",
			Impact:       "High MaxAuthTries allows attackers to test multiple keys or passwords within a single SSH session.",
			Remediation:  "Set 'MaxAuthTries 4' (or lower) in /etc/ssh/sshd_config.d/100-lasa-hardening.conf.",
			Verification: "sudo sshd -T | grep -i '^maxauthtries '",
			References:   []string{"https://man.openbsd.org/sshd_config", "https://attack.mitre.org/techniques/T1110/"},
			Limitations:  []string{"Applies when Remote Login (sshd) is enabled."},
			SupportedOS:  darwinOS, MandatoryIn: macEnterpriseHardened,
			Applicable: macApplicableIfObserved("macos.ssh.remote_login_enabled", "true", "Remote Login (sshd) is disabled on this macOS host"),
			Evaluate:   macEvalRangeInt("macos.ssh.max_auth_tries", 1, 4),
		},
		{
			ID: "LASA-MACOS-SSH-013", Version: "1", Domain: "macos-ssh", Severity: "high",
			Title:        "SSH host private key files are owned by root:wheel with mode 0600",
			Expected:     "macos.ssh.host_key_perm_issues = 0",
			Explanation:  "Inspects ownership and POSIX permissions on /etc/ssh/ssh_host_*_key private key files.",
			Impact:       "Readable host private keys allow local users to impersonate the SSH server and perform MITM attacks.",
			Remediation:  "Restrict SSH host private keys: sudo chown root:wheel /etc/ssh/ssh_host_*_key && sudo chmod 0600 /etc/ssh/ssh_host_*_key.",
			Verification: "ls -la /etc/ssh/ssh_host_*_key",
			References:   []string{"https://man.openbsd.org/sshd", "https://cwe.mitre.org/data/definitions/732.html"},
			Limitations:  []string{"Applies when Remote Login (sshd) is enabled and host keys exist."},
			SupportedOS:  darwinOS, MandatoryIn: macAllBaselines,
			Applicable: macApplicableIfObserved("macos.ssh.remote_login_enabled", "true", "Remote Login (sshd) is disabled on this macOS host"),
			Evaluate:   macEvalZero("macos.ssh.host_key_perm_issues"),
		},
		{
			ID: "LASA-MACOS-SSH-014", Version: "1", Domain: "macos-ssh", Severity: "high",
			Title:        "User ~/.ssh/authorized_keys files are properly owned and non-writable by group or others",
			Expected:     "macos.ssh.authorized_keys_perm_issues = 0",
			Explanation:  "Audits authorized_keys and ~/.ssh directory permissions across local user home directories.",
			Impact:       "Group- or world-writable authorized_keys files allow other local users to inject SSH keys and hijack accounts.",
			Remediation:  "Set mode 0700 on ~/.ssh and mode 0600 on ~/.ssh/authorized_keys owned by the respective user.",
			Verification: "ls -ld ~/.ssh ~/.ssh/authorized_keys 2>/dev/null || true",
			References:   []string{"https://attack.mitre.org/techniques/T1098/004/", "https://cwe.mitre.org/data/definitions/732.html"},
			Limitations:  []string{"Inspecting all local users' ~/.ssh directories requires root privileges."},
			SupportedOS:  darwinOS, MandatoryIn: macAllBaselines, Applicable: appAlways,
			Evaluate: macEvalZero("macos.ssh.authorized_keys_perm_issues"),
		},

		// =====================================================================
		// DOMAIN 9: macos-launch (LASA-MACOS-LNCH-001 .. LASA-MACOS-LNCH-012)
		// =====================================================================
		{
			ID: "LASA-MACOS-LNCH-001", Version: "1", Domain: "macos-launch", Severity: "critical",
			Title:        "/Library/LaunchDaemons plist files are root-owned and non-writable by non-root",
			Expected:     "macos.launch.daemons.plist_perm_issues = 0",
			Explanation:  "Audits /Library/LaunchDaemons and all .plist files inside it for root:wheel ownership and absence of group/world write bits or permissive ACLs.",
			Impact:       "A writable LaunchDaemon plist allows any unprivileged local user to execute arbitrary commands as root.",
			Remediation:  "Fix ownership and permissions: sudo chown root:wheel /Library/LaunchDaemons/*.plist && sudo chmod 0644 /Library/LaunchDaemons/*.plist.",
			Verification: "ls -le /Library/LaunchDaemons",
			References:   []string{"https://attack.mitre.org/techniques/T1543/004/", "https://cwe.mitre.org/data/definitions/732.html"},
			Limitations:  []string{"Evaluates both POSIX permissions and Darwin extended ACLs on plist files."},
			SupportedOS:  darwinOS, MandatoryIn: macAllBaselines, Applicable: appAlways,
			Evaluate: macEvalZero("macos.launch.daemons.plist_perm_issues"),
		},
		{
			ID: "LASA-MACOS-LNCH-002", Version: "1", Domain: "macos-launch", Severity: "critical",
			Title:        "Executables referenced by /Library/LaunchDaemons are root-owned and non-writable",
			Expected:     "macos.launch.daemons.binary_perm_issues = 0",
			Explanation:  "Resolves Program and ProgramArguments[0] targets in every /Library/LaunchDaemons plist and verifies root ownership, non-writability, and safe parent directories.",
			Impact:       "A non-root-writable binary or parent directory invoked by a root LaunchDaemon provides direct local privilege escalation to root.",
			Remediation:  "Correct ownership to root:wheel and remove group/world write permissions and permissive ACLs along the full executable path.",
			Verification: "for f in /Library/LaunchDaemons/*.plist; do plutil -extract ProgramArguments.0 raw \"$f\" 2>/dev/null; done | xargs -I{} ls -ld {}",
			References:   []string{"https://attack.mitre.org/techniques/T1543/004/", "https://cwe.mitre.org/data/definitions/276.html"},
			Limitations:  []string{"Scripts that invoke secondary binaries dynamically require separate runtime monitoring."},
			SupportedOS:  darwinOS, MandatoryIn: macAllBaselines, Applicable: appAlways,
			Evaluate: macEvalZero("macos.launch.daemons.binary_perm_issues"),
		},
		{
			ID: "LASA-MACOS-LNCH-003", Version: "1", Domain: "macos-launch", Severity: "critical",
			Title:        "Executables referenced by /Library/LaunchDaemons have valid code signatures",
			Expected:     "macos.launch.daemons.unsigned_binary_count = 0",
			Explanation:  "Verifies Mach-O code signatures for executables launched by root LaunchDaemons, flagging unsigned or ad-hoc signed targets.",
			Impact:       "Unsigned root daemons cannot be cryptographically verified against post-install modification or malicious replacement.",
			Remediation:  "Remove unauthorized unsigned LaunchDaemons or replace them with signed vendor software.",
			Verification: "for f in /Library/LaunchDaemons/*.plist; do p=$(plutil -extract ProgramArguments.0 raw \"$f\" 2>/dev/null); [ -n \"$p\" ] && codesign -v \"$p\"; done",
			References:   []string{"https://attack.mitre.org/techniques/T1543/004/", "https://developer.apple.com/documentation/security/code_signing_services"},
			Limitations:  []string{"Shell script wrappers are evaluated by verifying script permissions and interpreter integrity."},
			SupportedOS:  darwinOS, MandatoryIn: macAllBaselines, Applicable: appAlways,
			Evaluate: macEvalZero("macos.launch.daemons.unsigned_binary_count"),
		},
		{
			ID: "LASA-MACOS-LNCH-004", Version: "1", Domain: "macos-launch", Severity: "high",
			Title:        "/Library/LaunchAgents plist files are root-owned and non-writable by non-root",
			Expected:     "macos.launch.global_agents.plist_perm_issues = 0",
			Explanation:  "Audits /Library/LaunchAgents ownership, POSIX mode, and extended ACLs so standard users cannot tamper with agents launched for all users.",
			Impact:       "A writable global LaunchAgent enables lateral compromise across every user logging into the Mac, including administrator sessions.",
			Remediation:  "Fix permissions: sudo chown root:wheel /Library/LaunchAgents/*.plist && sudo chmod 0644 /Library/LaunchAgents/*.plist.",
			Verification: "ls -le /Library/LaunchAgents",
			References:   []string{"https://attack.mitre.org/techniques/T1543/001/", "https://cwe.mitre.org/data/definitions/732.html"},
			Limitations:  []string{"Evaluates global /Library/LaunchAgents; user-scoped agents are audited separately."},
			SupportedOS:  darwinOS, MandatoryIn: macAllBaselines, Applicable: appAlways,
			Evaluate: macEvalZero("macos.launch.global_agents.plist_perm_issues"),
		},
		{
			ID: "LASA-MACOS-LNCH-005", Version: "1", Domain: "macos-launch", Severity: "high",
			Title:        "Executables referenced by /Library/LaunchAgents are non-writable and validly signed",
			Expected:     "macos.launch.global_agents.unsafe_binary_count = 0",
			Explanation:  "Checks target executable ownership, writability, and code signature validity for every global LaunchAgent.",
			Impact:       "Writable or unsigned global LaunchAgent binaries execute automatically in every interactive user session.",
			Remediation:  "Remove unauthorized global LaunchAgents or fix target binary permissions and replace unsigned executables.",
			Verification: "ls -la /Library/LaunchAgents",
			References:   []string{"https://attack.mitre.org/techniques/T1543/001/"},
			Limitations:  []string{"Evaluates static Program/ProgramArguments targets defined in plist files."},
			SupportedOS:  darwinOS, MandatoryIn: macAllBaselines, Applicable: appAlways,
			Evaluate: macEvalZero("macos.launch.global_agents.unsafe_binary_count"),
		},
		{
			ID: "LASA-MACOS-LNCH-006", Version: "1", Domain: "macos-launch", Severity: "high",
			Title:        "User LaunchAgents contain no entries executing from temporary or hidden writable paths",
			Expected:     "macos.launch.user_agents.suspicious_path_count = 0",
			Explanation:  "Inspects ~/Library/LaunchAgents plists for targets inside /tmp, /var/tmp, /Users/Shared, hidden dot-directories, or inline curl/sh downloaders.",
			Impact:       "Malware frequently establishes user-level persistence via LaunchAgents pointing to staged payloads in temporary or hidden paths.",
			Remediation:  "Unload and remove suspicious user LaunchAgents with 'launchctl bootout gui/$(id -u) <plist>' and delete the plist and payload.",
			Verification: "ls -la ~/Library/LaunchAgents",
			References:   []string{"https://attack.mitre.org/techniques/T1543/001/"},
			Limitations:  []string{"Scanning all local user home directories requires root privileges."},
			SupportedOS:  darwinOS, MandatoryIn: macAllBaselines, Applicable: appAlways,
			Evaluate: macEvalZero("macos.launch.user_agents.suspicious_path_count"),
		},
		{
			ID: "LASA-MACOS-LNCH-007", Version: "1", Domain: "macos-launch", Severity: "high",
			Title:        "User LaunchAgents contain no unsigned or unverified persistent executables",
			Expected:     "macos.launch.user_agents.unsigned_count = 0",
			Explanation:  "Checks code signature presence and validity for executables launched by ~/Library/LaunchAgents.",
			Impact:       "Unsigned user LaunchAgents are a primary persistence mechanism for macOS info-stealers and backdoors.",
			Remediation:  "Audit each unsigned user LaunchAgent and remove any unapproved persistence entry.",
			Verification: "for f in ~/Library/LaunchAgents/*.plist; do plutil -p \"$f\"; done",
			References:   []string{"https://attack.mitre.org/techniques/T1543/001/"},
			Limitations:  []string{"Developer scripts intentionally run via LaunchAgents may require baseline scoping on developer profiles."},
			SupportedOS:  darwinOS, MandatoryIn: macNonDevBaselines, Applicable: appAlways,
			Evaluate: macEvalZero("macos.launch.user_agents.unsigned_count"),
		},
		{
			ID: "LASA-MACOS-LNCH-008", Version: "1", Domain: "macos-launch", Severity: "critical",
			Title:        "/Library/PrivilegedHelperTools binaries have valid code signatures and designated requirements",
			Expected:     "macos.launch.privileged_helpers.unsigned_count = 0",
			Explanation:  "Audits SMJobBless privileged helpers in /Library/PrivilegedHelperTools for valid signatures, intact seals, and hardened designated requirements.",
			Impact:       "Weakly signed or unsigned privileged helpers run as root over XPC and are prime targets for local privilege escalation.",
			Remediation:  "Remove unverified or obsolete helpers from /Library/PrivilegedHelperTools and their corresponding LaunchDaemons.",
			Verification: "for h in /Library/PrivilegedHelperTools/*; do codesign -dv --verbose=4 \"$h\"; done",
			References:   []string{"https://attack.mitre.org/techniques/T1543/004/", "https://developer.apple.com/documentation/servicemanagement"},
			Limitations:  []string{"Static audit verifies signatures and requirements; runtime XPC authorization logic requires vendor review."},
			SupportedOS:  darwinOS, MandatoryIn: macAllBaselines, Applicable: appAlways,
			Evaluate: macEvalZero("macos.launch.privileged_helpers.unsigned_count"),
		},
		{
			ID: "LASA-MACOS-LNCH-009", Version: "1", Domain: "macos-launch", Severity: "critical",
			Title:        "/Library/PrivilegedHelperTools binaries are owned by root:wheel and non-writable",
			Expected:     "macos.launch.privileged_helpers.perm_issues = 0",
			Explanation:  "Verifies /Library/PrivilegedHelperTools directory and helper executables are owned by root:wheel with no group/world write bits or unsafe ACLs.",
			Impact:       "A writable privileged helper allows non-root users to overwrite a root-executed XPC service.",
			Remediation:  "Fix ownership and mode: sudo chown root:wheel /Library/PrivilegedHelperTools/* && sudo chmod 0755 /Library/PrivilegedHelperTools/*.",
			Verification: "ls -le /Library/PrivilegedHelperTools",
			References:   []string{"https://cwe.mitre.org/data/definitions/732.html"},
			Limitations:  []string{"Directory absence or empty directory with clean permissions yields 0 issues when observed."},
			SupportedOS:  darwinOS, MandatoryIn: macAllBaselines, Applicable: appAlways,
			Evaluate: macEvalZero("macos.launch.privileged_helpers.perm_issues"),
		},
		{
			ID: "LASA-MACOS-LNCH-010", Version: "1", Domain: "macos-launch", Severity: "high",
			Title:        "LaunchDaemons and LaunchAgents contain no suspicious WatchPaths or StartOnMount triggers",
			Expected:     "macos.launch.suspicious_triggers_count = 0",
			Explanation:  "Audits WatchPaths, QueueDirectories, and StartOnMount directives in third-party launchd plists for sensitive targets or untrusted trigger paths.",
			Impact:       "Abused WatchPaths and StartOnMount triggers enable stealthy event-driven payload execution on file changes or USB insertion.",
			Remediation:  "Inspect and remove unauthorized launchd plists defining suspicious WatchPaths or StartOnMount triggers.",
			Verification: "grep -rnE 'WatchPaths|StartOnMount|QueueDirectories' /Library/LaunchDaemons /Library/LaunchAgents ~/Library/LaunchAgents 2>/dev/null || true",
			References:   []string{"https://attack.mitre.org/techniques/T1543/004/"},
			Limitations:  []string{"Flags non-Apple or untrusted trigger paths; known Apple system plists under /System/Library are excluded."},
			SupportedOS:  darwinOS, MandatoryIn: macEnterpriseHardened, Applicable: appAlways,
			Evaluate: macEvalZero("macos.launch.suspicious_triggers_count"),
		},
		{
			ID: "LASA-MACOS-LNCH-011", Version: "1", Domain: "macos-launch", Severity: "medium",
			Title:        "Non-Apple RunAtLoad LaunchDaemons contain no unexpected persistent entries",
			Expected:     "macos.launch.unexpected_run_at_load_count = 0",
			Explanation:  "Evaluates third-party LaunchDaemons configured with RunAtLoad=true or KeepAlive=true against expected signed vendor software.",
			Impact:       "Unreviewed persistent root daemons expand boot-time attack surface and can mask adversary persistence.",
			Remediation:  "Disable and remove unneeded third-party LaunchDaemons using 'sudo launchctl bootout system <plist>' and delete the plist.",
			Verification: "grep -rl 'RunAtLoad' /Library/LaunchDaemons/ 2>/dev/null || true",
			References:   []string{"https://attack.mitre.org/techniques/T1543/004/"},
			Limitations:  []string{"Legitimate signed management/security agents should be accounted for in organizational allowlists."},
			SupportedOS:  darwinOS, MandatoryIn: macHighSecurityOnly, Applicable: appAlways,
			Evaluate: macEvalZero("macos.launch.unexpected_run_at_load_count"),
		},
		{
			ID: "LASA-MACOS-LNCH-012", Version: "1", Domain: "macos-launch", Severity: "high",
			Title:        "LaunchDaemons and LaunchAgents do not inject DYLD_* environment variables",
			Expected:     "macos.launch.dyld_env_injection_count = 0",
			Explanation:  "Inspects EnvironmentVariables dictionaries in all system and user launchd plists for DYLD_INSERT_LIBRARIES, DYLD_LIBRARY_PATH, or DYLD_FRAMEWORK_PATH.",
			Impact:       "Persisting DYLD environment variables in launchd plists hijacks dynamic library loading across launched processes.",
			Remediation:  "Remove DYLD_* keys from launchd plist EnvironmentVariables and investigate the source of the modification.",
			Verification: "grep -rn 'DYLD_' /Library/LaunchDaemons /Library/LaunchAgents ~/Library/LaunchAgents 2>/dev/null || true",
			References:   []string{"https://attack.mitre.org/techniques/T1574/006/", "https://cwe.mitre.org/data/definitions/427.html"},
			Limitations:  []string{"Covers static plist EnvironmentVariables; runtime process env vars are checked under macos-integrity."},
			SupportedOS:  darwinOS, MandatoryIn: macAllBaselines, Applicable: appAlways,
			Evaluate: macEvalZero("macos.launch.dyld_env_injection_count"),
		},
	}
}
