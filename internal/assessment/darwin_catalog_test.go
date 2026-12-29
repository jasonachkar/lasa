package assessment

import (
	"reflect"
	"strings"
	"testing"

	"github.com/jasonachkar/lasa/internal/domain"
)

func darwinTestExpectedDomains() map[string]int {
	return map[string]int{
		"macos-platform":   36,
		"macos-gatekeeper": 12,
		"macos-accounts":   32,
		"macos-storage":    22,
		"macos-privacy":    12,
		"macos-firewall":   30,
		"macos-sharing":    22,
		"macos-ssh":        28,
		"macos-launch":     12,
		"macos-startup":    10,
		"macos-filesystem": 28,
		"macos-apps":       24,
		"macos-sandbox":    10,
		"macos-certs":      10,
		"macos-logging":    20,
		"macos-mdm":        10,
		"macos-software":   20,
		"macos-browser":    10,
		"macos-workloads":  20,
		"macos-integrity":  12,
	}
}

func darwinTestValidBaselines() map[string]bool {
	return map[string]bool{
		"macos-personal":      true,
		"macos-developer":     true,
		"macos-enterprise":    true,
		"macos-high-security": true,
		"macos-build-agent":   true,
		"macos-vm":            true,
		"macos-intel":         true,
		"macos-apple-silicon": true,
		"workstation":         true,
		"hardened":            true,
		"general":             true,
	}
}

// darwinSecureValues returns a map of every canonical macOS observation key to
// a strictly compliant value. Note: applicability gates (arch, ssh enabled, etc.)
// can be overridden per test scenario.
func darwinSecureValues() map[string]string {
	return map[string]string{
		// Domain 1: macos-platform
		"macos.platform.os_supported":                        "true",
		"macos.platform.autoupdate.check_enabled":            "true",
		"macos.platform.autoupdate.download_enabled":         "true",
		"macos.platform.autoupdate.os_install_enabled":       "true",
		"macos.platform.autoupdate.critical_install_enabled": "true",
		"macos.platform.secure_boot.policy":                  "full",
		"macos.platform.t2.secure_boot":                      "full",
		"macos.platform.t2.external_boot_allowed":            "false",
		"macos.platform.efi.firmware_password_enabled":       "true",
		"macos.platform.sip.enabled":                         "true",
		"macos.platform.sip.fs_protection":                   "true",
		"macos.platform.sip.kext_signing":                    "true",
		"macos.platform.sip.debug_restrictions":              "true",
		"macos.platform.sip.dtrace_nvram_protected":          "true",
		"macos.platform.ssv.sealed":                          "true",
		"macos.platform.kext.third_party_count":              "0",
		"macos.platform.sysext.unverified_count":             "0",
		"macos.platform.boot_args.unsafe_count":              "0",

		// Domain 2: macos-gatekeeper
		"macos.gatekeeper.enabled":                     "true",
		"macos.gatekeeper.assessment_policy":           "identified_developers",
		"macos.gatekeeper.quarantine_enforced":         "true",
		"macos.gatekeeper.xprotect.installed":          "true",
		"macos.gatekeeper.xprotect.current":            "true",
		"macos.gatekeeper.xprotect_remediator.present": "true",
		"macos.gatekeeper.xprotect_behavioral.active":  "true",
		"macos.gatekeeper.mrt.metadata_valid":          "true",
		"macos.gatekeeper.apps.unsigned_count":         "0",
		"macos.gatekeeper.apps.adhoc_signed_count":     "0",
		"macos.gatekeeper.apps.unnotarized_count":      "0",
		"macos.gatekeeper.override_bypass_count":       "0",

		// Domain 3: macos-accounts
		"macos.accounts.root_enabled":                       "false",
		"macos.accounts.autologin_enabled":                  "false",
		"macos.accounts.guest_enabled":                      "false",
		"macos.accounts.guest_shares_enabled":               "false",
		"macos.accounts.admin_count":                        "1",
		"macos.accounts.pwpolicy.min_length":                "14",
		"macos.accounts.pwpolicy.complexity_enabled":        "true",
		"macos.accounts.pwpolicy.max_failed_attempts":       "5",
		"macos.accounts.pwpolicy.history_count":             "10",
		"macos.accounts.screenlock.idle_timeout_sec":        "600",
		"macos.accounts.screenlock.ask_password_delay_sec":  "0",
		"macos.accounts.loginwindow.show_fullname":          "true",
		"macos.accounts.loginwindow.password_hints_enabled": "false",
		"macos.accounts.fast_user_switching_enabled":        "false",
		"macos.accounts.tokens.healthy":                     "true",
		"macos.accounts.sudo.nopasswd_count":                "0",
		"macos.accounts.sudo.timestamp_timeout_min":         "0",
		"macos.accounts.sudo.tty_tickets_enabled":           "true",

		// Domain 4: macos-storage
		"macos.storage.filevault.enabled":                   "true",
		"macos.storage.filevault.state":                     "encrypted",
		"macos.storage.filevault.recovery_escrowed":         "true",
		"macos.storage.pmset.destroy_fv_key_on_standby":     "true",
		"macos.storage.pmset.hibernate_mode":                "25",
		"macos.storage.apfs.unencrypted_data_volumes":       "0",
		"macos.storage.timemachine.enabled":                 "true",
		"macos.storage.timemachine.unencrypted_dest_count":  "0",
		"macos.storage.external_media.automount_restricted": "true",
		"macos.storage.external_media.noexec_or_restricted": "true",
		"macos.storage.coredump.enabled":                    "false",
		"macos.storage.swap.encrypted":                      "true",
		"macos.storage.apfs.stale_snapshot_count":           "0",

		// Domain 5: macos-privacy
		"macos.privacy.tcc.fda_untrusted_count":              "0",
		"macos.privacy.tcc.accessibility_untrusted_count":    "0",
		"macos.privacy.tcc.screen_recording_untrusted_count": "0",
		"macos.privacy.tcc.input_monitoring_untrusted_count": "0",
		"macos.privacy.tcc.automation_untrusted_count":       "0",
		"macos.privacy.tcc.av_untrusted_count":               "0",
		"macos.privacy.location_services.unmanaged_enabled":  "false",
		"macos.privacy.analytics.sharing_enabled":            "false",
		"macos.privacy.siri.enabled":                         "false",
		"macos.privacy.continuity.handoff_enabled":           "false",
		"macos.privacy.icloud.desktop_docs_sync_enabled":     "false",
		"macos.privacy.ads_spotlight_suggestions_enabled":    "false",

		// Domain 6: macos-firewall
		"macos.firewall.alf.enabled":                   "true",
		"macos.firewall.alf.stealth_mode":              "true",
		"macos.firewall.alf.block_all_incoming":        "true",
		"macos.firewall.alf.logging_enabled":           "true",
		"macos.firewall.alf.allow_downloaded_signed":   "false",
		"macos.firewall.alf.allow_builtin_signed":      "false",
		"macos.firewall.alf.unsigned_exceptions_count": "0",
		"macos.firewall.alf.broad_exceptions_count":    "0",
		"macos.firewall.pf.enabled":                    "true",
		"macos.firewall.pf.config_valid":               "true",
		"macos.firewall.pf.default_inbound_block":      "true",
		"macos.firewall.pf.unsafe_anchor_count":        "0",
		"macos.firewall.exposed_non_loopback_count":    "0",
		"macos.firewall.bonjour.advertising_disabled":  "true",

		// Domain 7: macos-sharing
		"macos.sharing.screen_sharing_enabled":      "false",
		"macos.sharing.remote_management_enabled":   "false",
		"macos.sharing.file_sharing_enabled":        "false",
		"macos.sharing.smb_signing_required":        "true",
		"macos.sharing.printer_sharing_enabled":     "false",
		"macos.sharing.internet_sharing_enabled":    "false",
		"macos.sharing.content_caching_enabled":     "false",
		"macos.sharing.media_sharing_enabled":       "false",
		"macos.sharing.bluetooth_sharing_enabled":   "false",
		"macos.sharing.airdrop_mode":                "contacts_only",
		"macos.sharing.airplay_receiver_enabled":    "false",
		"macos.sharing.remote_apple_events_enabled": "false",
		"macos.sharing.wake_on_lan_enabled":         "false",
		"macos.sharing.legacy_afp_dvd_enabled":      "false",

		// Domain 8: macos-ssh
		"macos.ssh.remote_login_enabled":        "false",
		"macos.ssh.permit_root_login":           "no",
		"macos.ssh.password_authentication":     "no",
		"macos.ssh.permit_empty_passwords":      "no",
		"macos.ssh.kbd_interactive_auth":        "no",
		"macos.ssh.allow_list_configured":       "true",
		"macos.ssh.client_alive_interval":       "300",
		"macos.ssh.client_alive_count_max":      "0",
		"macos.ssh.weak_crypto_count":           "0",
		"macos.ssh.x11_forwarding":              "no",
		"macos.ssh.tcp_forwarding_disabled":     "true",
		"macos.ssh.max_auth_tries":              "3",
		"macos.ssh.host_key_perm_issues":        "0",
		"macos.ssh.authorized_keys_perm_issues": "0",

		// Domain 9: macos-launch
		"macos.launch.daemons.plist_perm_issues":         "0",
		"macos.launch.daemons.binary_perm_issues":        "0",
		"macos.launch.daemons.unsigned_binary_count":     "0",
		"macos.launch.global_agents.plist_perm_issues":   "0",
		"macos.launch.global_agents.unsafe_binary_count": "0",
		"macos.launch.user_agents.suspicious_path_count": "0",
		"macos.launch.user_agents.unsigned_count":        "0",
		"macos.launch.privileged_helpers.unsigned_count": "0",
		"macos.launch.privileged_helpers.perm_issues":    "0",
		"macos.launch.suspicious_triggers_count":         "0",
		"macos.launch.unexpected_run_at_load_count":      "0",
		"macos.launch.dyld_env_injection_count":          "0",

		// Domain 10: macos-startup
		"macos.startup.btm.unverified_count":          "0",
		"macos.startup.auth_plugins.unsafe_count":     "0",
		"macos.startup.authdb.unexpected_hooks_count": "0",
		"macos.startup.cron_at.suspicious_jobs_count": "0",
		"macos.startup.periodic.perm_issues":          "0",
		"macos.startup.shell_profiles.perm_issues":    "0",
		"macos.startup.emond.active_rules_count":      "0",
		"macos.startup.plugins.unsigned_count":        "0",
		"macos.startup.pam.integrity_issues":          "0",
		"macos.startup.login_hooks.count":             "0",

		// Domain 11: macos-filesystem
		"macos.filesystem.applications.world_writable_count": "0",
		"macos.filesystem.applications.unowned_count":        "0",
		"macos.filesystem.library.world_writable_count":      "0",
		"macos.filesystem.local_prefix.perm_issues":          "0",
		"macos.filesystem.path.writable_dirs_count":          "0",
		"macos.filesystem.path.relative_entries_count":       "0",
		"macos.filesystem.suid.unexpected_count":             "0",
		"macos.filesystem.sgid.unexpected_count":             "0",
		"macos.filesystem.world_writable_unsticky_count":     "0",
		"macos.filesystem.sudoers.perm_issues":               "0",
		"macos.filesystem.ssh_config.perm_issues":            "0",
		"macos.filesystem.bsd_flags.violation_count":         "0",
		"macos.filesystem.privileged_symlink_issues":         "0",
		"macos.filesystem.home_dirs.perm_issues":             "0",

		// Domain 12: macos-apps
		"macos.apps.missing_hardened_runtime_count":   "0",
		"macos.apps.get_task_allow_count":             "0",
		"macos.apps.disable_library_validation_count": "0",
		"macos.apps.allow_dyld_env_count":             "0",
		"macos.apps.allow_unsigned_exec_mem_count":    "0",
		"macos.apps.unexpected_allow_jit_count":       "0",
		"macos.apps.non_pie_count":                    "0",
		"macos.apps.allow_stack_exec_count":           "0",
		"macos.apps.insecure_rpath_dylib_count":       "0",
		"macos.apps.exec_heap_count":                  "0",
		"macos.apps.non_native_arch_count":            "0",
		"macos.apps.bundle_symlink_escape_count":      "0",
		"macos.apps.privileged_tools_unsigned_count":  "0",
		"macos.apps.broken_seal_count":                "0",

		// Domain 13: macos-sandbox
		"macos.sandbox.unsandboxed_desktop_apps_count":  "0",
		"macos.sandbox.unrestricted_fs_exception_count": "0",
		"macos.sandbox.sensitive_ro_exception_count":    "0",
		"macos.sandbox.unexpected_net_server_count":     "0",
		"macos.sandbox.unexpected_hw_entitlement_count": "0",
		"macos.sandbox.unexpected_av_entitlement_count": "0",
		"macos.sandbox.broad_mach_ipc_exception_count":  "0",
		"macos.sandbox.apple_events_escape_count":       "0",
		"macos.sandbox.container_perm_issues":           "0",
		"macos.sandbox.group_container_perm_issues":     "0",

		// Domain 14: macos-certs
		"macos.certs.unexpected_custom_roots_count": "0",
		"macos.certs.expired_trusted_count":         "0",
		"macos.certs.weak_sig_alg_count":            "0",
		"macos.certs.weak_key_size_count":           "0",
		"macos.certs.system_keychain_perm_valid":    "true",
		"macos.certs.user_keychain_perm_issues":     "0",
		"macos.certs.unmanaged_mitm_roots_count":    "0",
		"macos.certs.ats_global_bypass_count":       "0",
		"macos.certs.codesign_trust_override_count": "0",
		"macos.certs.smartcard.enforced":            "true",

		// Domain 15: macos-logging
		"macos.logging.unified.private_data_redacted":          "true",
		"macos.logging.unified.persistence_configured":         "true",
		"macos.logging.auditd.supported":                       "true",
		"macos.logging.auditd.enabled":                         "true",
		"macos.logging.audit_control.flags_auth_enabled":       "true",
		"macos.logging.audit_control.flags_admin_file_enabled": "true",
		"macos.logging.audit_control.retention_compliant":      "true",
		"macos.logging.audit_control.minfree_pct":              "25",
		"macos.logging.audit_control.perm_valid":               "true",
		"macos.logging.audit_files.perm_issues":                "0",
		"macos.logging.system_logs.perm_issues":                "0",
		"macos.logging.crash_reports.exposure_issues":          "0",
		"macos.logging.ntp.enabled":                            "true",

		// Domain 16: macos-mdm
		"macos.mdm.enrolled":                      "true",
		"macos.mdm.user_approved_or_supervised":   "true",
		"macos.mdm.unsigned_profiles_count":       "0",
		"macos.mdm.policy.password_managed":       "true",
		"macos.mdm.policy.filevault_managed":      "true",
		"macos.mdm.policy.firewall_managed":       "true",
		"macos.mdm.policy.gatekeeper_managed":     "true",
		"macos.mdm.policy.update_deferral_days":   "14",
		"macos.mdm.unmanaged_profile_drift_count": "0",
		"macos.mdm.profile_non_removable":         "true",

		// Domain 17: macos-software
		"macos.software.apple_cve.critical_count":       "0",
		"macos.software.apple_cve.high_count":           "0",
		"macos.software.safari.up_to_date":              "true",
		"macos.software.xcode_clt.installed":            "true",
		"macos.software.xcode_clt.up_to_date":           "true",
		"macos.software.homebrew.installed":             "true",
		"macos.software.homebrew.analytics_disabled":    "true",
		"macos.software.homebrew.autoupdate_enabled":    "true",
		"macos.software.homebrew.untrusted_taps_count":  "0",
		"macos.software.homebrew.vulnerable_pkg_count":  "0",
		"macos.software.alt_pkgmgr.installed":           "true",
		"macos.software.alt_pkgmgr.vulnerable_count":    "0",
		"macos.software.eol_runtimes_count":             "0",
		"macos.software.receipt_integrity_issues":       "0",
		"macos.software.pending_security_updates_count": "0",

		// Domain 18: macos-browser
		"macos.browser.safari.auto_open_safe_files":           "false",
		"macos.browser.safari.fraudulent_warning_enabled":     "true",
		"macos.browser.safari.block_popups":                   "true",
		"macos.browser.safari.prevent_cross_site_tracking":    "true",
		"macos.browser.third_party.installed":                 "true",
		"macos.browser.third_party.security_policy_compliant": "true",
		"macos.browser.extensions.policy_restricted":          "true",
		"macos.browser.password_autofill_restricted":          "true",
		"macos.browser.quarantine_preserved":                  "true",
		"macos.browser.mail.remote_content_blocked":           "true",
		"macos.browser.safari.show_full_url":                  "true",

		// Domain 19: macos-workloads
		"macos.workloads.container.present":                "true",
		"macos.workloads.container.tcp_exposed":            "false",
		"macos.workloads.container.socket_perm_issues":     "0",
		"macos.workloads.db.sql_present":                   "true",
		"macos.workloads.db.sql_exposed_count":             "0",
		"macos.workloads.db.nosql_present":                 "true",
		"macos.workloads.db.nosql_exposed_count":           "0",
		"macos.workloads.dev_http.non_loopback_count":      "0",
		"macos.workloads.ssh.global_forward_agent_enabled": "false",
		"macos.workloads.ssh.private_key_perm_issues":      "0",
		"macos.workloads.cloud_cli.cred_perm_issues":       "0",
		"macos.workloads.git.credential_helper":            "osxkeychain",
		"macos.workloads.ci_runner.present":                "true",
		"macos.workloads.ci_runner.isolated":               "true",
		"macos.workloads.kubeconfig.present":               "true",
		"macos.workloads.kubeconfig.perm_issues":           "0",
		"macos.workloads.dev_secrets.perm_issues":          "0",

		// Domain 20: macos-integrity
		"macos.integrity.hosts.unexpected_entries_count":     "0",
		"macos.integrity.proxy.unexpected_config_count":      "0",
		"macos.integrity.dyld_injection_count":               "0",
		"macos.integrity.shared_tmp.suspicious_count":        "0",
		"macos.integrity.local_bin.unsigned_count":           "0",
		"macos.integrity.deleted_running_exec_count":         "0",
		"macos.integrity.clock_skew_anomalies_count":         "0",
		"macos.integrity.ssv_violation_count":                "0",
		"macos.integrity.launchdaemon_hash_drift_count":      "0",
		"macos.integrity.privileged_helper_tamper_count":     "0",
		"macos.integrity.kext_cache_tamper_count":            "0",
		"macos.integrity.unverified_root_ca_injection_count": "0",

		// Extended Part 3 macOS Controls (128)
		"macos.sysctl.security.mac.amfi.force_policy":                "0",
		"macos.sysctl.security.mac.amfi.developer_mode_status":       "0",
		"macos.sysctl.security.mac.amfi.launch_constraints_enforced": "1",
		"macos.sysctl.security.mac.amfi.hsp_enable":                  "1",
		"macos.sysctl.security.mac.amfi.allow_only_platform_code":    "1",
		"macos.sysctl.security.mac.lockdown_mode_state_public":       "1",
		"macos.sysctl.security.mac.vnode_enforce":                    "1",
		"macos.sysctl.security.mac.proc_enforce":                     "1",
		"macos.sysctl.security.mac.socket_enforce":                   "1",
		"macos.sysctl.security.mac.vm_enforce":                       "1",
		"macos.sysctl.security.mac.system_enforce":                   "1",
		"macos.sysctl.security.mac.device_enforce":                   "1",
		"macos.sysctl.security.mac.pipe_enforce":                     "1",
		"macos.sysctl.security.mac.posixshm_enforce":                 "1",
		"macos.sysctl.security.mac.sysvshm_enforce":                  "1",
		"macos.sysctl.kern.safeboot":                                 "0",
		"macos.platform.rapid_security_response_enabled":             "true",
		"macos.platform.boot_plist_flags_clean":                      "true",
		"macos.sysctl.net.inet.ip.forwarding":                        "0",
		"macos.sysctl.net.inet6.ip6.forwarding":                      "0",
		"macos.sysctl.net.inet.ip.redirect":                          "0",
		"macos.sysctl.net.inet6.ip6.redirect":                        "0",
		"macos.sysctl.net.inet.icmp.drop_redirect":                   "1",
		"macos.sysctl.net.inet.ip.sourceroute":                       "0",
		"macos.sysctl.net.inet.ip.accept_sourceroute":                "0",
		"macos.sysctl.net.inet.tcp.blackhole":                        "2",
		"macos.sysctl.net.inet.udp.blackhole":                        "1",
		"macos.sysctl.net.inet.tcp.randomize_timestamps":             "1",
		"macos.sysctl.net.inet.tcp.rfc1323":                          "1",
		"macos.firewall.pf.scrub_configured":                         "true",
		"macos.firewall.pf.antispoof_configured":                     "true",
		"macos.firewall.pf.conf_perm_valid":                          "true",
		"macos.firewall.sockets.telnet_ftp_rsh_count":                "0",
		"macos.firewall.sockets.vnc_rdp_exposed_count":               "0",
		"macos.ssh.allow_agent_forwarding_no":                        "true",
		"macos.ssh.permit_tunnel_no":                                 "true",
		"macos.ssh.compression_no":                                   "true",
		"macos.ssh.hostbased_auth_no":                                "true",
		"macos.ssh.ignore_rhosts_yes":                                "true",
		"macos.ssh.strict_modes_yes":                                 "true",
		"macos.ssh.permit_user_env_no":                               "true",
		"macos.ssh.use_pam_yes":                                      "true",
		"macos.ssh.disable_forwarding_yes":                           "true",
		"macos.ssh.banner_configured":                                "true",
		"macos.ssh.max_sessions":                                     "4",
		"macos.ssh.login_grace_time":                                 "60",
		"macos.ssh.sshd_config_perm_valid":                           "true",
		"macos.ssh.log_level_info_or_verbose":                        "true",
		"macos.pam.sudo_local_perm_valid":                            "true",
		"macos.pam.authorization_perm_valid":                         "true",
		"macos.pam.no_pam_permit_in_sudo":                            "true",
		"macos.pam.no_nullok_in_auth":                                "true",
		"macos.accounts.loginwindow_console_disabled":                "true",
		"macos.accounts.loginwindow_banner_set":                      "true",
		"macos.accounts.etc_passwd_perm_valid":                       "true",
		"macos.accounts.etc_group_perm_valid":                        "true",
		"macos.accounts.etc_shells_valid":                            "true",
		"macos.accounts.sudo_use_pty":                                "true",
		"macos.accounts.sudo_logfile_configured":                     "true",
		"macos.accounts.sudo_env_reset":                              "true",
		"macos.accounts.sudoers_perm_valid":                          "true",
		"macos.accounts.sudoers_d_perm_valid":                        "true",
		"macos.storage.pmset.display_sleep_min":                      "10",
		"macos.storage.pmset.system_sleep_configured":                "true",
		"macos.storage.pmset.standby_enabled":                        "true",
		"macos.storage.pmset.tcp_keepalive_off":                      "true",
		"macos.storage.pmset.prioritize_net_sleep_off":               "true",
		"macos.storage.root_readonly":                                "true",
		"macos.storage.data_volume_apfs":                             "true",
		"macos.storage.tmp_sticky_bit":                               "true",
		"macos.storage.var_tmp_sticky_bit":                           "true",
		"macos.storage.cores_dir_not_world_writable":                 "true",
		"macos.fs.etc_hosts_perm_valid":                              "true",
		"macos.fs.etc_resolv_perm_valid":                             "true",
		"macos.fs.newsyslog_conf_perm_valid":                         "true",
		"macos.fs.asl_conf_perm_valid":                               "true",
		"macos.fs.cupsd_conf_perm_valid":                             "true",
		"macos.fs.lib_prefs_perm_valid":                              "true",
		"macos.fs.lib_appsupport_perm_valid":                         "true",
		"macos.fs.lib_extensions_perm_valid":                         "true",
		"macos.fs.lib_launchdaemons_perm_valid":                      "true",
		"macos.fs.lib_launchagents_perm_valid":                       "true",
		"macos.fs.lib_helpers_perm_valid":                            "true",
		"macos.fs.lib_security_perm_valid":                           "true",
		"macos.fs.applications_dir_perm_valid":                       "true",
		"macos.fs.usr_local_bin_perm_valid":                          "true",
		"macos.logging.newsyslog_configured":                         "true",
		"macos.logging.newsyslog_d_perm_valid":                       "true",
		"macos.logging.asl_retention_configured":                     "true",
		"macos.logging.auto_timezone_enabled":                        "true",
		"macos.logging.logd_running":                                 "true",
		"macos.logging.syslogd_running":                              "true",
		"macos.logging.timed_running":                                "true",
		"macos.logging.var_log_perm_valid":                           "true",
		"macos.sharing.ftp_disabled":                                 "true",
		"macos.sharing.tftp_disabled":                                "true",
		"macos.sharing.nfsd_disabled":                                "true",
		"macos.sharing.httpd_disabled":                               "true",
		"macos.sharing.cups_web_interface_disabled":                  "true",
		"macos.sharing.cups_localhost_only":                          "true",
		"macos.sharing.smb_netbios_restricted":                       "true",
		"macos.sharing.vnc_not_listening":                            "true",
		"macos.apps.system_core_daemons_signed":                      "true",
		"macos.apps.homebrew_bin_world_writable_count":               "0",
		"macos.apps.homebrew_cellar_world_writable_count":            "0",
		"macos.apps.finder_show_all_extensions":                      "true",
		"macos.apps.terminal_secure_keyboard_entry":                  "true",
		"macos.apps.xprotect_meta_perm_valid":                        "true",
		"macos.apps.xcode_tools_perm_valid":                          "true",
		"macos.apps.safari_app_signed":                               "true",
		"macos.apps.safari_pie_enabled":                              "true",
		"macos.apps.applications_symlink_escape_count":               "0",
		"macos.workloads.docker_api_unexposed":                       "true",
		"macos.workloads.k8s_api_unexposed":                          "true",
		"macos.workloads.elasticsearch_unexposed":                    "true",
		"macos.workloads.memcached_unexposed":                        "true",
		"macos.workloads.mongodb_unexposed":                          "true",
		"macos.workloads.postgres_unexposed":                         "true",
		"macos.workloads.redis_unexposed":                            "true",
		"macos.workloads.mysql_unexposed":                            "true",
		"macos.software.update_prefs_perm_valid":                     "true",
		"macos.software.recent_update_scan":                          "true",
		"macos.software.last_update_session_ok":                      "true",
		"macos.software.xprotect_daemon_present":                     "true",
		"macos.software.rosetta_runtime_perm_valid":                  "true",
		"macos.software.homebrew_prefix_perm_valid":                  "true",
		"macos.software.python_eol_absent":                           "true",
		"macos.software.node_eol_absent":                             "true",
	}
}

func darwinInsecureValues() map[string]string {
	m := darwinSecureValues()
	for k, v := range m {
		switch v {
		case "true":
			m[k] = "false"
		case "false":
			m[k] = "true"
		case "0":
			m[k] = "3"
		case "1":
			m[k] = "0"
		case "2":
			m[k] = "0"
		}
	}
	m["macos.ssh.max_sessions"] = "10"
	m["macos.ssh.login_grace_time"] = "120"
	m["macos.storage.pmset.display_sleep_min"] = "60"
	// Restore applicability gates to true so dependent controls evaluate to FAIL
	// rather than NOT_APPLICABLE.
	for _, gate := range []string{
		"macos.storage.timemachine.enabled",
		"macos.logging.auditd.supported",
		"macos.software.xcode_clt.installed",
		"macos.software.homebrew.installed",
		"macos.software.alt_pkgmgr.installed",
		"macos.browser.third_party.installed",
		"macos.workloads.container.present",
		"macos.workloads.db.sql_present",
		"macos.workloads.db.nosql_present",
		"macos.workloads.ci_runner.present",
		"macos.workloads.kubeconfig.present",
	} {
		m[gate] = "true"
	}
	// Specific non-boolean / integer / enum insecure values:
	m["macos.platform.secure_boot.policy"] = "permissive"
	m["macos.platform.t2.secure_boot"] = "none"
	m["macos.gatekeeper.assessment_policy"] = "anywhere"
	m["macos.accounts.admin_count"] = "5"
	m["macos.accounts.pwpolicy.min_length"] = "6"
	m["macos.accounts.pwpolicy.max_failed_attempts"] = "0"
	m["macos.accounts.pwpolicy.history_count"] = "0"
	m["macos.accounts.screenlock.idle_timeout_sec"] = "0"
	m["macos.accounts.screenlock.ask_password_delay_sec"] = "60"
	m["macos.accounts.sudo.timestamp_timeout_min"] = "30"
	m["macos.storage.filevault.state"] = "off"
	m["macos.storage.pmset.hibernate_mode"] = "3"
	m["macos.sharing.airdrop_mode"] = "everyone"
	m["macos.ssh.remote_login_enabled"] = "true"
	m["macos.ssh.permit_root_login"] = "yes"
	m["macos.ssh.password_authentication"] = "yes"
	m["macos.ssh.permit_empty_passwords"] = "yes"
	m["macos.ssh.kbd_interactive_auth"] = "yes"
	m["macos.ssh.client_alive_interval"] = "0"
	m["macos.ssh.client_alive_count_max"] = "10"
	m["macos.ssh.x11_forwarding"] = "yes"
	m["macos.ssh.max_auth_tries"] = "10"
	m["macos.logging.audit_control.minfree_pct"] = "5"
	m["macos.mdm.enrolled"] = "true" // overridden separately to test MDM-001 fail vs MDM-002..010 fail
	m["macos.mdm.policy.update_deferral_days"] = "90"
	m["macos.workloads.git.credential_helper"] = "store"
	return m
}

func makeObsMap(vals map[string]string, state domain.State) map[string]domain.Observation {
	out := make(map[string]domain.Observation, len(vals))
	for k, v := range vals {
		out[k] = domain.Observation{
			ID:     "obs-" + k,
			Key:    k,
			Value:  v,
			State:  state,
			Source: "darwin-test-collector",
		}
	}
	return out
}

func TestDarwinCatalogStructureAndMetadata(t *testing.T) {
	specs := DarwinCatalog()
	if len(specs) != 762 {
		t.Fatalf("expected 762 macOS controls (380 legacy + 382 v4), got %d", len(specs))
	}
	specs = specs[:380]

	expectedDomains := darwinTestExpectedDomains()
	actualDomains := make(map[string]int, len(expectedDomains))
	validSeverities := map[string]bool{"critical": true, "high": true, "medium": true, "low": true}
	validBaselines := darwinTestValidBaselines()
	seenIDs := make(map[string]bool, len(specs))

	for _, c := range specs {
		if !strings.HasPrefix(c.ID, "LASA-MACOS-") {
			t.Errorf("control %q does not follow LASA-MACOS-* ID prefix", c.ID)
		}
		if seenIDs[c.ID] {
			t.Errorf("duplicate macOS control ID: %s", c.ID)
		}
		seenIDs[c.ID] = true

		wantVersion := "1"
		if c.ID == "LASA-MACOS-WKL-001" || c.ID == "LASA-MACOS-WKL-002" || c.ID == "LASA-MACOS-WKL-009" {
			wantVersion = "2"
		}
		if key, _, _ := strings.Cut(c.Expected, " "); powerProfileKeys[key] {
			wantVersion = "2"
		}
		if c.Version != wantVersion {
			t.Errorf("control %s: expected Version=%s, got %q", c.ID, wantVersion, c.Version)
		}
		if !reflect.DeepEqual(c.SupportedOS, []string{"darwin"}) {
			t.Errorf("control %s: expected SupportedOS=[darwin], got %v", c.ID, c.SupportedOS)
		}
		if strings.TrimSpace(c.Title) == "" ||
			strings.TrimSpace(c.Domain) == "" ||
			strings.TrimSpace(c.Expected) == "" ||
			strings.TrimSpace(c.Explanation) == "" ||
			strings.TrimSpace(c.Impact) == "" ||
			strings.TrimSpace(c.Remediation) == "" ||
			strings.TrimSpace(c.Verification) == "" {
			t.Errorf("control %s has empty mandatory text field", c.ID)
		}
		if !validSeverities[c.Severity] {
			t.Errorf("control %s has invalid severity %q", c.ID, c.Severity)
		}
		if len(c.References) == 0 {
			t.Errorf("control %s has no authoritative references", c.ID)
		}
		if len(c.Limitations) == 0 {
			t.Errorf("control %s has no documented limitations", c.ID)
		}
		if len(c.MandatoryIn) == 0 {
			t.Errorf("control %s has empty MandatoryIn baselines", c.ID)
		}
		for _, b := range c.MandatoryIn {
			if !validBaselines[b] {
				t.Errorf("control %s references unknown baseline %q", c.ID, b)
			}
		}
		if c.Applicable == nil {
			t.Errorf("control %s has nil Applicable function", c.ID)
		}
		if c.Evaluate == nil {
			t.Errorf("control %s has nil Evaluate function", c.ID)
		}

		// Ensure no proprietary CIS certification claims appear in copy.
		combined := strings.ToLower(c.Title + " " + c.Explanation + " " + c.Remediation + " " + strings.Join(c.References, " "))
		if strings.Contains(combined, "cis benchmark") || strings.Contains(combined, "cis certified") {
			t.Errorf("control %s must not claim CIS certification or copy CIS benchmark prose", c.ID)
		}

		actualDomains[c.Domain]++
	}

	if len(actualDomains) != len(expectedDomains) {
		t.Fatalf("expected %d macOS domains, got %d: %v", len(expectedDomains), len(actualDomains), actualDomains)
	}
	for dom, want := range expectedDomains {
		if got := actualDomains[dom]; got != want {
			t.Errorf("domain %s: expected %d controls, got %d", dom, want, got)
		}
	}
}

func TestDarwinCatalogOSApplicability(t *testing.T) {
	specs := DarwinCatalog()
	for _, c := range specs {
		if ok, reason := c.AppliesToOS("darwin"); !ok {
			t.Errorf("control %s should apply to darwin, got false (%s)", c.ID, reason)
		}
		if ok, _ := c.AppliesToOS("linux"); ok {
			t.Errorf("control %s must NOT apply to linux", c.ID)
		}
		if ok, _ := c.AppliesToOS("windows"); ok {
			t.Errorf("control %s must NOT apply to windows", c.ID)
		}
	}
}

func TestDarwinCatalogEmptySnapshotZeroFalsePass(t *testing.T) {
	specs := DarwinCatalog()
	ctx := &EvalContext{
		Snapshot: &domain.Snapshot{
			Host: domain.Host{OS: "darwin", Architecture: "arm64"},
		},
		Obs:      map[string]domain.Observation{},
		Baseline: "macos-enterprise",
	}

	for _, c := range specs {
		if app, reason := c.Applicable(ctx); !app {
			t.Errorf("control %s unexpectedly NOT_APPLICABLE on empty snapshot: %s", c.ID, reason)
			continue
		}
		out := c.Evaluate(ctx)
		if out.Status == domain.ControlPass {
			t.Fatalf("FALSE PASS on empty snapshot for %s: actual=%q reason=%q", c.ID, out.Actual, out.Reason)
		}
		if out.Status != domain.ControlUnknown {
			t.Errorf("control %s on empty snapshot: expected UNKNOWN, got %s", c.ID, out.Status)
		}
		if !strings.Contains(out.Reason, macMissingEvidenceReason) {
			t.Errorf("control %s missing standard TCC/missing reason, got %q", c.ID, out.Reason)
		}
		if out.Confidence != "low" {
			t.Errorf("control %s on empty snapshot: expected low confidence, got %q", c.ID, out.Confidence)
		}
	}
}

func TestDarwinCatalogAllSecurePassAndAllInsecureFail(t *testing.T) {
	specs := DarwinCatalog()[:380]

	passed := make(map[string]bool, len(specs))
	failed := make(map[string]bool, len(specs))

	// Pass 1: Secure snapshot with remote_login_enabled=false (so SSH-001 passes)
	sec1 := darwinSecureValues()
	ctxSec1 := &EvalContext{Obs: makeObsMap(sec1, domain.Observed), Baseline: "macos-high-security"}
	for _, c := range specs {
		if app, _ := c.Applicable(ctxSec1); !app {
			continue
		}
		out := c.Evaluate(ctxSec1)
		if out.Status != domain.ControlPass {
			t.Errorf("Pass1 secure snapshot: control %s expected PASS, got %s (actual=%q reason=%q)", c.ID, out.Status, out.Actual, out.Reason)
		} else {
			passed[c.ID] = true
		}
		if len(out.Evidence) == 0 {
			t.Errorf("control %s PASS missing evidence ID", c.ID)
		}
	}

	// Pass 2: Secure snapshot with remote_login_enabled=true (so SSH-002..013 pass)
	sec2 := darwinSecureValues()
	sec2["macos.ssh.remote_login_enabled"] = "true"
	ctxSec2 := &EvalContext{Obs: makeObsMap(sec2, domain.Observed), Baseline: "macos-build-agent"}
	for _, c := range specs {
		if c.ID == "LASA-MACOS-SSH-001" {
			continue
		}
		if app, _ := c.Applicable(ctxSec2); !app {
			continue
		}
		out := c.Evaluate(ctxSec2)
		if out.Status != domain.ControlPass {
			t.Errorf("Pass2 secure SSH snapshot: control %s expected PASS, got %s (actual=%q reason=%q)", c.ID, out.Status, out.Actual, out.Reason)
		} else {
			passed[c.ID] = true
		}
	}

	if len(passed) != 380 {
		for _, c := range specs {
			if !passed[c.ID] {
				t.Errorf("control %s was never verified to reach PASS", c.ID)
			}
		}
		t.Fatalf("expected all 380 controls to reach PASS, got %d", len(passed))
	}

	// Fail Pass 1: Insecure snapshot with ssh enabled & mdm enrolled (so SSH-001..014 & MDM-002..010 fail)
	insec1 := darwinInsecureValues()
	ctxInsec1 := &EvalContext{Obs: makeObsMap(insec1, domain.Observed), Baseline: "macos-high-security"}
	for _, c := range specs {
		if c.ID == "LASA-MACOS-MDM-001" {
			continue
		}
		if app, _ := c.Applicable(ctxInsec1); !app {
			continue
		}
		out := c.Evaluate(ctxInsec1)
		if out.Status != domain.ControlFail {
			t.Errorf("Fail1 insecure snapshot: control %s expected FAIL, got %s (actual=%q reason=%q)", c.ID, out.Status, out.Actual, out.Reason)
		} else {
			failed[c.ID] = true
		}
	}

	// Fail Pass 2: Insecure MDM unenrolled (so MDM-001 fails while dependent MDM controls become NOT_APPLICABLE)
	insec2 := darwinInsecureValues()
	insec2["macos.mdm.enrolled"] = "false"
	ctxInsec2 := &EvalContext{Obs: makeObsMap(insec2, domain.Observed), Baseline: "macos-enterprise"}
	for _, c := range specs {
		if c.ID == "LASA-MACOS-MDM-001" {
			out := c.Evaluate(ctxInsec2)
			if out.Status != domain.ControlFail {
				t.Errorf("control %s expected FAIL when mdm.enrolled=false, got %s", c.ID, out.Status)
			} else {
				failed[c.ID] = true
			}
		}
	}

	if len(failed) != 380 {
		for _, c := range specs {
			if !failed[c.ID] {
				t.Errorf("control %s was never verified to reach FAIL", c.ID)
			}
		}
		t.Fatalf("expected all 380 controls to reach FAIL, got %d", len(failed))
	}
}

func TestDarwinCatalogUnknownTCCAndNotApplicable(t *testing.T) {
	specs := DarwinCatalog()[:380]
	base := darwinSecureValues()

	// 1. Unknown / TCC-denied observation across all 252 controls -> NEVER PASS!
	tccObs := make(map[string]domain.Observation, len(base))
	for k, v := range base {
		tccObs[k] = domain.Observation{
			ID:         "tcc-" + k,
			Key:        k,
			Value:      v, // even if a stale value is present, State != Observed MUST NEVER PASS
			State:      domain.Unknown,
			Source:     "tcc-protected",
			ErrorCode:  "PERMISSION_DENIED",
			ReasonCode: domain.ReasonPermissionDenied,
		}
	}
	ctxTCC := &EvalContext{Obs: tccObs}
	for _, c := range specs {
		if app, _ := c.Applicable(ctxTCC); !app {
			t.Errorf("control %s should stay applicable on Unknown gate observations", c.ID)
		}
		out := c.Evaluate(ctxTCC)
		if out.Status != domain.ControlUnknown {
			t.Errorf("TCC-denied control %s: expected UNKNOWN, got %s", c.ID, out.Status)
		}
		if out.Actual != "permission denied" {
			t.Errorf("TCC-denied control %s: expected actual='permission denied', got %q", c.ID, out.Actual)
		}
	}

	// 2. domain.NotApplicable observation across all 252 controls -> ControlNotApplicable!
	naObs := makeObsMap(base, domain.NotApplicable)
	ctxNA := &EvalContext{Obs: naObs}
	for _, c := range specs {
		out := c.Evaluate(ctxNA)
		if out.Status != domain.ControlNotApplicable {
			t.Errorf("NotApplicable observation for %s: expected NOT_APPLICABLE, got %s", c.ID, out.Status)
		}
	}

	// 3. Applicability predicates explicitly return false when prerequisites are absent.
	gateTests := []struct {
		controlID string
		gateKey   string
		gateVal   string
	}{
		{"LASA-MACOS-BOOT-006", "macos.platform.arch", "x86_64"},
		{"LASA-MACOS-BOOT-007", "macos.platform.arch", "arm64"},
		{"LASA-MACOS-BOOT-008", "macos.platform.arch", "arm64"},
		{"LASA-MACOS-BOOT-009", "macos.platform.arch", "arm64"},
		{"LASA-MACOS-STOR-007", "macos.storage.timemachine.enabled", "false"},
		{"LASA-MACOS-SSH-002", "macos.ssh.remote_login_enabled", "false"},
		{"LASA-MACOS-APP-011", "macos.platform.arch", "x86_64"},
		{"LASA-MACOS-LOG-003", "macos.logging.auditd.supported", "false"},
		{"LASA-MACOS-MDM-002", "macos.mdm.enrolled", "false"},
		{"LASA-MACOS-PKG-004", "macos.software.xcode_clt.installed", "false"},
		{"LASA-MACOS-PKG-005", "macos.software.homebrew.installed", "false"},
		{"LASA-MACOS-PKG-009", "macos.software.alt_pkgmgr.installed", "false"},
		{"LASA-MACOS-BRW-005", "macos.browser.third_party.installed", "false"},
		{"LASA-MACOS-WKL-001", "macos.workloads.container.present", "false"},
		{"LASA-MACOS-WKL-003", "macos.workloads.db.sql_present", "false"},
		{"LASA-MACOS-WKL-004", "macos.workloads.db.nosql_present", "false"},
		{"LASA-MACOS-WKL-010", "macos.workloads.ci_runner.present", "false"},
		{"LASA-MACOS-WKL-011", "macos.workloads.kubeconfig.present", "false"},
	}
	byID := make(map[string]ControlSpec, len(specs))
	for _, s := range specs {
		byID[s.ID] = s
	}
	for _, gt := range gateTests {
		c, ok := byID[gt.controlID]
		if !ok {
			t.Fatalf("missing control %s", gt.controlID)
		}
		ctx := &EvalContext{Obs: map[string]domain.Observation{
			gt.gateKey: {Key: gt.gateKey, Value: gt.gateVal, State: domain.Observed},
		}}
		if app, reason := c.Applicable(ctx); app || reason == "" {
			t.Errorf("control %s with %s=%s expected Applicable=false with reason, got app=%v reason=%q", gt.controlID, gt.gateKey, gt.gateVal, app, reason)
		}
	}
}

func TestDarwinCatalogEvaluatorEdgeCases(t *testing.T) {
	obsCtx := func(key string, o domain.Observation) *EvalContext {
		return &EvalContext{Obs: map[string]domain.Observation{key: o}}
	}

	// Empty Observed value must return UNKNOWN, never PASS.
	if out := macEvalBool("k", true)(obsCtx("k", domain.Observation{ID: "1", Key: "k", Value: "   ", State: domain.Observed})); out.Status != domain.ControlUnknown {
		t.Errorf("empty observed value expected UNKNOWN, got %s", out.Status)
	}
	// ErrorCode == ERROR returns ControlError.
	if out := macEvalBool("k", true)(obsCtx("k", domain.Observation{ID: "2", Key: "k", State: domain.Unknown, ErrorCode: "ERROR", Source: "src"})); out.Status != domain.ControlError {
		t.Errorf("ERROR observation expected ControlError, got %s", out.Status)
	}
	// Plain Unknown / NotObserved without PERMISSION_DENIED returns ControlUnknown.
	if out := macEvalBool("k", true)(obsCtx("k", domain.Observation{ID: "3", Key: "k", State: domain.NotObserved})); out.Status != domain.ControlUnknown {
		t.Errorf("NotObserved expected ControlUnknown, got %s", out.Status)
	}
	// Non-boolean value returns UNKNOWN (PARSE_ERROR), never PASS or FAIL.
	if out := macEvalBool("k", true)(obsCtx("k", domain.Observation{Key: "k", Value: "maybe", State: domain.Observed})); out.Status != domain.ControlUnknown || out.ReasonCode != domain.ReasonParseError {
		t.Errorf("non-boolean expected UNKNOWN/PARSE_ERROR, got %s/%s", out.Status, out.ReasonCode)
	}
	// Non-integer values return UNKNOWN (PARSE_ERROR) for zero, minInt, maxInt, rangeInt.
	badIntCtx := obsCtx("k", domain.Observation{Key: "k", Value: "NaN", State: domain.Observed})
	if out := macEvalZero("k")(badIntCtx); out.Status != domain.ControlUnknown || out.ReasonCode != domain.ReasonParseError {
		t.Errorf("macEvalZero NaN expected UNKNOWN/PARSE_ERROR, got %s/%s", out.Status, out.ReasonCode)
	}
	if out := macEvalMinInt("k", 5)(badIntCtx); out.Status != domain.ControlUnknown || out.ReasonCode != domain.ReasonParseError {
		t.Errorf("macEvalMinInt NaN expected UNKNOWN/PARSE_ERROR, got %s/%s", out.Status, out.ReasonCode)
	}
	if out := macEvalMaxInt("k", 5)(badIntCtx); out.Status != domain.ControlUnknown || out.ReasonCode != domain.ReasonParseError {
		t.Errorf("macEvalMaxInt NaN expected UNKNOWN/PARSE_ERROR, got %s/%s", out.Status, out.ReasonCode)
	}
	if out := macEvalRangeInt("k", 1, 5)(badIntCtx); out.Status != domain.ControlUnknown || out.ReasonCode != domain.ReasonParseError {
		t.Errorf("macEvalRangeInt NaN expected UNKNOWN/PARSE_ERROR, got %s/%s", out.Status, out.ReasonCode)
	}
	// Negative integer fails macEvalMaxInt.
	if out := macEvalMaxInt("k", 5)(obsCtx("k", domain.Observation{Key: "k", Value: "-1", State: domain.Observed})); out.Status != domain.ControlFail {
		t.Errorf("macEvalMaxInt(-1) expected FAIL, got %s", out.Status)
	}
	// macEvalEq, macEvalNotEq, macEvalOneOf case-insensitive behavior.
	if out := macEvalEq("k", "full")(obsCtx("k", domain.Observation{Key: "k", Value: "FULL", State: domain.Observed})); out.Status != domain.ControlPass {
		t.Errorf("macEvalEq case-insensitive expected PASS, got %s", out.Status)
	}
	if out := macEvalNotEq("k", "store")(obsCtx("k", domain.Observation{Key: "k", Value: "STORE", State: domain.Observed})); out.Status != domain.ControlFail {
		t.Errorf("macEvalNotEq forbidden match expected FAIL, got %s", out.Status)
	}
	if out := macEvalOneOf("k", "off", "contacts_only")(obsCtx("k", domain.Observation{Key: "k", Value: "OFF", State: domain.Observed})); out.Status != domain.ControlPass {
		t.Errorf("macEvalOneOf case-insensitive expected PASS, got %s", out.Status)
	}
}

func TestDisplaySleepZeroMeansNeverAndDoesNotPass(t *testing.T) {
	var control *ControlSpec
	catalog := DarwinCatalog()
	for i := range catalog {
		if catalog[i].ID == "LASA-MACOS-STOR-013" {
			control = &catalog[i]
			break
		}
	}
	if control == nil {
		t.Fatal("LASA-MACOS-STOR-013 is missing from the macOS catalog")
	}
	eval := func(value string) evalOutcome {
		return control.Evaluate(&EvalContext{Obs: map[string]domain.Observation{
			"macos.storage.pmset.display_sleep_min": {ID: "sleep", Key: "macos.storage.pmset.display_sleep_min", Value: value, State: domain.Observed},
		}})
	}
	if out := eval("0"); out.Status != domain.ControlFail {
		t.Fatalf("display sleep 0 means never on macOS and must not pass: %s %s", out.Status, out.Reason)
	}
	for _, value := range []string{"1", "15"} {
		if out := eval(value); out.Status != domain.ControlPass {
			t.Errorf("display sleep %s must pass, got %s %s", value, out.Status, out.Reason)
		}
	}
	if out := eval("16"); out.Status != domain.ControlFail {
		t.Errorf("display sleep 16 must fail, got %s %s", out.Status, out.Reason)
	}
	if out := eval("missing"); out.Status != domain.ControlUnknown {
		t.Errorf("non-integer display sleep must stay unknown, got %s", out.Status)
	}
}

func TestScreenSaverIdleTimeZeroMeansNeverAndDoesNotPass(t *testing.T) {
	var control *ControlSpec
	catalog := DarwinCatalog()
	for i := range catalog {
		if catalog[i].ID == "LASA-MACOS-V4-MDM-0183" {
			control = &catalog[i]
			break
		}
	}
	if control == nil {
		t.Fatal("LASA-MACOS-V4-MDM-0183 is missing from the macOS catalog")
	}
	eval := func(value string) evalOutcome {
		return control.Evaluate(&EvalContext{Obs: map[string]domain.Observation{
			"mac4.pl.com_apple_screensaver.idletime": {ID: "idle", Key: "mac4.pl.com_apple_screensaver.idletime", Value: value, State: domain.Observed},
		}})
	}
	if out := eval("0"); out.Status != domain.ControlFail {
		t.Fatalf("screensaver idleTime 0 means never and must not pass: %s %s", out.Status, out.Reason)
	}
	for _, value := range []string{"1", "900"} {
		if out := eval(value); out.Status != domain.ControlPass {
			t.Errorf("screensaver idleTime %s must pass, got %s %s", value, out.Status, out.Reason)
		}
	}
	if out := eval("901"); out.Status != domain.ControlFail {
		t.Errorf("screensaver idleTime 901 must fail, got %s %s", out.Status, out.Reason)
	}
}

func TestLoginGraceTimeZeroMeansNoLimitAndDoesNotPass(t *testing.T) {
	var control *ControlSpec
	catalog := DarwinCatalog()
	for i := range catalog {
		if catalog[i].ID == "LASA-MACOS-SSH-026" {
			control = &catalog[i]
			break
		}
	}
	if control == nil {
		t.Fatal("LASA-MACOS-SSH-026 is missing from the macOS catalog")
	}
	eval := func(value string) evalOutcome {
		return control.Evaluate(&EvalContext{Obs: map[string]domain.Observation{
			"macos.ssh.login_grace_time": {ID: "grace", Key: "macos.ssh.login_grace_time", Value: value, State: domain.Observed},
		}})
	}
	if out := eval("0"); out.Status != domain.ControlFail {
		t.Fatalf("LoginGraceTime 0 means no time limit and must not pass: %s %s", out.Status, out.Reason)
	}
	for _, value := range []string{"1", "60"} {
		if out := eval(value); out.Status != domain.ControlPass {
			t.Errorf("LoginGraceTime %s must pass, got %s %s", value, out.Status, out.Reason)
		}
	}
	if out := eval("61"); out.Status != domain.ControlFail {
		t.Errorf("LoginGraceTime 61 must fail, got %s %s", out.Status, out.Reason)
	}
	if out := eval("missing"); out.Status != domain.ControlUnknown {
		t.Errorf("non-integer LoginGraceTime must stay unknown, got %s", out.Status)
	}
}
