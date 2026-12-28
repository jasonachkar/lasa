package assessment

import (
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/jasonachkar/lasa/internal/domain"
)

// winPresenceKeys lists all feature/role applicability keys used across the
// 252-control Windows catalog.
var winPresenceKeys = map[string]string{
	"win.platform.is_server":          "true",
	"win.rem.openssh_present":         "true",
	"win.pol.domain_name":             "corp.example.local",
	"win.pol.mdm_enrolled":            "true",
	"win.wkl.iis.present":             "true",
	"win.wkl.sql.present":             "true",
	"win.wkl.ad.is_dc":                "true",
	"win.wkl.adcs.present":            "true",
	"win.wkl.dns.present":             "true",
	"win.wkl.dhcp.present":            "true",
	"win.wkl.docker.present":          "true",
	"win.wkl.http_alt.present":        "true",
	"win.wkl.db_alt.present":          "true",
	"win.dsk.edge_present":            "true",
	"win.dsk.alt_browser_present":     "true",
	"win.dsk.office_present":          "true",
	"win.virt.hyperv_present":         "true",
	"win.virt.sandbox_present":        "true",
	"win.virt.wsl_present":            "true",
	"win.virt.container_host_present": "true",
}

// winControlFixtures maps every canonical Windows control observation key to a
// (secure, insecure) value pair so all 252 controls can be exhaustively verified.
var winControlFixtures = map[string][2]string{
	// 1. win-platform (16)
	"win.boot.secure_boot_enabled":         {"true", "false"},
	"win.boot.tpm_ready":                   {"true", "false"},
	"win.boot.vbs_running":                 {"true", "false"},
	"win.boot.hvci_running":                {"true", "false"},
	"win.boot.credential_guard_running":    {"true", "false"},
	"win.boot.secure_launch_enabled":       {"true", "false"},
	"win.boot.lsa_ppl_boot_enabled":        {"true", "false"},
	"win.boot.kernel_dma_protection":       {"true", "false"},
	"win.boot.testsigning_disabled":        {"true", "false"},
	"win.boot.debug_disabled":              {"true", "false"},
	"win.boot.elam_policy_hardened":        {"true", "false"},
	"win.boot.fast_startup_disabled":       {"true", "false"},
	"win.boot.os_supported":                {"true", "false"},
	"win.boot.patch_age_days":              {"12", "90"},
	"win.boot.bitlocker_preboot_protected": {"true", "false"},
	"win.boot.smm_mitigation_enabled":      {"true", "false"},

	// 2. win-accounts (22)
	"win.acct.builtin_admin_name":                {"SecOpsAdmin", "Administrator"},
	"win.acct.builtin_admin_disabled":            {"true", "false"},
	"win.acct.guest_disabled":                    {"true", "false"},
	"win.acct.local_admin_count":                 {"2", "7"},
	"win.acct.password_complexity":               {"true", "false"},
	"win.acct.min_password_length":               {"14", "8"},
	"win.acct.max_password_age_days":             {"90", "0"},
	"win.acct.min_password_age_days":             {"1", "0"},
	"win.acct.password_history_size":             {"24", "5"},
	"win.acct.lockout_threshold":                 {"5", "0"},
	"win.acct.lockout_duration_mins":             {"15", "5"},
	"win.acct.lockout_window_mins":               {"15", "5"},
	"win.acct.limit_blank_password_use":          {"true", "false"},
	"win.acct.uac_enable_lua":                    {"true", "false"},
	"win.acct.uac_consent_prompt_admin":          {"2", "0"},
	"win.acct.uac_prompt_secure_desktop":         {"true", "false"},
	"win.acct.uac_filter_admin_token":            {"true", "false"},
	"win.acct.uac_validate_admin_signatures":     {"true", "false"},
	"win.acct.laps_enabled":                      {"true", "false"},
	"win.acct.excessive_debug_tcb_principals":    {"0", "2"},
	"win.acct.excessive_impersonate_principals":  {"0", "1"},
	"win.acct.excessive_privileged_rights_count": {"0", "3"},

	// 3. win-auth (18)
	"win.auth.lm_compatibility_level":               {"5", "2"},
	"win.auth.no_lm_hash":                           {"true", "false"},
	"win.auth.restrict_sending_ntlm_traffic":        {"2", "0"},
	"win.auth.restrict_receiving_ntlm_traffic":      {"1", "0"},
	"win.auth.wdigest_use_logon_credential":         {"0", "1"},
	"win.auth.lsa_run_as_ppl":                       {"true", "false"},
	"win.auth.kerberos_aes_only":                    {"true", "false"},
	"win.auth.ntlm_min_session_sec_hardened":        {"true", "false"},
	"win.auth.ldap_client_signing":                  {"2", "1"},
	"win.auth.ldap_channel_binding_hardened":        {"true", "false"},
	"win.auth.cached_logons_count":                  {"2", "10"},
	"win.auth.disable_domain_creds":                 {"true", "false"},
	"win.auth.restricted_admin_or_rcg":              {"true", "false"},
	"win.auth.credssp_oracle_remediation":           {"0", "2"},
	"win.auth.restrict_anonymous_sam":               {"true", "false"},
	"win.auth.restrict_anonymous":                   {"true", "false"},
	"win.auth.anonymous_sid_translation_disabled":   {"true", "false"},
	"win.auth.everyone_includes_anonymous_disabled": {"true", "false"},

	// 4. win-defender (18)
	"win.def.service_running":            {"true", "false"},
	"win.def.realtime_protection":        {"true", "false"},
	"win.def.behavior_monitoring":        {"true", "false"},
	"win.def.cloud_protection":           {"true", "false"},
	"win.def.tamper_protection":          {"true", "false"},
	"win.def.ioav_protection":            {"true", "false"},
	"win.def.pua_protection":             {"true", "false"},
	"win.def.network_protection_block":   {"true", "false"},
	"win.def.controlled_folder_access":   {"true", "false"},
	"win.def.asr_office_child_process":   {"block", "disabled"},
	"win.def.asr_lsass_credential_theft": {"block", "audit"},
	"win.def.asr_obfuscated_scripts":     {"block", "disabled"},
	"win.def.asr_email_executables":      {"block", "disabled"},
	"win.def.asr_office_win32_api":       {"block", "disabled"},
	"win.def.asr_psexec_wmi":             {"block", "disabled"},
	"win.def.asr_vulnerable_drivers":     {"block", "disabled"},
	"win.def.broad_exclusions_count":     {"0", "2"},
	"win.def.signature_age_days":         {"1", "14"},

	// 5. win-firewall (16)
	"win.fw.domain_enabled":                     {"true", "false"},
	"win.fw.private_enabled":                    {"true", "false"},
	"win.fw.public_enabled":                     {"true", "false"},
	"win.fw.domain_inbound_default":             {"block", "allow"},
	"win.fw.private_inbound_default":            {"block", "allow"},
	"win.fw.public_inbound_default":             {"block", "allow"},
	"win.fw.outbound_restricted":                {"true", "false"},
	"win.fw.log_dropped_enabled":                {"true", "false"},
	"win.fw.log_max_size_kb":                    {"16384", "4096"},
	"win.fw.public_local_rule_merge_disabled":   {"true", "false"},
	"win.fw.broad_inbound_allow_count":          {"0", "3"},
	"win.fw.exposed_smb_count":                  {"0", "1"},
	"win.fw.exposed_rdp_count":                  {"0", "1"},
	"win.fw.exposed_winrm_rpc_count":            {"0", "2"},
	"win.fw.exposed_legacy_db_ports_count":      {"0", "1"},
	"win.fw.multicast_name_resolution_disabled": {"true", "false"},

	// 6. win-remote (16)
	"win.rem.rdp_disabled":                    {"true", "false"},
	"win.rem.rdp_nla_required":                {"true", "false"},
	"win.rem.rdp_security_layer_tls":          {"true", "false"},
	"win.rem.rdp_encryption_high":             {"true", "false"},
	"win.rem.rdp_prompt_password":             {"true", "false"},
	"win.rem.rdp_drive_redir_disabled":        {"true", "false"},
	"win.rem.rdp_device_redir_disabled":       {"true", "false"},
	"win.rem.rdp_session_timeouts_configured": {"true", "false"},
	"win.rem.winrm_http_disabled":             {"true", "false"},
	"win.rem.winrm_basic_disabled":            {"true", "false"},
	"win.rem.winrm_unencrypted_disabled":      {"true", "false"},
	"win.rem.winrm_trusted_hosts":             {"none", "*"},
	"win.rem.openssh_pubkey_auth":             {"true", "false"},
	"win.rem.openssh_password_auth_disabled":  {"true", "false"},
	"win.rem.openssh_admin_acl_hardened":      {"true", "false"},
	"win.rem.openssh_strong_crypto":           {"true", "false"},

	// 7. win-smb (10)
	"win.smb.v1_server_disabled":             {"true", "false"},
	"win.smb.v1_client_disabled":             {"true", "false"},
	"win.smb.server_signing_required":        {"true", "false"},
	"win.smb.client_signing_required":        {"true", "false"},
	"win.smb.server_encryption_enabled":      {"true", "false"},
	"win.smb.reject_unencrypted_access":      {"true", "false"},
	"win.smb.insecure_guest_disabled":        {"true", "false"},
	"win.smb.restrict_null_sess_access":      {"true", "false"},
	"win.smb.insecure_writable_shares_count": {"0", "2"},
	"win.smb.anonymous_pipes_shares_count":   {"0", "1"},

	// 8. win-services (10)
	"win.svc.unquoted_paths_count":                 {"0", "2"},
	"win.svc.writable_binaries_count":              {"0", "1"},
	"win.svc.writable_binary_dirs_count":           {"0", "1"},
	"win.svc.weak_dacls_count":                     {"0", "1"},
	"win.svc.system_nonstandard_paths_count":       {"0", "2"},
	"win.svc.suspicious_recovery_cmds_count":       {"0", "1"},
	"win.svc.print_spooler_disabled":               {"true", "false"},
	"win.svc.remote_registry_disabled":             {"true", "false"},
	"win.svc.legacy_insecure_services_count":       {"0", "1"},
	"win.svc.unnecessary_discovery_services_count": {"0", "2"},

	// 9. win-persist (12)
	"win.pers.system_tasks_writable_bins_count":    {"0", "1"},
	"win.pers.writable_task_xml_count":             {"0", "1"},
	"win.pers.suspicious_run_entries_count":        {"0", "2"},
	"win.pers.winlogon_shell_userinit_clean":       {"true", "false"},
	"win.pers.winlogon_notify_suspicious_count":    {"0", "1"},
	"win.pers.ifeo_debugger_hijacks_count":         {"0", "1"},
	"win.pers.silent_process_exit_monitors_count":  {"0", "1"},
	"win.pers.appinit_dlls_disabled":               {"true", "false"},
	"win.pers.lsa_unauthorized_packages_count":     {"0", "1"},
	"win.pers.wmi_suspicious_subscriptions_count":  {"0", "1"},
	"win.pers.com_hijack_overrides_count":          {"0", "2"},
	"win.pers.unauthorized_print_netsh_dlls_count": {"0", "1"},

	// 10. win-filesystem (10)
	"win.fs.writable_system_program_dirs_count":    {"0", "1"},
	"win.fs.writable_path_dirs_count":              {"0", "2"},
	"win.fs.weak_registry_services_lsa_acls_count": {"0", "1"},
	"win.fs.weak_registry_autorun_acls_count":      {"0", "1"},
	"win.fs.motw_preservation_enabled":             {"true", "false"},
	"win.fs.symlink_eval_hardened":                 {"true", "false"},
	"win.fs.ntfs_8dot3_disabled":                   {"true", "false"},
	"win.fs.root_drive_acls_hardened":              {"true", "false"},
	"win.fs.clear_pagefile_at_shutdown":            {"true", "false"},
	"win.fs.unrestricted_temp_drop_zones_count":    {"0", "2"},

	// 11. win-exec (10)
	"win.exec.wdac_enforced":                       {"true", "false"},
	"win.exec.kmci_enforced":                       {"true", "false"},
	"win.exec.applocker_configured":                {"true", "false"},
	"win.exec.smartscreen_enabled":                 {"true", "false"},
	"win.exec.exploit_protection_hardened":         {"true", "false"},
	"win.exec.safe_dll_search_mode":                {"true", "false"},
	"win.exec.cwd_illegal_in_dll_search":           {"2", "0"},
	"win.exec.driver_signature_enforced":           {"true", "false"},
	"win.exec.vulnerable_driver_blocklist_enabled": {"true", "false"},
	"win.exec.unsigned_privileged_exes_count":      {"0", "1"},

	// 12. win-storage (10)
	"win.stor.bitlocker_os_protected":             {"true", "false"},
	"win.stor.bitlocker_fixed_protected":          {"true", "false"},
	"win.stor.bitlocker_tpm_protector":            {"true", "false"},
	"win.stor.bitlocker_recovery_backup_required": {"true", "false"},
	"win.stor.autorun_disabled":                   {"true", "false"},
	"win.stor.autoplay_disabled":                  {"true", "false"},
	"win.stor.removable_storage_restricted":       {"true", "false"},
	"win.stor.dma_lockscreen_protection":          {"true", "false"},
	"win.stor.crash_dump_hardened":                {"true", "false"},
	"win.stor.hibernation_efs_hardened":           {"true", "false"},

	// 13. win-crypto (10)
	"win.tls.ssl2_ssl3_disabled":          {"true", "false"},
	"win.tls.tls10_disabled":              {"true", "false"},
	"win.tls.tls11_disabled":              {"true", "false"},
	"win.tls.tls12_enabled":               {"true", "false"},
	"win.tls.tls13_enabled":               {"true", "false"},
	"win.tls.weak_ciphers_disabled":       {"true", "false"},
	"win.tls.md5_disabled":                {"true", "false"},
	"win.tls.dh_min_key_bits":             {"2048", "1024"},
	"win.tls.suspicious_root_certs_count": {"0", "1"},
	"win.tls.weak_private_key_acls_count": {"0", "1"},

	// 14. win-audit (16)
	"win.aud.subcategory_override":              {"true", "false"},
	"win.aud.logon_logoff_audited":              {"true", "false"},
	"win.aud.account_logon_audited":             {"true", "false"},
	"win.aud.account_mgmt_audited":              {"true", "false"},
	"win.aud.privilege_use_audited":             {"true", "false"},
	"win.aud.process_creation_cmdline":          {"true", "false"},
	"win.aud.object_access_audited":             {"true", "false"},
	"win.aud.policy_change_audited":             {"true", "false"},
	"win.aud.system_integrity_audited":          {"true", "false"},
	"win.aud.security_log_max_kb":               {"196608", "20480"},
	"win.aud.sys_app_log_max_kb":                {"32768", "10240"},
	"win.aud.powershell_v2_disabled":            {"true", "false"},
	"win.aud.powershell_scriptblock_logging":    {"true", "false"},
	"win.aud.powershell_module_logging":         {"true", "false"},
	"win.aud.powershell_transcription_enabled":  {"true", "false"},
	"win.aud.powershell_language_exec_hardened": {"true", "false"},

	// 15. win-policy (9)
	"win.pol.gpo_processing_healthy":  {"true", "false"},
	"win.pol.mdm_compliant":           {"true", "false"},
	"win.pol.windows_update_enabled":  {"true", "false"},
	"win.pol.delivery_opt_restricted": {"true", "false"},
	"win.pol.telemetry_level":         {"1", "3"},
	"win.pol.wer_restricted":          {"true", "false"},
	"win.pol.wifi_sense_disabled":     {"true", "false"},
	"win.pol.cloud_content_disabled":  {"true", "false"},
	"win.pol.lockscreen_hardened":     {"true", "false"},

	// 16. win-software (11)
	"win.pkg.os_build_serviced":                {"true", "false"},
	"win.pkg.critical_unpatched_cves_count":    {"0", "2"},
	"win.pkg.high_unpatched_cves_count":        {"0", "4"},
	"win.pkg.pending_security_reboot":          {"false", "true"},
	"win.pkg.eol_dotnet_count":                 {"0", "1"},
	"win.pkg.eol_runtimes_count":               {"0", "2"},
	"win.pkg.unsigned_program_files_count":     {"0", "3"},
	"win.pkg.always_install_elevated_disabled": {"true", "false"},
	"win.pkg.package_sources_restricted":       {"true", "false"},
	"win.pkg.wsh_disabled":                     {"true", "false"},
	"win.pkg.hta_restricted":                   {"true", "false"},

	// 17. win-workloads (14)
	"win.wkl.iis.tls_and_no_dir_browse":        {"true", "false"},
	"win.wkl.iis.request_filtering_hardened":   {"true", "false"},
	"win.wkl.sql.auth_sa_hardened":             {"true", "false"},
	"win.wkl.sql.xpcmdshell_off_tls_on":        {"true", "false"},
	"win.wkl.ad.dc_signing_binding":            {"true", "false"},
	"win.wkl.ad.ntds_sysvol_acls_hardened":     {"true", "false"},
	"win.wkl.ad.dc_spooler_webclient_disabled": {"true", "false"},
	"win.wkl.adcs.esc_indicators_count":        {"0", "2"},
	"win.wkl.dns.hardened":                     {"true", "false"},
	"win.wkl.dhcp.hardened":                    {"true", "false"},
	"win.wkl.docker.unauth_tcp_exposed":        {"false", "true"},
	"win.wkl.openssh.config_acls_hardened":     {"true", "false"},
	"win.wkl.http_alt.hardened":                {"true", "false"},
	"win.wkl.db_alt.hardened":                  {"true", "false"},

	// 18. win-workstation (10)
	"win.dsk.edge_policies_hardened":          {"true", "false"},
	"win.dsk.alt_browser_policies_hardened":   {"true", "false"},
	"win.dsk.browser_isolation_safebrowsing":  {"true", "false"},
	"win.dsk.office_block_internet_macros":    {"true", "false"},
	"win.dsk.office_protected_view":           {"true", "false"},
	"win.dsk.office_dde_activex_ole_hardened": {"true", "false"},
	"win.dsk.outlook_attachments_hardened":    {"true", "false"},
	"win.dsk.inactivity_timeout_secs":         {"600", "0"},
	"win.dsk.clipboard_history_sync_disabled": {"true", "false"},
	"win.dsk.dont_display_last_username":      {"true", "false"},

	// 19. win-virt (8)
	"win.virt.hyperv_host_isolated":         {"true", "false"},
	"win.virt.hyperv_vtpm_enforced":         {"true", "false"},
	"win.virt.sandbox_policy_hardened":      {"true", "false"},
	"win.virt.wsl_interop_hardened":         {"true", "false"},
	"win.virt.wsl_legacy_v1_count":          {"0", "1"},
	"win.virt.wsl_network_hardened":         {"true", "false"},
	"win.virt.container_hyperv_isolation":   {"true", "false"},
	"win.virt.container_host_acls_hardened": {"true", "false"},

	// 20. win-integrity (6)
	"win.int.unsigned_system32_binaries_count":  {"0", "1"},
	"win.int.hosts_unexpected_entries_count":    {"0", "2"},
	"win.int.suspicious_proxy_count":            {"0", "1"},
	"win.int.known_appcert_dlls_tampered_count": {"0", "1"},
	"win.int.security_log_cleared_count":        {"0", "1"},
	"win.int.orphaned_privileged_sids_count":    {"0", "2"},

	// Extended Part 3 Windows Controls (128)
	"win.def.asr_adobe_child_process":                {"block", "disabled"},
	"win.def.asr_office_exec_content":                {"block", "disabled"},
	"win.def.asr_office_code_injection":              {"block", "disabled"},
	"win.def.asr_js_vbs_download_exec":               {"block", "disabled"},
	"win.def.asr_office_comms_child":                 {"block", "disabled"},
	"win.def.asr_wmi_persistence":                    {"block", "disabled"},
	"win.def.asr_usb_untrusted_exec":                 {"block", "disabled"},
	"win.def.asr_prevalence_age_trust":               {"block", "disabled"},
	"win.def.asr_webshell_servers":                   {"block", "disabled"},
	"win.def.cloud_block_level":                      {"2", "0"},
	"win.def.cloud_extended_timeout":                 {"50", "0"},
	"win.def.submit_samples_consent":                 {"1", "0"},
	"win.def.scan_removable_drives":                  {"true", "false"},
	"win.def.scan_email":                             {"true", "false"},
	"win.def.scan_archive_files":                     {"true", "false"},
	"win.def.scan_scripts":                           {"true", "false"},
	"win.def.scan_network_files":                     {"true", "false"},
	"win.def.on_access_protection":                   {"true", "false"},
	"win.acct.uac_consent_prompt_user_deny":          {"true", "false"},
	"win.acct.uac_installer_detection":               {"true", "false"},
	"win.acct.uac_secure_uia_paths":                  {"true", "false"},
	"win.acct.uac_virtualization":                    {"true", "false"},
	"win.acct.uac_uia_desktop_toggle_off":            {"true", "false"},
	"win.acct.legal_notice_caption_set":              {"true", "false"},
	"win.acct.legal_notice_text_set":                 {"true", "false"},
	"win.acct.smartcard_removal_locks":               {"true", "false"},
	"win.acct.inactivity_timeout_secs":               {"600", "1800"},
	"win.acct.autoadminlogon_disabled":               {"true", "false"},
	"win.acct.shutdown_without_logon_disabled":       {"true", "false"},
	"win.acct.laps_password_length":                  {"16", "8"},
	"win.auth.kerberos_armor_enabled":                {"true", "false"},
	"win.auth.pku2u_disabled":                        {"true", "false"},
	"win.auth.netlogon_sign_or_seal":                 {"true", "false"},
	"win.auth.netlogon_seal_channel":                 {"true", "false"},
	"win.auth.netlogon_strong_session_key":           {"true", "false"},
	"win.auth.netlogon_machine_pwd_change_enabled":   {"true", "false"},
	"win.auth.netlogon_max_pwd_age_days":             {"30", "90"},
	"win.auth.null_session_fallback_disabled":        {"true", "false"},
	"win.auth.loopback_check_enabled":                {"true", "false"},
	"win.auth.ntlm_audit_incoming":                   {"2", "0"},
	"win.auth.ntlm_audit_domain":                     {"7", "0"},
	"win.auth.cred_delegation_default_disabled":      {"true", "false"},
	"win.auth.cred_delegation_ntlm_disabled":         {"true", "false"},
	"win.auth.local_account_token_filter_disabled":   {"true", "false"},
	"win.fw.ipv4_source_routing_disabled":            {"true", "false"},
	"win.fw.icmp_redirect_disabled":                  {"true", "false"},
	"win.fw.irdp_disabled":                           {"true", "false"},
	"win.fw.tcp_keepalive_ms":                        {"300000", "900000"},
	"win.fw.no_name_release_on_demand":               {"true", "false"},
	"win.fw.tcp_max_data_retransmissions":            {"3", "10"},
	"win.fw.syn_attack_protect":                      {"true", "false"},
	"win.fw.dead_gw_detect_disabled":                 {"true", "false"},
	"win.fw.ip_forwarding_disabled":                  {"true", "false"},
	"win.fw.ipv6_source_routing_disabled":            {"true", "false"},
	"win.fw.domain_unicast_multicast_disabled":       {"true", "false"},
	"win.fw.private_unicast_multicast_disabled":      {"true", "false"},
	"win.fw.public_unicast_multicast_disabled":       {"true", "false"},
	"win.fw.domain_log_dropped":                      {"true", "false"},
	"win.fw.private_log_dropped":                     {"true", "false"},
	"win.fw.public_log_dropped":                      {"true", "false"},
	"win.fw.public_local_merge_disabled":             {"true", "false"},
	"win.fw.wpad_disabled":                           {"true", "false"},
	"win.rem.rdp_clipboard_disabled":                 {"true", "false"},
	"win.rem.rdp_com_redir_disabled":                 {"true", "false"},
	"win.rem.rdp_lpt_redir_disabled":                 {"true", "false"},
	"win.rem.rdp_pnp_redir_disabled":                 {"true", "false"},
	"win.rem.rdp_printer_redir_disabled":             {"true", "false"},
	"win.rem.rdp_password_saving_disabled":           {"true", "false"},
	"win.rem.rdp_secure_rpc_required":                {"true", "false"},
	"win.rem.rdp_delete_temp_on_exit":                {"true", "false"},
	"win.rem.rdp_per_session_temp_dir":               {"true", "false"},
	"win.rem.rdp_disconnect_limit_set":               {"true", "false"},
	"win.rem.winrm_client_digest_disabled":           {"true", "false"},
	"win.rem.winrm_client_basic_disabled":            {"true", "false"},
	"win.rem.winrm_client_unencrypted_disabled":      {"true", "false"},
	"win.rem.remote_assistance_unsolicited_disabled": {"true", "false"},
	"win.smb.unc_hardened_sysvol":                    {"true", "false"},
	"win.smb.unc_hardened_netlogon":                  {"true", "false"},
	"win.smb.server_autodisconnect_min":              {"15", "60"},
	"win.smb.autoshare_wks_disabled":                 {"true", "false"},
	"win.smb.null_session_pipes_empty":               {"true", "false"},
	"win.smb.null_session_shares_empty":              {"true", "false"},
	"win.smb.client_plaintext_disabled":              {"true", "false"},
	"win.smb.print_restrict_driver_admin":            {"true", "false"},
	"win.smb.print_no_silent_install":                {"true", "false"},
	"win.smb.print_no_silent_update":                 {"true", "false"},
	"win.exec.wsh_disabled":                          {"true", "false"},
	"win.exec.store_app_smartscreen":                 {"true", "false"},
	"win.exec.applocker_dll_enforced":                {"true", "false"},
	"win.exec.applocker_script_enforced":             {"true", "false"},
	"win.exec.applocker_msi_enforced":                {"true", "false"},
	"win.exec.applocker_appx_enforced":               {"true", "false"},
	"win.exec.sehop_enabled":                         {"true", "false"},
	"win.exec.rpc_restrict_unauth_clients":           {"true", "false"},
	"win.stor.bitlocker_os_adv_startup":              {"true", "false"},
	"win.stor.bitlocker_os_require_tpm":              {"true", "false"},
	"win.stor.bitlocker_os_xts_aes256":               {"true", "false"},
	"win.stor.bitlocker_fdv_xts_aes256":              {"true", "false"},
	"win.stor.bitlocker_rdv_xts_aes256":              {"true", "false"},
	"win.stor.bitlocker_fdv_deny_write":              {"true", "false"},
	"win.stor.bitlocker_rdv_deny_write":              {"true", "false"},
	"win.stor.bitlocker_os_require_ad_backup":        {"true", "false"},
	"win.stor.removable_deny_execute":                {"true", "false"},
	"win.stor.no_autoplay_nonvolume":                 {"true", "false"},
	"win.tls.null_cipher_disabled":                   {"true", "false"},
	"win.tls.des_cipher_disabled":                    {"true", "false"},
	"win.tls.rc2_cipher_disabled":                    {"true", "false"},
	"win.tls.rc4_cipher_disabled":                    {"true", "false"},
	"win.tls.sha1_hash_disabled":                     {"true", "false"},
	"win.tls.fips_policy_enabled":                    {"true", "false"},
	"win.aud.security_log_no_drop_retention":         {"true", "false"},
	"win.aud.system_log_no_drop_retention":           {"true", "false"},
	"win.aud.app_log_no_drop_retention":              {"true", "false"},
	"win.aud.crash_on_audit_fail_controlled":         {"true", "false"},
	"win.aud.ps_transcription_headers":               {"true", "false"},
	"win.aud.ps_scriptblock_invocation":              {"true", "false"},
	"win.aud.defender_operational_log_enabled":       {"true", "false"},
	"win.aud.sysmon_running":                         {"true", "false"},
	"win.pol.wu_auto_update_enabled":                 {"true", "false"},
	"win.pol.wu_au_options":                          {"4", "2"},
	"win.pol.wu_auto_reboot_allowed":                 {"true", "false"},
	"win.pol.cortana_disabled":                       {"true", "false"},
	"win.pol.consumer_features_disabled":             {"true", "false"},
	"win.pol.lockscreen_camera_disabled":             {"true", "false"},
	"win.pol.lockscreen_slideshow_disabled":          {"true", "false"},
	"win.pol.soft_landing_disabled":                  {"true", "false"},
	"win.pol.advertising_id_disabled":                {"true", "false"},
	"win.pol.microsoft_accounts_blocked":             {"true", "false"},
}

func makeWinEvalCtx(obs map[string]domain.Observation) *EvalContext {
	snap := &domain.Snapshot{
		Schema:    domain.SchemaVersion,
		ScanID:    "win-test-scan",
		Completed: time.Date(2026, 12, 19, 17, 0, 0, 0, time.UTC),
		Host: domain.Host{
			ID:           "win-host-01",
			OS:           "windows",
			Architecture: "amd64",
		},
		Platform: &domain.PlatformInfo{Environment: "native"},
	}
	return &EvalContext{
		Snapshot: snap,
		Obs:      obs,
		Baseline: "windows-enterprise",
	}
}

func buildWinObsMap(includePresence bool, state domain.State, useInsecure bool, errorCode string) map[string]domain.Observation {
	obs := make(map[string]domain.Observation, len(winPresenceKeys)+len(winControlFixtures))
	if includePresence {
		for k, v := range winPresenceKeys {
			obs[k] = domain.Observation{
				ID:     "obs-" + k,
				Key:    k,
				Value:  v,
				State:  domain.Observed,
				Source: "windows-collector",
			}
		}
	}
	for k, pair := range winControlFixtures {
		val := pair[0]
		if useInsecure {
			val = pair[1]
		}
		obs[k] = domain.Observation{
			ID:        "obs-" + k,
			Key:       k,
			Value:     val,
			State:     state,
			Source:    "windows-collector",
			ErrorCode: errorCode,
		}
	}
	return obs
}

func TestWindowsCatalogIntegrityAndMetadata(t *testing.T) {
	specs := WindowsCatalog()
	if len(specs) != 1058 {
		t.Fatalf("expected 1058 Windows controls (380 legacy + 678 v4), got %d", len(specs))
	}
	specs = specs[:380]
	if len(winControlFixtures) != 380 {
		t.Fatalf("expected exactly 380 fixture entries, got %d", len(winControlFixtures))
	}

	expectedDomains := map[string]int{
		"win-platform":    16,
		"win-accounts":    34,
		"win-auth":        32,
		"win-defender":    36,
		"win-firewall":    34,
		"win-remote":      30,
		"win-smb":         20,
		"win-services":    10,
		"win-persist":     12,
		"win-filesystem":  10,
		"win-exec":        18,
		"win-storage":     20,
		"win-crypto":      16,
		"win-audit":       24,
		"win-policy":      19,
		"win-software":    11,
		"win-workloads":   14,
		"win-workstation": 10,
		"win-virt":        8,
		"win-integrity":   6,
	}

	validSeverities := map[string]bool{
		"critical": true, "high": true, "medium": true, "low": true,
	}
	validBaselines := map[string]bool{
		"windows-workstation":       true,
		"windows-developer":         true,
		"windows-enterprise":        true,
		"windows-server":            true,
		"windows-server-core":       true,
		"windows-domain-controller": true,
		"windows-high-security":     true,
		"windows-cloud-server":      true,
		"windows-vm":                true,
		"windows-container-host":    true,
		"general":                   true,
		"workstation":               true,
		"server":                    true,
		"hardened":                  true,
	}

	seenIDs := make(map[string]bool, len(specs))
	domainCounts := make(map[string]int, len(expectedDomains))
	baselineHits := make(map[string]int, len(validBaselines))

	for _, s := range specs {
		if !strings.HasPrefix(s.ID, "LASA-WIN-") {
			t.Errorf("control %q does not use LASA-WIN- prefix", s.ID)
		}
		if seenIDs[s.ID] {
			t.Fatalf("duplicate Windows control ID: %s", s.ID)
		}
		seenIDs[s.ID] = true

		if s.Version != "1" {
			t.Errorf("%s: expected Version=1, got %q", s.ID, s.Version)
		}
		if s.Title == "" || s.Domain == "" || s.Expected == "" || s.Explanation == "" ||
			s.Impact == "" || s.Remediation == "" || s.Verification == "" {
			t.Errorf("%s: missing mandatory descriptive metadata", s.ID)
		}
		if len(s.References) == 0 {
			t.Errorf("%s: missing authoritative References", s.ID)
		}
		if len(s.Limitations) == 0 {
			t.Errorf("%s: missing Limitations", s.ID)
		}
		if !validSeverities[s.Severity] {
			t.Errorf("%s: invalid severity %q", s.ID, s.Severity)
		}
		if len(s.SupportedOS) != 1 || s.SupportedOS[0] != "windows" {
			t.Errorf("%s: expected SupportedOS=[windows], got %v", s.ID, s.SupportedOS)
		}
		if len(s.MandatoryIn) == 0 {
			t.Errorf("%s: missing MandatoryIn baselines", s.ID)
		}
		for _, b := range s.MandatoryIn {
			if !validBaselines[b] {
				t.Errorf("%s: unrecognized baseline %q", s.ID, b)
			}
			baselineHits[b]++
		}
		if s.Applicable == nil || s.Evaluate == nil {
			t.Errorf("%s: Applicable and Evaluate must be non-nil", s.ID)
		}

		// Ensure no proprietary CIS benchmark claims appear in metadata.
		combined := strings.ToLower(s.Title + " " + s.Explanation + " " + s.Remediation + " " + strings.Join(s.References, " "))
		if strings.Contains(combined, "cis benchmark") || strings.Contains(combined, "cis certified") {
			t.Errorf("%s: must not copy CIS benchmark prose or claim CIS certification", s.ID)
		}

		// Verify OS applicability contract.
		if ok, _ := s.AppliesToOS("windows"); !ok {
			t.Errorf("%s: must apply to windows", s.ID)
		}
		if ok, _ := s.AppliesToOS("linux"); ok {
			t.Errorf("%s: must NOT apply to linux", s.ID)
		}
		if ok, _ := s.AppliesToOS("darwin"); ok {
			t.Errorf("%s: must NOT apply to darwin", s.ID)
		}

		domainCounts[s.Domain]++
	}

	if len(domainCounts) != len(expectedDomains) {
		t.Fatalf("expected %d Windows domains, got %d (%v)", len(expectedDomains), len(domainCounts), domainCounts)
	}
	for dom, want := range expectedDomains {
		if got := domainCounts[dom]; got != want {
			t.Errorf("domain %s: expected %d controls, got %d", dom, want, got)
		}
	}
	for b := range validBaselines {
		if baselineHits[b] == 0 {
			t.Errorf("baseline %q has 0 mandatory Windows controls", b)
		}
	}
}

func TestWindowsCatalogEvaluationMatrix(t *testing.T) {
	specs := WindowsCatalog()[:380]

	t.Run("empty_snapshot_zero_false_pass", func(t *testing.T) {
		ctx := makeWinEvalCtx(map[string]domain.Observation{})
		unknownCount := 0
		naCount := 0
		for _, s := range specs {
			app, _ := s.Applicable(ctx)
			if !app {
				naCount++
				continue
			}
			out := s.Evaluate(ctx)
			if out.Status == domain.ControlPass {
				t.Fatalf("%s: FALSE PASS on empty snapshot! outcome=%+v", s.ID, out)
			}
			if out.Status != domain.ControlUnknown {
				t.Errorf("%s: expected ControlUnknown on empty snapshot, got %s", s.ID, out.Status)
			}
			unknownCount++
		}
		if unknownCount != len(specs) || naCount != 0 {
			t.Errorf("expected all controls unknown (%d/%d) and zero unverified N/A (%d) on empty snapshot", unknownCount, len(specs), naCount)
		}
	})

	t.Run("all_secure_snapshot_all_252_pass", func(t *testing.T) {
		ctx := makeWinEvalCtx(buildWinObsMap(true, domain.Observed, false, ""))
		for _, s := range specs {
			app, reason := s.Applicable(ctx)
			if !app {
				t.Fatalf("%s: expected applicable with all features enabled, got N/A: %s", s.ID, reason)
			}
			out := s.Evaluate(ctx)
			if out.Status != domain.ControlPass {
				t.Errorf("%s: expected PASS on secure snapshot, got %s (actual=%q reason=%q)", s.ID, out.Status, out.Actual, out.Reason)
			}
			if len(out.Evidence) == 0 || out.Confidence != "high" {
				t.Errorf("%s: expected high confidence and non-empty Evidence on PASS, got %+v", s.ID, out)
			}
		}
	})

	t.Run("all_insecure_snapshot_all_252_fail", func(t *testing.T) {
		ctx := makeWinEvalCtx(buildWinObsMap(true, domain.Observed, true, ""))
		for _, s := range specs {
			app, reason := s.Applicable(ctx)
			if !app {
				t.Fatalf("%s: expected applicable with all features enabled, got N/A: %s", s.ID, reason)
			}
			out := s.Evaluate(ctx)
			if out.Status != domain.ControlFail {
				t.Errorf("%s: expected FAIL on insecure snapshot, got %s (actual=%q reason=%q)", s.ID, out.Status, out.Actual, out.Reason)
			}
		}
	})

	t.Run("unknown_observation_never_passes", func(t *testing.T) {
		ctx := makeWinEvalCtx(buildWinObsMap(true, domain.Unknown, false, ""))
		for _, s := range specs {
			out := s.Evaluate(ctx)
			if out.Status != domain.ControlUnknown {
				t.Errorf("%s: expected ControlUnknown for Unknown observation, got %s", s.ID, out.Status)
			}
		}
	})

	t.Run("permission_denied_observation_never_passes", func(t *testing.T) {
		ctx := makeWinEvalCtx(buildWinObsMap(true, domain.NotObserved, false, "PERMISSION_DENIED"))
		for _, s := range specs {
			out := s.Evaluate(ctx)
			if out.Status != domain.ControlUnknown || out.Actual != "permission denied" {
				t.Errorf("%s: expected ControlUnknown (permission denied), got status=%s actual=%q", s.ID, out.Status, out.Actual)
			}
		}
	})

	t.Run("error_observation_produces_error", func(t *testing.T) {
		ctx := makeWinEvalCtx(buildWinObsMap(true, domain.NotObserved, false, "ERROR"))
		for _, s := range specs {
			out := s.Evaluate(ctx)
			if out.Status != domain.ControlError {
				t.Errorf("%s: expected ControlError for ERROR observation, got %s", s.ID, out.Status)
			}
		}
	})

	t.Run("not_applicable_observation_produces_not_applicable", func(t *testing.T) {
		ctx := makeWinEvalCtx(buildWinObsMap(true, domain.NotApplicable, false, ""))
		for _, s := range specs {
			out := s.Evaluate(ctx)
			if out.Status != domain.ControlNotApplicable {
				t.Errorf("%s: expected ControlNotApplicable, got %s", s.ID, out.Status)
			}
		}
	})

	t.Run("empty_observed_value_never_passes", func(t *testing.T) {
		obs := buildWinObsMap(true, domain.Observed, false, "")
		for k := range winControlFixtures {
			o := obs[k]
			o.Value = "   "
			obs[k] = o
		}
		ctx := makeWinEvalCtx(obs)
		for _, s := range specs {
			out := s.Evaluate(ctx)
			if out.Status != domain.ControlUnknown {
				t.Errorf("%s: empty Observed value must yield ControlUnknown (never PASS), got %s", s.ID, out.Status)
			}
		}
	})

	t.Run("features_absent_returns_not_applicable", func(t *testing.T) {
		obs := make(map[string]domain.Observation, len(winPresenceKeys))
		for k := range winPresenceKeys {
			obs[k] = domain.Observation{
				ID:     "obs-" + k,
				Key:    k,
				Value:  "false",
				State:  domain.Observed,
				Source: "windows-collector",
			}
		}
		ctx := makeWinEvalCtx(obs)
		naCount := 0
		for _, s := range specs {
			app, reason := s.Applicable(ctx)
			if !app {
				if reason == "" {
					t.Errorf("%s: N/A applicability must provide non-empty reason", s.ID)
				}
				naCount++
			}
		}
		if naCount < 25 {
			t.Errorf("expected at least 25 feature-gated controls to be N/A when features absent, got %d", naCount)
		}
	})
}

func TestDisabledZeroBoundsDoNotPassWindowsMaximumControls(t *testing.T) {
	byID := map[string]ControlSpec{}
	for _, spec := range CatalogForOS("windows") {
		byID[spec.ID] = spec
	}
	cases := []struct {
		id, key, passLow, passHigh, over string
	}{
		{"LASA-WIN-ACCT-031", "win.acct.inactivity_timeout_secs", "1", "900", "901"},
		{"LASA-WIN-AUTH-025", "win.auth.netlogon_max_pwd_age_days", "1", "30", "31"},
		{"LASA-WIN-V4-POL-0712", "win4.pol.software_policies_microsoft_windows_netlogon_parameters_maximumpasswordage", "1", "30", "31"},
		{"LASA-WIN-V4-AUTH-0138", "win4.auth.software_microsoft_windows_currentversion_policies_system_inactivitytimeoutsecs", "1", "900", "901"},
		{"LASA-WIN-V4-REM-0241", "win4.rem.software_policies_microsoft_windows_nt_terminal_services_maxidletime", "1", "900000", "900001"},
		{"LASA-WIN-V4-REM-0242", "win4.rem.software_policies_microsoft_windows_nt_terminal_services_maxdisconnectiontime", "1", "60000", "60001"},
	}
	for _, tc := range cases {
		spec, ok := byID[tc.id]
		if !ok {
			t.Fatalf("%s is missing from the Windows catalog", tc.id)
		}
		eval := func(value string) evalOutcome {
			return spec.Evaluate(&EvalContext{Obs: map[string]domain.Observation{
				tc.key: {ID: tc.key, Key: tc.key, Value: value, State: domain.Observed},
			}})
		}
		if out := eval("0"); out.Status != domain.ControlFail {
			t.Errorf("%s value 0 disables the bound and must not pass: %s %s", tc.id, out.Status, out.Reason)
		}
		for _, value := range []string{tc.passLow, tc.passHigh} {
			if out := eval(value); out.Status != domain.ControlPass {
				t.Errorf("%s value %s must pass, got %s %s", tc.id, value, out.Status, out.Reason)
			}
		}
		if out := eval(tc.over); out.Status != domain.ControlFail {
			t.Errorf("%s value %s must fail, got %s %s", tc.id, tc.over, out.Status, out.Reason)
		}
	}
}

func TestWindowsCatalogEvaluatorHelpersEdgeCases(t *testing.T) {
	obsOf := func(key, val string) *EvalContext {
		return makeWinEvalCtx(map[string]domain.Observation{
			key: {ID: "ev-1", Key: key, Value: val, State: domain.Observed, Source: "unit-test"},
		})
	}

	// winEvalBool: true, false, and malformed non-boolean (must return UNKNOWN/PARSE_ERROR, never PASS or FAIL)
	if out := winEvalBool("k", true)(obsOf("k", "enabled")); out.Status != domain.ControlPass {
		t.Fatalf("expected enabled -> PASS, got %+v", out)
	}
	if out := winEvalBool("k", false)(obsOf("k", "disabled")); out.Status != domain.ControlPass {
		t.Fatalf("expected disabled -> PASS for want=false, got %+v", out)
	}
	if out := winEvalBool("k", false)(obsOf("k", "garbage")); out.Status != domain.ControlUnknown || out.ReasonCode != domain.ReasonParseError {
		t.Fatalf("expected garbage boolean -> UNKNOWN/PARSE_ERROR even for want=false, got %+v", out)
	}

	// winEvalZero: non-integer and negative values must return UNKNOWN/PARSE_ERROR; positive must FAIL
	for _, bad := range []string{"abc", "-1"} {
		if out := winEvalZero("k")(obsOf("k", bad)); out.Status != domain.ControlUnknown || out.ReasonCode != domain.ReasonParseError {
			t.Fatalf("winEvalZero(%q): expected UNKNOWN/PARSE_ERROR, got %+v", bad, out)
		}
	}
	if out := winEvalZero("k")(obsOf("k", "2")); out.Status != domain.ControlFail {
		t.Fatalf("winEvalZero(2): expected FAIL, got %+v", out)
	}

	// winEvalMinInt, winEvalMaxInt, winEvalRangeInt: non-integers return UNKNOWN/PARSE_ERROR; negative maxInt fails
	if out := winEvalMinInt("k", 10)(obsOf("k", "notanint")); out.Status != domain.ControlUnknown || out.ReasonCode != domain.ReasonParseError {
		t.Fatalf("winEvalMinInt non-int expected UNKNOWN/PARSE_ERROR, got %+v", out)
	}
	if out := winEvalMaxInt("k", 10)(obsOf("k", "notanint")); out.Status != domain.ControlUnknown || out.ReasonCode != domain.ReasonParseError {
		t.Fatalf("winEvalMaxInt non-int expected UNKNOWN/PARSE_ERROR, got %+v", out)
	}
	if out := winEvalMaxInt("k", 10)(obsOf("k", "-1")); out.Status != domain.ControlFail {
		t.Fatalf("winEvalMaxInt negative expected FAIL, got %+v", out)
	}
	if out := winEvalRangeInt("k", 1, 10)(obsOf("k", "notanint")); out.Status != domain.ControlUnknown || out.ReasonCode != domain.ReasonParseError {
		t.Fatalf("winEvalRangeInt non-int expected UNKNOWN/PARSE_ERROR, got %+v", out)
	}

	// winEvalEq, winEvalOneOf, winEvalNotEq, winEvalNoMatch
	if out := winEvalEq("k", "block")(obsOf("k", "BLOCK")); out.Status != domain.ControlPass {
		t.Fatalf("winEvalEq case-insensitive expected PASS, got %+v", out)
	}
	if out := winEvalOneOf("k", "1", "2")(obsOf("k", "3")); out.Status != domain.ControlFail {
		t.Fatalf("winEvalOneOf mismatch expected FAIL, got %+v", out)
	}
	if out := winEvalNotEq("k", "Administrator")(obsOf("k", "administrator")); out.Status != domain.ControlFail {
		t.Fatalf("winEvalNotEq case-insensitive forbidden expected FAIL, got %+v", out)
	}
	if out := winEvalNoMatch("k", "*")(obsOf("k", "host1,*")); out.Status != domain.ControlFail {
		t.Fatalf("winEvalNoMatch wildcard expected FAIL, got %+v", out)
	}

	// winAppIfObserved edge cases: missing presence must surface UNKNOWN (not N/A).
	pred := winAppIfObserved("win.pol.domain_name", "AD domain")
	missingCtx := makeWinEvalCtx(map[string]domain.Observation{})
	if _, _ = pred(missingCtx); missingCtx.appUnknown == nil || missingCtx.appUnknown.Status != domain.ControlUnknown {
		t.Fatalf("winAppIfObserved should record appUnknown when missing, got %+v", missingCtx.appUnknown)
	}
	if ok, _ := pred(obsOf("win.pol.domain_name", "none")); ok {
		t.Fatalf("winAppIfObserved should be false for 'none'")
	}
	if ok, _ := pred(obsOf("win.pol.domain_name", "corp.example.local")); !ok {
		t.Fatalf("winAppIfObserved should be true for observed non-empty domain name")
	}

	// Verify baseline scoring helper works cleanly with Windows controls.
	ctx := makeWinEvalCtx(buildWinObsMap(true, domain.Observed, false, ""))
	specs := WindowsCatalog()[:380]
	results := make([]domain.ControlResult, 0, len(specs))
	for _, s := range specs {
		out := s.Evaluate(ctx)
		results = append(results, domain.ControlResult{
			ID:        s.ID,
			Domain:    s.Domain,
			Status:    out.Status,
			Mandatory: s.IsMandatory("windows-enterprise"),
		})
	}
	ba := ComputeAssessment("windows-enterprise", false, results)
	if ba.Verdict != domain.VerdictPass || ba.Passed != 380 {
		t.Fatalf("expected VerdictPass with 380 passed controls, got verdict=%s passed=%d reason=%s",
			ba.Verdict, ba.Passed, fmt.Sprint(ba.VerdictReason))
	}
}
