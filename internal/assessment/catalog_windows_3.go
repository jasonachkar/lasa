package assessment

type winCompactSpec struct {
	id, domain, sev, title, key, kind, want string
	minVal, maxVal                          int
	mandatory                               []string
	remediation, ref                        string
}

func buildWindowsCompact(items []winCompactSpec) []ControlSpec {
	out := make([]ControlSpec, 0, len(items))
	for _, it := range items {
		var eval func(*EvalContext) evalOutcome
		expected := it.key
		switch it.kind {
		case "bool":
			eval = winEvalBool(it.key, true)
			expected = it.key + " = true"
		case "asr":
			eval = winEvalEq(it.key, "block")
			expected = it.key + " = block"
		case "min":
			eval = winEvalMinInt(it.key, it.minVal)
			expected = it.key + " >= " + it.want
		case "max":
			eval = winEvalMaxInt(it.key, it.maxVal)
			expected = it.key + " <= " + it.want
		case "range":
			eval = winEvalRangeInt(it.key, it.minVal, it.maxVal)
			expected = it.key + " = " + it.want
		}
		out = append(out, ControlSpec{
			ID:           it.id,
			Version:      "1",
			Domain:       it.domain,
			Severity:     it.sev,
			Title:        it.title,
			SupportedOS:  winSupportedOS,
			Expected:     expected,
			Explanation:  "Evaluates observed Windows registry or service evidence for " + it.key + ".",
			Impact:       "Missing " + it.domain + " hardening expands local privilege escalation or lateral movement surface.",
			Remediation:  it.remediation,
			Verification: "Verify " + it.key + " satisfies " + expected + ".",
			References:   []string{it.ref},
			Limitations:  []string{"Evaluated from read-only HKLM registry and SCM metadata within the current token's ACL visibility; missing or access-denied evidence yields UNKNOWN."},
			MandatoryIn:  it.mandatory,
			Applicable:   winAppAlways,
			Evaluate:     eval,
		})
	}
	return out
}

// windowsCatalogPart3 adds 128 genuinely distinct, evidence-backed Windows
// security controls (bringing Windows from 252 to 380 controls) backed by
// ExtendedHardeningCollector with zero subprocess execution.
func windowsCatalogPart3() []ControlSpec {
	const (
		refASR = "https://learn.microsoft.com/en-us/defender-endpoint/attack-surface-reduction-rules-reference"
		refSec = "https://learn.microsoft.com/en-us/windows/security/threat-protection/security-policy-settings/security-policy-settings"
		refNet = "https://learn.microsoft.com/en-us/windows/security/operating-system-security/network-security/windows-firewall/"
		refRDP = "https://learn.microsoft.com/en-us/windows-server/remote/remote-desktop-services/rds-security"
		refSMB = "https://learn.microsoft.com/en-us/windows-server/storage/file-server/smb-security"
		refBL  = "https://learn.microsoft.com/en-us/windows/security/operating-system-security/data-protection/bitlocker/"
		refTLS = "https://learn.microsoft.com/en-us/windows-server/security/tls/tls-registry-settings"
	)
	return buildWindowsCompact([]winCompactSpec{
		// --- Defender ASR & Deep Scanning (18: LASA-WIN-DEF-019..036) ---
		{"LASA-WIN-DEF-019", "win-defender", "high", "Defender ASR blocks Adobe Reader from creating child processes", "win.def.asr_adobe_child_process", "asr", "block", 0, 0, winWorkstationBaselines, "Set Defender ASR rule 7674BA52-37EB-4A4F-A9A1-F0F9A1619A2C to Block (1).", refASR},
		{"LASA-WIN-DEF-020", "win-defender", "high", "Defender ASR blocks Office applications from creating executable content", "win.def.asr_office_exec_content", "asr", "block", 0, 0, winWorkstationBaselines, "Set Defender ASR rule 3B576869-A4EC-4529-8536-B80A7769E899 to Block (1).", refASR},
		{"LASA-WIN-DEF-021", "win-defender", "high", "Defender ASR blocks Office applications from injecting code into other processes", "win.def.asr_office_code_injection", "asr", "block", 0, 0, winWorkstationBaselines, "Set Defender ASR rule 75668C1F-73B5-4CF0-BB93-3ECF5CB7CC84 to Block (1).", refASR},
		{"LASA-WIN-DEF-022", "win-defender", "high", "Defender ASR blocks JavaScript or VBScript from launching downloaded executables", "win.def.asr_js_vbs_download_exec", "asr", "block", 0, 0, winAllBaselines, "Set Defender ASR rule D3E037E1-3EB8-44C8-A917-57927947596D to Block (1).", refASR},
		{"LASA-WIN-DEF-023", "win-defender", "high", "Defender ASR blocks Office communication apps from creating child processes", "win.def.asr_office_comms_child", "asr", "block", 0, 0, winWorkstationBaselines, "Set Defender ASR rule 26190899-1602-49E8-8B27-EB1D0A1CE869 to Block (1).", refASR},
		{"LASA-WIN-DEF-024", "win-defender", "high", "Defender ASR blocks persistence through WMI event subscriptions", "win.def.asr_wmi_persistence", "asr", "block", 0, 0, winEnterpriseServerBaselines, "Set Defender ASR rule E6DB77E5-3DF2-4CF1-B95A-636979351E5B to Block (1).", refASR},
		{"LASA-WIN-DEF-025", "win-defender", "high", "Defender ASR blocks untrusted and unsigned processes running from USB", "win.def.asr_usb_untrusted_exec", "asr", "block", 0, 0, winWorkstationBaselines, "Set Defender ASR rule B2B3F03D-6A65-4F7B-A9C7-1C7EF74A9BA4 to Block (1).", refASR},
		{"LASA-WIN-DEF-026", "win-defender", "medium", "Defender ASR enforces prevalence, age, or trusted-list criteria for executables", "win.def.asr_prevalence_age_trust", "asr", "block", 0, 0, winHighSecBaselines, "Set Defender ASR rule 01443614-CD74-433A-B99E-2ECDC07BFC25 to Block (1).", refASR},
		{"LASA-WIN-DEF-027", "win-defender", "high", "Defender ASR blocks webshell creation on servers", "win.def.asr_webshell_servers", "asr", "block", 0, 0, winServerBaselines, "Set Defender ASR rule A8F5898E-1DC8-49A9-9878-85004B8A61E6 to Block (1).", refASR},
		{"LASA-WIN-DEF-028", "win-defender", "medium", "Defender Cloud Block Level is set to High or higher (>= 2)", "win.def.cloud_block_level", "min", "2", 2, 0, winEnterpriseServerBaselines, "Set MpCloudBlockLevel >= 2 via Defender GPO or Intune.", refASR},
		{"LASA-WIN-DEF-029", "win-defender", "low", "Defender Cloud Extended Timeout is configured (>= 50s)", "win.def.cloud_extended_timeout", "min", "50", 50, 0, winHighSecBaselines, "Set MpBafsExtendedTimeout = 50 in Defender MpEngine policy.", refASR},
		{"LASA-WIN-DEF-030", "win-defender", "low", "Defender automatic sample submission consent is configured (>= 1)", "win.def.submit_samples_consent", "min", "1", 1, 0, winEnterpriseServerBaselines, "Set SubmitSamplesConsent = 1 or 3 in Defender Spynet policy.", refASR},
		{"LASA-WIN-DEF-031", "win-defender", "medium", "Defender scans removable drives during full scans", "win.def.scan_removable_drives", "bool", "true", 0, 0, winWorkstationBaselines, "Set DisableRemovableDriveScanning = 0 in Defender Scan policy.", refASR},
		{"LASA-WIN-DEF-032", "win-defender", "medium", "Defender email scanning is enabled", "win.def.scan_email", "bool", "true", 0, 0, winWorkstationBaselines, "Set DisableEmailScanning = 0 in Defender Scan policy.", refASR},
		{"LASA-WIN-DEF-033", "win-defender", "medium", "Defender archive file scanning is enabled", "win.def.scan_archive_files", "bool", "true", 0, 0, winAllBaselines, "Set DisableArchiveScanning = 0 in Defender Scan policy.", refASR},
		{"LASA-WIN-DEF-034", "win-defender", "high", "Defender script scanning (AMSI) is enabled", "win.def.scan_scripts", "bool", "true", 0, 0, winAllBaselines, "Set DisableScriptScanning = 0 in Defender Real-Time Protection policy.", refASR},
		{"LASA-WIN-DEF-035", "win-defender", "medium", "Defender network file scanning is enabled", "win.def.scan_network_files", "bool", "true", 0, 0, winHighSecBaselines, "Set DisableScanningNetworkFiles = 0 in Defender Scan policy.", refASR},
		{"LASA-WIN-DEF-036", "win-defender", "high", "Defender on-access file protection is enabled", "win.def.on_access_protection", "bool", "true", 0, 0, winAllBaselines, "Set DisableOnAccessProtection = 0 in Defender Real-Time Protection policy.", refASR},

		// --- Accounts, UAC & Interactive Logon (12: LASA-WIN-ACCT-023..034) ---
		{"LASA-WIN-ACCT-023", "win-accounts", "high", "UAC automatically denies elevation requests for standard users", "win.acct.uac_consent_prompt_user_deny", "bool", "true", 0, 0, winEnterpriseServerBaselines, "Set ConsentPromptBehaviorUser = 0 in Policies\\System.", refSec},
		{"LASA-WIN-ACCT-024", "win-accounts", "medium", "UAC detects application installations and prompts for elevation", "win.acct.uac_installer_detection", "bool", "true", 0, 0, winAllBaselines, "Set EnableInstallerDetection = 1 in Policies\\System.", refSec},
		{"LASA-WIN-ACCT-025", "win-accounts", "high", "UAC elevates UIAccess applications only from secure locations", "win.acct.uac_secure_uia_paths", "bool", "true", 0, 0, winAllBaselines, "Set EnableSecureUIAPaths = 1 in Policies\\System.", refSec},
		{"LASA-WIN-ACCT-026", "win-accounts", "medium", "UAC virtualizes file and registry write failures to per-user locations", "win.acct.uac_virtualization", "bool", "true", 0, 0, winAllBaselines, "Set EnableVirtualization = 1 in Policies\\System.", refSec},
		{"LASA-WIN-ACCT-027", "win-accounts", "medium", "UAC prohibits UIAccess apps from elevating without using the secure desktop", "win.acct.uac_uia_desktop_toggle_off", "bool", "true", 0, 0, winEnterpriseServerBaselines, "Set EnableUIADesktopToggle = 0 in Policies\\System.", refSec},
		{"LASA-WIN-ACCT-028", "win-accounts", "low", "Interactive logon legal notice title (LegalNoticeCaption) is configured", "win.acct.legal_notice_caption_set", "bool", "true", 0, 0, winEnterpriseServerBaselines, "Configure LegalNoticeCaption via GPO.", refSec},
		{"LASA-WIN-ACCT-029", "win-accounts", "low", "Interactive logon legal notice text (LegalNoticeText) is configured", "win.acct.legal_notice_text_set", "bool", "true", 0, 0, winEnterpriseServerBaselines, "Configure LegalNoticeText via GPO.", refSec},
		{"LASA-WIN-ACCT-030", "win-accounts", "medium", "Smart card removal locks or logs off the interactive session", "win.acct.smartcard_removal_locks", "bool", "true", 0, 0, winHighSecBaselines, "Set Winlogon\\ScRemoveOption = '1' (Lock Workstation) or higher.", refSec},
		{"LASA-WIN-ACCT-031", "win-accounts", "medium", "Machine inactivity limit locks session within 1 to 900 seconds", "win.acct.inactivity_timeout_secs", "range", "1..900", 1, 900, winEnterpriseServerBaselines, "Set InactivityTimeoutSecs from 1 to 900 in Policies\\System. A value of 0 disables the inactivity lock.", refSec},
		{"LASA-WIN-ACCT-032", "win-accounts", "critical", "Windows AutoAdminLogon automatic credentialed login is disabled", "win.acct.autoadminlogon_disabled", "bool", "true", 0, 0, winAllBaselines, "Set Winlogon\\AutoAdminLogon = '0' and remove DefaultPassword.", refSec},
		{"LASA-WIN-ACCT-033", "win-accounts", "low", "Shutting down the system without logging on is disabled on servers", "win.acct.shutdown_without_logon_disabled", "bool", "true", 0, 0, winServerBaselines, "Set ShutdownWithoutLogon = 0 in Policies\\System.", refSec},
		{"LASA-WIN-ACCT-034", "win-accounts", "medium", "Windows LAPS enforces generated password length >= 14 characters", "win.acct.laps_password_length", "min", "14", 14, 0, winEnterpriseServerBaselines, "Set LAPS PasswordLength >= 14 via GPO or Intune.", refSec},

		// --- Kerberos, Netlogon, NTLM Audit & Cred Delegation (14: LASA-WIN-AUTH-019..032) ---
		{"LASA-WIN-AUTH-019", "win-auth", "medium", "Kerberos Armoring (FAST) and claims support are enabled", "win.auth.kerberos_armor_enabled", "bool", "true", 0, 0, winEnterpriseServerBaselines, "Set Kerberos\\Parameters\\EnableCbacAndArmor = 1.", refSec},
		{"LASA-WIN-AUTH-020", "win-auth", "medium", "PKU2U authentication using online identities is disabled", "win.auth.pku2u_disabled", "bool", "true", 0, 0, winEnterpriseServerBaselines, "Set Lsa\\pku2u\\AllowOnlineID = 0.", refSec},
		{"LASA-WIN-AUTH-021", "win-auth", "high", "Netlogon requires signing or sealing of secure channel traffic", "win.auth.netlogon_sign_or_seal", "bool", "true", 0, 0, winEnterpriseServerBaselines, "Set Netlogon\\Parameters\\RequireSignOrSeal = 1.", refSec},
		{"LASA-WIN-AUTH-022", "win-auth", "high", "Netlogon encrypts (seals) secure channel data when possible", "win.auth.netlogon_seal_channel", "bool", "true", 0, 0, winEnterpriseServerBaselines, "Set Netlogon\\Parameters\\SealSecureChannel = 1.", refSec},
		{"LASA-WIN-AUTH-023", "win-auth", "high", "Netlogon requires strong (128-bit) session keys on secure channels", "win.auth.netlogon_strong_session_key", "bool", "true", 0, 0, winEnterpriseServerBaselines, "Set Netlogon\\Parameters\\RequireStrongKey = 1.", refSec},
		{"LASA-WIN-AUTH-024", "win-auth", "medium", "Domain member computer account password rotation is enabled", "win.auth.netlogon_machine_pwd_change_enabled", "bool", "true", 0, 0, winEnterpriseServerBaselines, "Set Netlogon\\Parameters\\DisablePasswordChange = 0.", refSec},
		{"LASA-WIN-AUTH-025", "win-auth", "medium", "Domain member computer account password age is 1 to 30 days", "win.auth.netlogon_max_pwd_age_days", "range", "1..30", 1, 30, winEnterpriseServerBaselines, "Set Netlogon\\Parameters\\MaximumPasswordAge from 1 to 30. A value of 0 stops computer account password changes.", refSec},
		{"LASA-WIN-AUTH-026", "win-auth", "high", "Local System NULL session fallback for NTLM is disabled", "win.auth.null_session_fallback_disabled", "bool", "true", 0, 0, winEnterpriseServerBaselines, "Set MSV1_0\\AllowNullSessionFallback = 0.", refSec},
		{"LASA-WIN-AUTH-027", "win-auth", "high", "LSA authentication loopback check is enabled (anti-reflection)", "win.auth.loopback_check_enabled", "bool", "true", 0, 0, winServerBaselines, "Set Lsa\\DisableLoopbackCheck = 0 (or remove the override).", refSec},
		{"LASA-WIN-AUTH-028", "win-auth", "medium", "Incoming NTLM authentication traffic auditing is enabled", "win.auth.ntlm_audit_incoming", "min", "1", 1, 0, winEnterpriseServerBaselines, "Set MSV1_0\\AuditReceivingNTLMTraffic = 2.", refSec},
		{"LASA-WIN-AUTH-029", "win-auth", "medium", "Domain NTLM authentication traffic auditing is enabled", "win.auth.ntlm_audit_domain", "min", "1", 1, 0, winDCBaselines, "Set Netlogon\\Parameters\\AuditNTLMInDomain = 7.", refSec},
		{"LASA-WIN-AUTH-030", "win-auth", "high", "Default credential delegation is disabled", "win.auth.cred_delegation_default_disabled", "bool", "true", 0, 0, winEnterpriseServerBaselines, "Set CredentialsDelegation\\AllowDefaultCredentials = 0.", refSec},
		{"LASA-WIN-AUTH-031", "win-auth", "high", "NTLM-only default credential delegation is disabled", "win.auth.cred_delegation_ntlm_disabled", "bool", "true", 0, 0, winEnterpriseServerBaselines, "Set CredentialsDelegation\\AllowDefaultCredentialsWhenNTLMOnly = 0.", refSec},
		{"LASA-WIN-AUTH-032", "win-auth", "high", "Remote UAC token filtering is enforced (LocalAccountTokenFilterPolicy = 0)", "win.auth.local_account_token_filter_disabled", "bool", "true", 0, 0, winAllBaselines, "Set Policies\\System\\LocalAccountTokenFilterPolicy = 0 to limit remote local-admin lateral movement.", refSec},

		// --- TCP/IP Stack, IPv6, Firewall Profile Logging & WPAD (18: LASA-WIN-FW-017..034) ---
		{"LASA-WIN-FW-017", "win-firewall", "medium", "IPv4 source routing is completely disabled (DisableIPSourceRouting = 2)", "win.fw.ipv4_source_routing_disabled", "bool", "true", 0, 0, winEnterpriseServerBaselines, "Set Tcpip\\Parameters\\DisableIPSourceRouting = 2.", refNet},
		{"LASA-WIN-FW-018", "win-firewall", "medium", "ICMP redirects cannot override OSPF-generated routes", "win.fw.icmp_redirect_disabled", "bool", "true", 0, 0, winEnterpriseServerBaselines, "Set Tcpip\\Parameters\\EnableICMPRedirect = 0.", refNet},
		{"LASA-WIN-FW-019", "win-firewall", "medium", "ICMP Router Discovery Protocol (IRDP) is disabled", "win.fw.irdp_disabled", "bool", "true", 0, 0, winEnterpriseServerBaselines, "Set Tcpip\\Parameters\\PerformRouterDiscovery = 0.", refNet},
		{"LASA-WIN-FW-020", "win-firewall", "low", "TCP KeepAliveTime is bounded (<= 300000 ms)", "win.fw.tcp_keepalive_ms", "max", "300000", 0, 300000, winHighSecBaselines, "Set Tcpip\\Parameters\\KeepAliveTime = 300000.", refNet},
		{"LASA-WIN-FW-021", "win-firewall", "medium", "NetBIOS NoNameReleaseOnDemand protects against name release DoS", "win.fw.no_name_release_on_demand", "bool", "true", 0, 0, winEnterpriseServerBaselines, "Set Tcpip\\Parameters\\NoNameReleaseOnDemand = 1.", refNet},
		{"LASA-WIN-FW-022", "win-firewall", "low", "TCP maximum data retransmissions are bounded (<= 3)", "win.fw.tcp_max_data_retransmissions", "max", "3", 0, 3, winHighSecBaselines, "Set Tcpip\\Parameters\\TcpMaxDataRetransmissions = 3.", refNet},
		{"LASA-WIN-FW-023", "win-firewall", "medium", "TCP SYN flood protection (SynAttackProtect) is enabled", "win.fw.syn_attack_protect", "bool", "true", 0, 0, winServerBaselines, "Set Tcpip\\Parameters\\SynAttackProtect = 1.", refNet},
		{"LASA-WIN-FW-024", "win-firewall", "low", "TCP dead gateway detection is disabled", "win.fw.dead_gw_detect_disabled", "bool", "true", 0, 0, winHighSecBaselines, "Set Tcpip\\Parameters\\EnableDeadGWDetect = 0.", refNet},
		{"LASA-WIN-FW-025", "win-firewall", "high", "IPv4 packet forwarding (IPEnableRouter) is disabled", "win.fw.ip_forwarding_disabled", "bool", "true", 0, 0, winAllBaselines, "Set Tcpip\\Parameters\\IPEnableRouter = 0.", refNet},
		{"LASA-WIN-FW-026", "win-firewall", "medium", "IPv6 source routing is completely disabled (DisableIPSourceRouting = 2)", "win.fw.ipv6_source_routing_disabled", "bool", "true", 0, 0, winEnterpriseServerBaselines, "Set Tcpip6\\Parameters\\DisableIPSourceRouting = 2.", refNet},
		{"LASA-WIN-FW-027", "win-firewall", "low", "Windows Firewall Domain profile disables unicast responses to multicast", "win.fw.domain_unicast_multicast_disabled", "bool", "true", 0, 0, winHighSecBaselines, "Set DomainProfile\\DisableUnicastResponsesToMulticastBroadcast = 1.", refNet},
		{"LASA-WIN-FW-028", "win-firewall", "low", "Windows Firewall Private profile disables unicast responses to multicast", "win.fw.private_unicast_multicast_disabled", "bool", "true", 0, 0, winHighSecBaselines, "Set PrivateProfile\\DisableUnicastResponsesToMulticastBroadcast = 1.", refNet},
		{"LASA-WIN-FW-029", "win-firewall", "medium", "Windows Firewall Public profile disables unicast responses to multicast", "win.fw.public_unicast_multicast_disabled", "bool", "true", 0, 0, winEnterpriseServerBaselines, "Set PublicProfile\\DisableUnicastResponsesToMulticastBroadcast = 1.", refNet},
		{"LASA-WIN-FW-030", "win-firewall", "medium", "Windows Firewall Domain profile logs dropped packets", "win.fw.domain_log_dropped", "bool", "true", 0, 0, winEnterpriseServerBaselines, "Set DomainProfile\\Logging\\LogDroppedPackets = 1.", refNet},
		{"LASA-WIN-FW-031", "win-firewall", "medium", "Windows Firewall Private profile logs dropped packets", "win.fw.private_log_dropped", "bool", "true", 0, 0, winEnterpriseServerBaselines, "Set PrivateProfile\\Logging\\LogDroppedPackets = 1.", refNet},
		{"LASA-WIN-FW-032", "win-firewall", "medium", "Windows Firewall Public profile logs dropped packets", "win.fw.public_log_dropped", "bool", "true", 0, 0, winEnterpriseServerBaselines, "Set PublicProfile\\Logging\\LogDroppedPackets = 1.", refNet},
		{"LASA-WIN-FW-033", "win-firewall", "high", "Windows Firewall Public profile disallows local firewall rule merging", "win.fw.public_local_merge_disabled", "bool", "true", 0, 0, winEnterpriseServerBaselines, "Set PublicProfile\\AllowLocalPolicyMerge = 0.", refNet},
		{"LASA-WIN-FW-034", "win-firewall", "high", "Web Proxy Auto-Discovery (WPAD) spoofing vector is disabled", "win.fw.wpad_disabled", "bool", "true", 0, 0, winEnterpriseServerBaselines, "Set WpadOverride = 1 or disable WinHttpAutoProxySvc.", refNet},

		// --- RDP Granular Redirection, WinRM Client & Remote Assistance (14: LASA-WIN-REM-017..030) ---
		{"LASA-WIN-REM-017", "win-remote", "medium", "RDP clipboard redirection is disabled", "win.rem.rdp_clipboard_disabled", "bool", "true", 0, 0, winHighSecBaselines, "Set Terminal Services\\fDisableClip = 1.", refRDP},
		{"LASA-WIN-REM-018", "win-remote", "medium", "RDP COM port redirection is disabled", "win.rem.rdp_com_redir_disabled", "bool", "true", 0, 0, winEnterpriseServerBaselines, "Set Terminal Services\\fDisableCcm = 1.", refRDP},
		{"LASA-WIN-REM-019", "win-remote", "medium", "RDP LPT port redirection is disabled", "win.rem.rdp_lpt_redir_disabled", "bool", "true", 0, 0, winEnterpriseServerBaselines, "Set Terminal Services\\fDisableLPT = 1.", refRDP},
		{"LASA-WIN-REM-020", "win-remote", "medium", "RDP Plug and Play device redirection is disabled", "win.rem.rdp_pnp_redir_disabled", "bool", "true", 0, 0, winEnterpriseServerBaselines, "Set Terminal Services\\fDisablePNPRedir = 1.", refRDP},
		{"LASA-WIN-REM-021", "win-remote", "low", "RDP printer redirection is disabled", "win.rem.rdp_printer_redir_disabled", "bool", "true", 0, 0, winHighSecBaselines, "Set Terminal Services\\fDisableCpm = 1.", refRDP},
		{"LASA-WIN-REM-022", "win-remote", "high", "RDP prohibits saving passwords in client configurations", "win.rem.rdp_password_saving_disabled", "bool", "true", 0, 0, winAllBaselines, "Set Terminal Services\\DisablePasswordSaving = 1.", refRDP},
		{"LASA-WIN-REM-023", "win-remote", "high", "RDP requires secure RPC communication", "win.rem.rdp_secure_rpc_required", "bool", "true", 0, 0, winEnterpriseServerBaselines, "Set Terminal Services\\fEncryptRPCTraffic = 1.", refRDP},
		{"LASA-WIN-REM-024", "win-remote", "low", "RDP deletes temporary folders on session exit", "win.rem.rdp_delete_temp_on_exit", "bool", "true", 0, 0, winEnterpriseServerBaselines, "Set Terminal Services\\DeleteTempDirsOnExit = 1.", refRDP},
		{"LASA-WIN-REM-025", "win-remote", "low", "RDP isolates temporary folders per session", "win.rem.rdp_per_session_temp_dir", "bool", "true", 0, 0, winEnterpriseServerBaselines, "Set Terminal Services\\PerSessionTempDir = 1.", refRDP},
		{"LASA-WIN-REM-026", "win-remote", "medium", "RDP enforces a time limit for disconnected sessions", "win.rem.rdp_disconnect_limit_set", "bool", "true", 0, 0, winEnterpriseServerBaselines, "Configure MaxDisconnectionTime > 0 in Terminal Services GPO.", refRDP},
		{"LASA-WIN-REM-027", "win-remote", "high", "WinRM client disallows Digest authentication", "win.rem.winrm_client_digest_disabled", "bool", "true", 0, 0, winEnterpriseServerBaselines, "Set WinRM\\Client\\AllowDigest = 0.", refRDP},
		{"LASA-WIN-REM-028", "win-remote", "high", "WinRM client disallows Basic authentication", "win.rem.winrm_client_basic_disabled", "bool", "true", 0, 0, winEnterpriseServerBaselines, "Set WinRM\\Client\\AllowBasic = 0.", refRDP},
		{"LASA-WIN-REM-029", "win-remote", "high", "WinRM client disallows unencrypted traffic", "win.rem.winrm_client_unencrypted_disabled", "bool", "true", 0, 0, winEnterpriseServerBaselines, "Set WinRM\\Client\\AllowUnencrypted = 0.", refRDP},
		{"LASA-WIN-REM-030", "win-remote", "high", "Unsolicited Remote Assistance offers are disabled", "win.rem.remote_assistance_unsolicited_disabled", "bool", "true", 0, 0, winAllBaselines, "Set Remote Assistance\\fAllowUnsolicited = 0.", refRDP},

		// --- SMB Hardened UNC, Null Sessions & PrintNightmare (10: LASA-WIN-SMB-011..020) ---
		{"LASA-WIN-SMB-011", "win-smb", "high", "Hardened UNC path \\\\*\\SYSVOL requires mutual authentication and integrity", "win.smb.unc_hardened_sysvol", "bool", "true", 0, 0, winEnterpriseServerBaselines, "Set HardenedPaths\\\\*\\SYSVOL to RequireMutualAuthentication=1,RequireIntegrity=1.", refSMB},
		{"LASA-WIN-SMB-012", "win-smb", "high", "Hardened UNC path \\\\*\\NETLOGON requires mutual authentication and integrity", "win.smb.unc_hardened_netlogon", "bool", "true", 0, 0, winEnterpriseServerBaselines, "Set HardenedPaths\\\\*\\NETLOGON to RequireMutualAuthentication=1,RequireIntegrity=1.", refSMB},
		{"LASA-WIN-SMB-013", "win-smb", "low", "SMB server suspends idle sessions after <= 15 minutes", "win.smb.server_autodisconnect_min", "max", "15", 0, 15, winEnterpriseServerBaselines, "Set LanmanServer\\Parameters\\autodisconnect = 15.", refSMB},
		{"LASA-WIN-SMB-014", "win-smb", "medium", "Default administrative shares (AutoShareWks) are disabled on workstations", "win.smb.autoshare_wks_disabled", "bool", "true", 0, 0, winHighSecBaselines, "Set LanmanServer\\Parameters\\AutoShareWks = 0 on isolated workstations.", refSMB},
		{"LASA-WIN-SMB-015", "win-smb", "high", "SMB server NullSessionPipes allowlist is empty", "win.smb.null_session_pipes_empty", "bool", "true", 0, 0, winEnterpriseServerBaselines, "Clear LanmanServer\\Parameters\\NullSessionPipes.", refSMB},
		{"LASA-WIN-SMB-016", "win-smb", "high", "SMB server NullSessionShares allowlist is empty", "win.smb.null_session_shares_empty", "bool", "true", 0, 0, winEnterpriseServerBaselines, "Clear LanmanServer\\Parameters\\NullSessionShares.", refSMB},
		{"LASA-WIN-SMB-017", "win-smb", "high", "SMB client prohibits sending unencrypted passwords to third-party servers", "win.smb.client_plaintext_disabled", "bool", "true", 0, 0, winAllBaselines, "Set LanmanWorkstation\\Parameters\\EnablePlainTextPassword = 0.", refSMB},
		{"LASA-WIN-SMB-018", "win-smb", "critical", "Point and Print restricts printer driver installation to administrators (PrintNightmare)", "win.smb.print_restrict_driver_admin", "bool", "true", 0, 0, winAllBaselines, "Set PointAndPrint\\RestrictDriverInstallationToAdministrators = 1.", refSMB},
		{"LASA-WIN-SMB-019", "win-smb", "high", "Point and Print enforces elevation prompt when installing new printer drivers", "win.smb.print_no_silent_install", "bool", "true", 0, 0, winAllBaselines, "Set PointAndPrint\\NoWarningNoElevationOnInstall = 0.", refSMB},
		{"LASA-WIN-SMB-020", "win-smb", "high", "Point and Print enforces elevation prompt when updating printer drivers", "win.smb.print_no_silent_update", "bool", "true", 0, 0, winAllBaselines, "Set PointAndPrint\\UpdatePromptSettings = 0.", refSMB},

		// --- Execution Hardening, AppLocker Collections, SEHOP & RPC (8: LASA-WIN-EXEC-011..018) ---
		{"LASA-WIN-EXEC-011", "win-exec", "high", "Windows Script Host (WSH) execution is disabled", "win.exec.wsh_disabled", "bool", "true", 0, 0, winHighSecBaselines, "Set Windows Script Host\\Settings\\Enabled = 0.", refSec},
		{"LASA-WIN-EXEC-012", "win-exec", "medium", "SmartScreen web content evaluation for Store apps is enabled", "win.exec.store_app_smartscreen", "bool", "true", 0, 0, winWorkstationBaselines, "Set AppHost\\EnableWebContentEvaluation = 1.", refSec},
		{"LASA-WIN-EXEC-013", "win-exec", "high", "AppLocker DLL rule collection is in Enforce mode", "win.exec.applocker_dll_enforced", "bool", "true", 0, 0, winHighSecBaselines, "Set SrpV2\\Dll\\EnforcementMode = 1.", refSec},
		{"LASA-WIN-EXEC-014", "win-exec", "high", "AppLocker Script rule collection is in Enforce mode", "win.exec.applocker_script_enforced", "bool", "true", 0, 0, winHighSecBaselines, "Set SrpV2\\Script\\EnforcementMode = 1.", refSec},
		{"LASA-WIN-EXEC-015", "win-exec", "medium", "AppLocker Windows Installer (MSI) rule collection is in Enforce mode", "win.exec.applocker_msi_enforced", "bool", "true", 0, 0, winHighSecBaselines, "Set SrpV2\\Msi\\EnforcementMode = 1.", refSec},
		{"LASA-WIN-EXEC-016", "win-exec", "medium", "AppLocker Packaged App (Appx) rule collection is in Enforce mode", "win.exec.applocker_appx_enforced", "bool", "true", 0, 0, winHighSecBaselines, "Set SrpV2\\Appx\\EnforcementMode = 1.", refSec},
		{"LASA-WIN-EXEC-017", "win-exec", "high", "Structured Exception Handling Overwrite Protection (SEHOP) is enabled", "win.exec.sehop_enabled", "bool", "true", 0, 0, winEnterpriseServerBaselines, "Set Session Manager\\kernel\\DisableExceptionChainValidation = 0.", refSec},
		{"LASA-WIN-EXEC-018", "win-exec", "high", "RPC restricts unauthenticated remote clients", "win.exec.rpc_restrict_unauth_clients", "bool", "true", 0, 0, winServerBaselines, "Set Policies\\Microsoft\\Windows NT\\Rpc\\RestrictRemoteClients = 1.", refSec},

		// --- BitLocker Encryption Strength & Removable Storage (10: LASA-WIN-STOR-011..020) ---
		{"LASA-WIN-STOR-011", "win-storage", "medium", "BitLocker OS drive requires additional authentication at startup", "win.stor.bitlocker_os_adv_startup", "bool", "true", 0, 0, winWorkstationBaselines, "Set FVE\\UseAdvancedStartup = 1 via GPO.", refBL},
		{"LASA-WIN-STOR-012", "win-storage", "medium", "BitLocker OS drive disallows startup without a compatible TPM", "win.stor.bitlocker_os_require_tpm", "bool", "true", 0, 0, winWorkstationBaselines, "Set FVE\\EnableBDEWithNoTPM = 0 via GPO.", refBL},
		{"LASA-WIN-STOR-013", "win-storage", "medium", "BitLocker OS drive policy mandates XTS-AES-256 encryption", "win.stor.bitlocker_os_xts_aes256", "bool", "true", 0, 0, winHighSecBaselines, "Set FVE\\EncryptionMethodWithXtsOs = 7 (XTS-AES 256).", refBL},
		{"LASA-WIN-STOR-014", "win-storage", "medium", "BitLocker fixed data drive policy mandates XTS-AES-256 encryption", "win.stor.bitlocker_fdv_xts_aes256", "bool", "true", 0, 0, winHighSecBaselines, "Set FVE\\EncryptionMethodWithXtsFdv = 7 (XTS-AES 256).", refBL},
		{"LASA-WIN-STOR-015", "win-storage", "medium", "BitLocker removable drive policy mandates XTS-AES-256 encryption", "win.stor.bitlocker_rdv_xts_aes256", "bool", "true", 0, 0, winHighSecBaselines, "Set FVE\\EncryptionMethodWithXtsRdv = 7 (XTS-AES 256).", refBL},
		{"LASA-WIN-STOR-016", "win-storage", "high", "BitLocker denies write access to unencrypted fixed data drives", "win.stor.bitlocker_fdv_deny_write", "bool", "true", 0, 0, winHighSecBaselines, "Set FVE\\FDVDenyWriteAccess = 1.", refBL},
		{"LASA-WIN-STOR-017", "win-storage", "high", "BitLocker denies write access to unencrypted removable data drives", "win.stor.bitlocker_rdv_deny_write", "bool", "true", 0, 0, winHighSecBaselines, "Set FVE\\RDVDenyWriteAccess = 1.", refBL},
		{"LASA-WIN-STOR-018", "win-storage", "medium", "BitLocker OS drive enforces Active Directory recovery key backup", "win.stor.bitlocker_os_require_ad_backup", "bool", "true", 0, 0, winEnterpriseServerBaselines, "Set FVE\\OSRequireActiveDirectoryBackup = 1.", refBL},
		{"LASA-WIN-STOR-019", "win-storage", "high", "Removable storage devices deny direct execution", "win.stor.removable_deny_execute", "bool", "true", 0, 0, winHighSecBaselines, "Set RemovableStorageDevices Deny_Execute = 1 via GPO.", refBL},
		{"LASA-WIN-STOR-020", "win-storage", "medium", "AutoPlay is disabled for non-volume devices (MTP/PTP)", "win.stor.no_autoplay_nonvolume", "bool", "true", 0, 0, winAllBaselines, "Set Policies\\Microsoft\\Windows\\Explorer\\NoAutoplayfornonVolume = 1.", refBL},

		// --- Schannel Ciphers, Hashes & FIPS (6: LASA-WIN-TLS-011..016) ---
		{"LASA-WIN-TLS-011", "win-crypto", "critical", "Schannel NULL cipher suite is disabled", "win.tls.null_cipher_disabled", "bool", "true", 0, 0, winAllBaselines, "Set SCHANNEL\\Ciphers\\NULL\\Enabled = 0.", refTLS},
		{"LASA-WIN-TLS-012", "win-crypto", "high", "Schannel DES 56/56 legacy cipher is disabled", "win.tls.des_cipher_disabled", "bool", "true", 0, 0, winAllBaselines, "Set SCHANNEL\\Ciphers\\DES 56/56\\Enabled = 0.", refTLS},
		{"LASA-WIN-TLS-013", "win-crypto", "high", "Schannel RC2 legacy cipher is disabled", "win.tls.rc2_cipher_disabled", "bool", "true", 0, 0, winAllBaselines, "Set SCHANNEL\\Ciphers\\RC2 128/128\\Enabled = 0.", refTLS},
		{"LASA-WIN-TLS-014", "win-crypto", "high", "Schannel RC4 legacy cipher is disabled", "win.tls.rc4_cipher_disabled", "bool", "true", 0, 0, winAllBaselines, "Set SCHANNEL\\Ciphers\\RC4 128/128\\Enabled = 0.", refTLS},
		{"LASA-WIN-TLS-015", "win-crypto", "medium", "Schannel SHA-1 hash algorithm is disabled", "win.tls.sha1_hash_disabled", "bool", "true", 0, 0, winHighSecBaselines, "Set SCHANNEL\\Hashes\\SHA\\Enabled = 0 where compatible.", refTLS},
		{"LASA-WIN-TLS-016", "win-crypto", "low", "Windows FIPS-validated cryptographic algorithm policy is enabled", "win.tls.fips_policy_enabled", "bool", "true", 0, 0, winHighSecBaselines, "Set Lsa\\FipsAlgorithmPolicy\\Enabled = 1 where FIPS is mandated.", refTLS},

		// --- Event Log Retention, PowerShell Deep Logging & Sysmon (8: LASA-WIN-AUD-017..024) ---
		{"LASA-WIN-AUD-017", "win-audit", "medium", "Security Event Log retention policy prevents silent event loss (Retention = 0)", "win.aud.security_log_no_drop_retention", "bool", "true", 0, 0, winEnterpriseServerBaselines, "Set EventLog\\Security\\Retention = 0 and forward to SIEM.", refSec},
		{"LASA-WIN-AUD-018", "win-audit", "low", "System Event Log retention policy prevents silent event loss", "win.aud.system_log_no_drop_retention", "bool", "true", 0, 0, winEnterpriseServerBaselines, "Set EventLog\\System\\Retention = 0.", refSec},
		{"LASA-WIN-AUD-019", "win-audit", "low", "Application Event Log retention policy prevents silent event loss", "win.aud.app_log_no_drop_retention", "bool", "true", 0, 0, winEnterpriseServerBaselines, "Set EventLog\\Application\\Retention = 0.", refSec},
		{"LASA-WIN-AUD-020", "win-audit", "low", "LSA CrashOnAuditFail is set to a supported operational mode (0 or 1)", "win.aud.crash_on_audit_fail_controlled", "bool", "true", 0, 0, winEnterpriseServerBaselines, "Ensure Lsa\\CrashOnAuditFail is 0 (or 1 on audited high-security hosts).", refSec},
		{"LASA-WIN-AUD-021", "win-audit", "low", "PowerShell Transcription includes invocation timestamp headers", "win.aud.ps_transcription_headers", "bool", "true", 0, 0, winEnterpriseServerBaselines, "Set PowerShell\\Transcription\\EnableInvocationHeader = 1.", refSec},
		{"LASA-WIN-AUD-022", "win-audit", "medium", "PowerShell Script Block Invocation start/stop logging is enabled", "win.aud.ps_scriptblock_invocation", "bool", "true", 0, 0, winHighSecBaselines, "Set PowerShell\\ScriptBlockLogging\\EnableScriptBlockInvocationLogging = 1.", refSec},
		{"LASA-WIN-AUD-023", "win-audit", "medium", "Microsoft Defender Operational Event Log channel is enabled", "win.aud.defender_operational_log_enabled", "bool", "true", 0, 0, winEnterpriseServerBaselines, "Enable the Microsoft-Windows-Windows Defender/Operational event log channel.", refSec},
		{"LASA-WIN-AUD-024", "win-audit", "medium", "Sysmon telemetry service is installed and running for deep endpoint visibility", "win.aud.sysmon_running", "bool", "true", 0, 0, winHighSecBaselines, "Deploy Sysmon with a curated configuration on monitored endpoints.", refSec},

		// --- Windows Update AU, Privacy & Lock Screen Policies (10: LASA-WIN-POL-010..019) ---
		{"LASA-WIN-POL-010", "win-policy", "high", "Windows Automatic Updates are enabled (NoAutoUpdate = 0)", "win.pol.wu_auto_update_enabled", "bool", "true", 0, 0, winAllBaselines, "Set WindowsUpdate\\AU\\NoAutoUpdate = 0.", refSec},
		{"LASA-WIN-POL-011", "win-policy", "medium", "Windows Update AUOptions is set to auto-download and schedule install (>= 4)", "win.pol.wu_au_options", "min", "4", 4, 0, winEnterpriseServerBaselines, "Set WindowsUpdate\\AU\\AUOptions = 4.", refSec},
		{"LASA-WIN-POL-012", "win-policy", "low", "Windows Update does not permanently block security reboots", "win.pol.wu_auto_reboot_allowed", "bool", "true", 0, 0, winEnterpriseServerBaselines, "Set WindowsUpdate\\AU\\NoAutoRebootWithLoggedOnUsers = 0.", refSec},
		{"LASA-WIN-POL-013", "win-policy", "low", "Cortana voice assistant is disabled via enterprise policy", "win.pol.cortana_disabled", "bool", "true", 0, 0, winManagedWorkstationBaselines, "Set Windows Search\\AllowCortana = 0.", refSec},
		{"LASA-WIN-POL-014", "win-policy", "low", "Windows Consumer Experiences (unmanaged app promotion) are disabled", "win.pol.consumer_features_disabled", "bool", "true", 0, 0, winManagedWorkstationBaselines, "Set CloudContent\\DisableWindowsConsumerFeatures = 1.", refSec},
		{"LASA-WIN-POL-015", "win-policy", "medium", "Camera access on the lock screen is disabled", "win.pol.lockscreen_camera_disabled", "bool", "true", 0, 0, winManagedWorkstationBaselines, "Set Personalization\\NoLockScreenCamera = 1.", refSec},
		{"LASA-WIN-POL-016", "win-policy", "low", "Lock screen slide show is disabled", "win.pol.lockscreen_slideshow_disabled", "bool", "true", 0, 0, winManagedWorkstationBaselines, "Set Personalization\\NoLockScreenSlideshow = 1.", refSec},
		{"LASA-WIN-POL-017", "win-policy", "low", "Windows tips and soft landing cloud suggestions are disabled", "win.pol.soft_landing_disabled", "bool", "true", 0, 0, winManagedWorkstationBaselines, "Set CloudContent\\DisableSoftLanding = 1.", refSec},
		{"LASA-WIN-POL-018", "win-policy", "low", "Windows Advertising ID tracking is disabled by policy", "win.pol.advertising_id_disabled", "bool", "true", 0, 0, winManagedWorkstationBaselines, "Set AdvertisingInfo\\DisabledByGroupPolicy = 1.", refSec},
		{"LASA-WIN-POL-019", "win-policy", "medium", "Personal Microsoft Accounts are blocked on enterprise devices", "win.pol.microsoft_accounts_blocked", "bool", "true", 0, 0, winEnterpriseServerBaselines, "Set Policies\\System\\NoConnectedUser = 3.", refSec},
	})
}
