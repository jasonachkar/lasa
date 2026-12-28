package assessment

type darwinCompactSpec struct {
	id, domain, sev, title, key, kind, want string
	minVal, maxVal                          int
	mandatory                               []string
	remediation, ref                        string
}

func buildDarwinCompact(items []darwinCompactSpec) []ControlSpec {
	out := make([]ControlSpec, 0, len(items))
	for _, it := range items {
		var eval func(*EvalContext) evalOutcome
		expected := it.key
		switch it.kind {
		case "bool":
			eval = macEvalBool(it.key, true)
			expected = it.key + " = true"
		case "eq":
			eval = macEvalEq(it.key, it.want)
			expected = it.key + " = " + it.want
		case "zero":
			eval = macEvalZero(it.key)
			expected = it.key + " = 0"
		case "min":
			eval = macEvalMinInt(it.key, it.minVal)
			expected = it.key + " >= " + it.want
		case "max":
			eval = macEvalMaxInt(it.key, it.maxVal)
			expected = it.key + " <= " + it.want
		case "range":
			eval = macEvalRangeInt(it.key, it.minVal, it.maxVal)
			expected = it.key + " = " + it.want
		}
		out = append(out, ControlSpec{
			ID:           it.id,
			Version:      "1",
			Domain:       it.domain,
			Severity:     it.sev,
			Title:        it.title,
			SupportedOS:  darwinOS,
			Expected:     expected,
			Explanation:  "Evaluates observed read-only macOS kernel, preference, socket, or filesystem evidence for " + it.key + ".",
			Impact:       "Missing " + it.domain + " hardening widens local privilege escalation or network exposure surface.",
			Remediation:  it.remediation,
			Verification: "Verify " + it.key + " satisfies " + expected + ".",
			References:   []string{it.ref},
			Limitations:  []string{"Evaluated from read-only macOS sysctl, socket, plist, Mach-O, and filesystem metadata within invoking user/TCC visibility; unavailable evidence yields UNKNOWN."},
			MandatoryIn:  it.mandatory,
			Applicable:   appAlways,
			Evaluate:     eval,
		})
	}
	return out
}

// darwinCatalogPart3 adds 128 genuinely distinct, evidence-backed macOS
// security controls (bringing macOS from 252 to 380 controls) backed by
// ExtendedHardeningCollector with zero subprocess execution.
func darwinCatalogPart3() []ControlSpec {
	const (
		refApple = "https://support.apple.com/guide/security/welcome/web"
		refSSH   = "https://man.openbsd.org/sshd_config"
		refPF    = "https://man.openbsd.org/pf.conf"
	)
	return buildDarwinCompact([]darwinCompactSpec{
		// --- XNU Kernel, AMFI, MACF & Lockdown Mode (18: LASA-MACOS-BOOT-019..036) ---
		{"LASA-MACOS-BOOT-019", "macos-platform", "critical", "Apple Mobile File Integrity (AMFI) force-bypass policy is disabled", "macos.sysctl.security.mac.amfi.force_policy", "eq", "0", 0, 0, macAllBaselines, "Ensure AMFI is enforcing and remove any amfi_get_out_of_my_way boot arguments.", refApple},
		{"LASA-MACOS-BOOT-020", "macos-platform", "medium", "AMFI Developer Mode is disabled on non-developer endpoints", "macos.sysctl.security.mac.amfi.developer_mode_status", "eq", "0", 0, 0, macEnterpriseHardened, "Disable Developer Mode on managed non-developer macOS hosts.", refApple},
		{"LASA-MACOS-BOOT-021", "macos-platform", "high", "AMFI Launch Constraints are actively enforced by XNU", "macos.sysctl.security.mac.amfi.launch_constraints_enforced", "eq", "1", 0, 0, macAllBaselines, "Keep SIP and AMFI Launch Constraints enabled in macOS.", refApple},
		{"LASA-MACOS-BOOT-022", "macos-platform", "high", "AMFI Hardened System Protection (HSP) is enabled", "macos.sysctl.security.mac.amfi.hsp_enable", "eq", "1", 0, 0, macAllBaselines, "Ensure macOS Hardened System Protection remains enabled.", refApple},
		{"LASA-MACOS-BOOT-023", "macos-platform", "low", "AMFI restricts execution strictly to platform code on high-security hosts", "macos.sysctl.security.mac.amfi.allow_only_platform_code", "eq", "1", 0, 0, macHighSecurityOnly, "Enable platform-code-only enforcement only on dedicated high-security appliances.", refApple},
		{"LASA-MACOS-BOOT-024", "macos-platform", "low", "Apple Lockdown Mode is enabled on high-risk endpoints", "macos.sysctl.security.mac.lockdown_mode_state_public", "eq", "1", 0, 0, macHighSecurityOnly, "Enable Lockdown Mode in System Settings > Privacy & Security > Lockdown Mode.", refApple},
		{"LASA-MACOS-BOOT-025", "macos-platform", "high", "TrustedBSD MACF vnode enforcement is active", "macos.sysctl.security.mac.vnode_enforce", "eq", "1", 0, 0, macAllBaselines, "Ensure security.mac.vnode_enforce = 1 (do not disable MACF hooks).", refApple},
		{"LASA-MACOS-BOOT-026", "macos-platform", "high", "TrustedBSD MACF process enforcement is active", "macos.sysctl.security.mac.proc_enforce", "eq", "1", 0, 0, macAllBaselines, "Ensure security.mac.proc_enforce = 1.", refApple},
		{"LASA-MACOS-BOOT-027", "macos-platform", "high", "TrustedBSD MACF socket enforcement is active", "macos.sysctl.security.mac.socket_enforce", "eq", "1", 0, 0, macAllBaselines, "Ensure security.mac.socket_enforce = 1.", refApple},
		{"LASA-MACOS-BOOT-028", "macos-platform", "high", "TrustedBSD MACF virtual memory enforcement is active", "macos.sysctl.security.mac.vm_enforce", "eq", "1", 0, 0, macAllBaselines, "Ensure security.mac.vm_enforce = 1.", refApple},
		{"LASA-MACOS-BOOT-029", "macos-platform", "high", "TrustedBSD MACF system call enforcement is active", "macos.sysctl.security.mac.system_enforce", "eq", "1", 0, 0, macAllBaselines, "Ensure security.mac.system_enforce = 1.", refApple},
		{"LASA-MACOS-BOOT-030", "macos-platform", "high", "TrustedBSD MACF device enforcement is active", "macos.sysctl.security.mac.device_enforce", "eq", "1", 0, 0, macAllBaselines, "Ensure security.mac.device_enforce = 1.", refApple},
		{"LASA-MACOS-BOOT-031", "macos-platform", "medium", "TrustedBSD MACF pipe enforcement is active", "macos.sysctl.security.mac.pipe_enforce", "eq", "1", 0, 0, macAllBaselines, "Ensure security.mac.pipe_enforce = 1.", refApple},
		{"LASA-MACOS-BOOT-032", "macos-platform", "medium", "TrustedBSD MACF POSIX shared memory enforcement is active", "macos.sysctl.security.mac.posixshm_enforce", "eq", "1", 0, 0, macAllBaselines, "Ensure security.mac.posixshm_enforce = 1.", refApple},
		{"LASA-MACOS-BOOT-033", "macos-platform", "medium", "TrustedBSD MACF SysV shared memory enforcement is active", "macos.sysctl.security.mac.sysvshm_enforce", "eq", "1", 0, 0, macAllBaselines, "Ensure security.mac.sysvshm_enforce = 1.", refApple},
		{"LASA-MACOS-BOOT-034", "macos-platform", "medium", "macOS is booted in normal security mode (Safe Boot inactive)", "macos.sysctl.kern.safeboot", "eq", "0", 0, 0, macAllBaselines, "Reboot macOS normally so all security daemons and protections load.", refApple},
		{"LASA-MACOS-BOOT-035", "macos-platform", "high", "Rapid Security Responses (SplatEnabled) are enabled", "macos.platform.rapid_security_response_enabled", "bool", "true", 0, 0, macAllBaselines, "Enable Security Responses and System Files in System Settings > Software Update.", refApple},
		{"LASA-MACOS-BOOT-036", "macos-platform", "high", "com.apple.Boot.plist Kernel Flags contain no security-weakening overrides", "macos.platform.boot_plist_flags_clean", "bool", "true", 0, 0, macAllBaselines, "Remove unsafe flags from /Library/Preferences/SystemConfiguration/com.apple.Boot.plist.", refApple},

		// --- XNU Network Stack & PF Deep Hardening (16: LASA-MACOS-FW-015..030) ---
		{"LASA-MACOS-FW-015", "macos-firewall", "high", "XNU IPv4 packet forwarding is disabled", "macos.sysctl.net.inet.ip.forwarding", "eq", "0", 0, 0, macEnterpriseHardened, "Set net.inet.ip.forwarding=0 unless host acts as an authorized router/VM gateway.", refPF},
		{"LASA-MACOS-FW-016", "macos-firewall", "high", "XNU IPv6 packet forwarding is disabled", "macos.sysctl.net.inet6.ip6.forwarding", "eq", "0", 0, 0, macEnterpriseHardened, "Set net.inet6.ip6.forwarding=0 unless host acts as an authorized router.", refPF},
		{"LASA-MACOS-FW-017", "macos-firewall", "medium", "XNU IPv4 ICMP redirect transmission is disabled", "macos.sysctl.net.inet.ip.redirect", "eq", "0", 0, 0, macEnterpriseHardened, "Set net.inet.ip.redirect=0.", refPF},
		{"LASA-MACOS-FW-018", "macos-firewall", "medium", "XNU IPv6 ICMP redirect transmission is disabled", "macos.sysctl.net.inet6.ip6.redirect", "eq", "0", 0, 0, macEnterpriseHardened, "Set net.inet6.ip6.redirect=0.", refPF},
		{"LASA-MACOS-FW-019", "macos-firewall", "medium", "XNU drops incoming ICMP redirect packets", "macos.sysctl.net.inet.icmp.drop_redirect", "eq", "1", 0, 0, macAllBaselines, "Set net.inet.icmp.drop_redirect=1.", refPF},
		{"LASA-MACOS-FW-020", "macos-firewall", "high", "XNU IPv4 source routing is disabled", "macos.sysctl.net.inet.ip.sourceroute", "eq", "0", 0, 0, macAllBaselines, "Ensure net.inet.ip.sourceroute=0.", refPF},
		{"LASA-MACOS-FW-021", "macos-firewall", "high", "XNU rejects incoming IPv4 source-routed packets", "macos.sysctl.net.inet.ip.accept_sourceroute", "eq", "0", 0, 0, macAllBaselines, "Ensure net.inet.ip.accept_sourceroute=0.", refPF},
		{"LASA-MACOS-FW-022", "macos-firewall", "low", "XNU TCP blackhole stealth mode drops closed-port probes", "macos.sysctl.net.inet.tcp.blackhole", "min", "2", 2, 0, macHighSecurityOnly, "Set net.inet.tcp.blackhole=2.", refPF},
		{"LASA-MACOS-FW-023", "macos-firewall", "low", "XNU UDP blackhole stealth mode drops closed-port probes", "macos.sysctl.net.inet.udp.blackhole", "min", "1", 1, 0, macHighSecurityOnly, "Set net.inet.udp.blackhole=1.", refPF},
		{"LASA-MACOS-FW-024", "macos-firewall", "medium", "XNU TCP timestamp randomization is enabled", "macos.sysctl.net.inet.tcp.randomize_timestamps", "eq", "1", 0, 0, macAllBaselines, "Ensure net.inet.tcp.randomize_timestamps=1.", refPF},
		{"LASA-MACOS-FW-025", "macos-firewall", "low", "XNU TCP RFC 1323 PAWS protection is enabled", "macos.sysctl.net.inet.tcp.rfc1323", "eq", "1", 0, 0, macAllBaselines, "Ensure net.inet.tcp.rfc1323=1.", refPF},
		{"LASA-MACOS-FW-026", "macos-firewall", "low", "PF configuration normalizes packets via scrub rules", "macos.firewall.pf.scrub_configured", "bool", "true", 0, 0, macHighSecurityOnly, "Add 'scrub in all' rules to /etc/pf.conf.", refPF},
		{"LASA-MACOS-FW-027", "macos-firewall", "medium", "PF configuration enables antispoof filtering", "macos.firewall.pf.antispoof_configured", "bool", "true", 0, 0, macHighSecurityOnly, "Add antispoof directives in /etc/pf.conf.", refPF},
		{"LASA-MACOS-FW-028", "macos-firewall", "high", "/etc/pf.conf is owned by root and non-group/world-writable", "macos.firewall.pf.conf_perm_valid", "bool", "true", 0, 0, macAllBaselines, "Ensure /etc/pf.conf is owned by root:wheel and mode 0644.", refPF},
		{"LASA-MACOS-FW-029", "macos-firewall", "critical", "Zero legacy cleartext services (FTP/Telnet/rsh) are listening externally", "macos.firewall.sockets.telnet_ftp_rsh_count", "zero", "0", 0, 0, macAllBaselines, "Disable any daemons listening on ports 21, 23, 513, or 514.", refApple},
		{"LASA-MACOS-FW-030", "macos-firewall", "high", "Zero remote desktop services (VNC 5900 / RDP 3389) are exposed externally", "macos.firewall.sockets.vnc_rdp_exposed_count", "zero", "0", 0, 0, macEnterpriseHardened, "Disable Screen Sharing/VNC or restrict access to loopback/VPN.", refApple},

		// --- OpenSSH Deep Hardening (14: LASA-MACOS-SSH-015..028) ---
		{"LASA-MACOS-SSH-015", "macos-ssh", "medium", "OpenSSH disables agent forwarding (AllowAgentForwarding no)", "macos.ssh.allow_agent_forwarding_no", "bool", "true", 0, 0, macEnterpriseHardened, "Set 'AllowAgentForwarding no' in /etc/ssh/sshd_config.", refSSH},
		{"LASA-MACOS-SSH-016", "macos-ssh", "medium", "OpenSSH disables tunnel device forwarding (PermitTunnel no)", "macos.ssh.permit_tunnel_no", "bool", "true", 0, 0, macEnterpriseHardened, "Set 'PermitTunnel no' in /etc/ssh/sshd_config.", refSSH},
		{"LASA-MACOS-SSH-017", "macos-ssh", "low", "OpenSSH disables compression (Compression no)", "macos.ssh.compression_no", "bool", "true", 0, 0, macHighSecurityOnly, "Set 'Compression no' in /etc/ssh/sshd_config.", refSSH},
		{"LASA-MACOS-SSH-018", "macos-ssh", "high", "OpenSSH disables host-based authentication", "macos.ssh.hostbased_auth_no", "bool", "true", 0, 0, macAllBaselines, "Set 'HostbasedAuthentication no' in /etc/ssh/sshd_config.", refSSH},
		{"LASA-MACOS-SSH-019", "macos-ssh", "high", "OpenSSH ignores legacy .rhosts files", "macos.ssh.ignore_rhosts_yes", "bool", "true", 0, 0, macAllBaselines, "Set 'IgnoreRhosts yes' in /etc/ssh/sshd_config.", refSSH},
		{"LASA-MACOS-SSH-020", "macos-ssh", "high", "OpenSSH enforces StrictModes on ~/.ssh permissions", "macos.ssh.strict_modes_yes", "bool", "true", 0, 0, macAllBaselines, "Set 'StrictModes yes' in /etc/ssh/sshd_config.", refSSH},
		{"LASA-MACOS-SSH-021", "macos-ssh", "high", "OpenSSH prohibits user environment overrides", "macos.ssh.permit_user_env_no", "bool", "true", 0, 0, macAllBaselines, "Set 'PermitUserEnvironment no' in /etc/ssh/sshd_config.", refSSH},
		{"LASA-MACOS-SSH-022", "macos-ssh", "medium", "OpenSSH integrates with macOS PAM authentication", "macos.ssh.use_pam_yes", "bool", "true", 0, 0, macEnterpriseHardened, "Set 'UsePAM yes' in /etc/ssh/sshd_config.", refSSH},
		{"LASA-MACOS-SSH-023", "macos-ssh", "medium", "OpenSSH globally disables forwarding (DisableForwarding yes)", "macos.ssh.disable_forwarding_yes", "bool", "true", 0, 0, macHighSecurityOnly, "Set 'DisableForwarding yes' in /etc/ssh/sshd_config.", refSSH},
		{"LASA-MACOS-SSH-024", "macos-ssh", "low", "OpenSSH configures a legal warning Banner", "macos.ssh.banner_configured", "bool", "true", 0, 0, macEnterpriseHardened, "Configure 'Banner /etc/banner' in /etc/ssh/sshd_config.", refSSH},
		{"LASA-MACOS-SSH-025", "macos-ssh", "medium", "OpenSSH limits multiplexed sessions (MaxSessions <= 4)", "macos.ssh.max_sessions", "max", "4", 0, 4, macEnterpriseHardened, "Set 'MaxSessions 4' in /etc/ssh/sshd_config.", refSSH},
		{"LASA-MACOS-SSH-026", "macos-ssh", "medium", "OpenSSH bounds authentication grace period (LoginGraceTime 1 to 60s)", "macos.ssh.login_grace_time", "range", "1..60", 1, 60, macEnterpriseHardened, "Set 'LoginGraceTime 60' in /etc/ssh/sshd_config. A value of 0 means there is no authentication time limit.", refSSH},
		{"LASA-MACOS-SSH-027", "macos-ssh", "high", "/etc/ssh/sshd_config is owned by root and non-group/world-writable", "macos.ssh.sshd_config_perm_valid", "bool", "true", 0, 0, macAllBaselines, "Ensure /etc/ssh/sshd_config is root:wheel mode 0644 or stricter.", refSSH},
		{"LASA-MACOS-SSH-028", "macos-ssh", "medium", "OpenSSH LogLevel is INFO or VERBOSE for auditability", "macos.ssh.log_level_info_or_verbose", "bool", "true", 0, 0, macAllBaselines, "Set 'LogLevel VERBOSE' in /etc/ssh/sshd_config.", refSSH},

		// --- PAM, LoginWindow, Sudoers & Account Files (14: LASA-MACOS-ACCT-019..032) ---
		{"LASA-MACOS-ACCT-019", "macos-accounts", "high", "/etc/pam.d/sudo is owned by root and non-group/world-writable", "macos.pam.sudo_local_perm_valid", "bool", "true", 0, 0, macAllBaselines, "Ensure /etc/pam.d/sudo is owned by root:wheel mode 0644 or 0444.", refApple},
		{"LASA-MACOS-ACCT-020", "macos-accounts", "high", "/etc/pam.d/authorization is owned by root and non-group/world-writable", "macos.pam.authorization_perm_valid", "bool", "true", 0, 0, macAllBaselines, "Ensure /etc/pam.d/authorization is owned by root:wheel mode 0644.", refApple},
		{"LASA-MACOS-ACCT-021", "macos-accounts", "critical", "/etc/pam.d/sudo contains no pam_permit.so authentication bypass", "macos.pam.no_pam_permit_in_sudo", "bool", "true", 0, 0, macAllBaselines, "Remove any pam_permit.so lines from /etc/pam.d/sudo and /etc/pam.d/sudo_local.", refApple},
		{"LASA-MACOS-ACCT-022", "macos-accounts", "high", "/etc/pam.d policies do not permit blank passwords via nullok", "macos.pam.no_nullok_in_auth", "bool", "true", 0, 0, macAllBaselines, "Remove nullok directives from /etc/pam.d/*.", refApple},
		{"LASA-MACOS-ACCT-023", "macos-accounts", "medium", "Login window disables >console text-mode bypass (DisableConsoleAccess)", "macos.accounts.loginwindow_console_disabled", "bool", "true", 0, 0, macEnterpriseHardened, "Set DisableConsoleAccess = true in /Library/Preferences/com.apple.loginwindow.plist.", refApple},
		{"LASA-MACOS-ACCT-024", "macos-accounts", "low", "Login window displays an organizational warning banner (LoginwindowText)", "macos.accounts.loginwindow_banner_set", "bool", "true", 0, 0, macEnterpriseOnly, "Set LoginwindowText in /Library/Preferences/com.apple.loginwindow.plist or via MDM.", refApple},
		{"LASA-MACOS-ACCT-025", "macos-accounts", "high", "/etc/passwd is owned by root and mode 0644 or stricter", "macos.accounts.etc_passwd_perm_valid", "bool", "true", 0, 0, macAllBaselines, "Ensure /etc/passwd is root:wheel mode 0644.", refApple},
		{"LASA-MACOS-ACCT-026", "macos-accounts", "high", "/etc/group is owned by root and mode 0644 or stricter", "macos.accounts.etc_group_perm_valid", "bool", "true", 0, 0, macAllBaselines, "Ensure /etc/group is root:wheel mode 0644.", refApple},
		{"LASA-MACOS-ACCT-027", "macos-accounts", "medium", "/etc/shells is root-owned and references no world-writable shells", "macos.accounts.etc_shells_valid", "bool", "true", 0, 0, macAllBaselines, "Ensure /etc/shells and listed shell binaries are not world-writable.", refApple},
		{"LASA-MACOS-ACCT-028", "macos-accounts", "medium", "sudo enforces pseudo-terminal execution (Defaults use_pty)", "macos.accounts.sudo_use_pty", "bool", "true", 0, 0, macEnterpriseHardened, "Add 'Defaults use_pty' via visudo.", refApple},
		{"LASA-MACOS-ACCT-029", "macos-accounts", "medium", "sudo writes a dedicated audit logfile (Defaults logfile=...)", "macos.accounts.sudo_logfile_configured", "bool", "true", 0, 0, macEnterpriseHardened, "Add 'Defaults logfile=\"/var/log/sudo.log\"' via visudo.", refApple},
		{"LASA-MACOS-ACCT-030", "macos-accounts", "medium", "sudo sanitizes inherited environment variables (Defaults env_reset)", "macos.accounts.sudo_env_reset", "bool", "true", 0, 0, macAllBaselines, "Ensure 'Defaults env_reset' is configured in /etc/sudoers.", refApple},
		{"LASA-MACOS-ACCT-031", "macos-accounts", "high", "/etc/sudoers is owned by root and mode 0440 or stricter", "macos.accounts.sudoers_perm_valid", "bool", "true", 0, 0, macAllBaselines, "Ensure /etc/sudoers is owned by root:wheel mode 0440.", refApple},
		{"LASA-MACOS-ACCT-032", "macos-accounts", "high", "/etc/sudoers.d is owned by root and mode 0750 or stricter", "macos.accounts.sudoers_d_perm_valid", "bool", "true", 0, 0, macAllBaselines, "Ensure /etc/sudoers.d is owned by root:wheel mode 0750.", refApple},

		// --- Storage PowerManagement, Mounts & Sticky Bits (10: LASA-MACOS-STOR-013..022) ---
		{"LASA-MACOS-STOR-013", "macos-storage", "medium", "Display sleep timer activates within 1 to 15 minutes", "macos.storage.pmset.display_sleep_min", "range", "1..15", 1, 15, macEnterpriseHardened, "Set display sleep between 1 and 15 minutes via System Settings or 'pmset -a displaysleep 10'. A value of 0 means the display never sleeps.", refApple},
		{"LASA-MACOS-STOR-014", "macos-storage", "low", "Automatic system sleep timer is enabled", "macos.storage.pmset.system_sleep_configured", "bool", "true", 0, 0, macWorkstationBaselines, "Configure automatic system sleep via System Settings or pmset.", refApple},
		{"LASA-MACOS-STOR-015", "macos-storage", "low", "Deep standby power-saving mode is enabled", "macos.storage.pmset.standby_enabled", "bool", "true", 0, 0, macWorkstationBaselines, "Ensure Standby Enabled = 1 via pmset.", refApple},
		{"LASA-MACOS-STOR-016", "macos-storage", "low", "TCP KeepAlive during sleep is disabled on high-security hosts", "macos.storage.pmset.tcp_keepalive_off", "bool", "true", 0, 0, macHighSecurityOnly, "Disable TCP keepalive during sleep via 'pmset -a tcpkeepalive 0'.", refApple},
		{"LASA-MACOS-STOR-017", "macos-storage", "low", "Network reachability is not prioritized over sleep", "macos.storage.pmset.prioritize_net_sleep_off", "bool", "true", 0, 0, macEnterpriseHardened, "Ensure PrioritizeNetworkReachabilityOverSleep = 0.", refApple},
		{"LASA-MACOS-STOR-018", "macos-storage", "critical", "Root system volume (/) is mounted strictly read-only", "macos.storage.root_readonly", "bool", "true", 0, 0, macAllBaselines, "Ensure macOS runs from its read-only sealed APFS root snapshot.", refApple},
		{"LASA-MACOS-STOR-019", "macos-storage", "high", "System Data volume (/System/Volumes/Data) uses APFS", "macos.storage.data_volume_apfs", "bool", "true", 0, 0, macAllBaselines, "Run macOS on a standard APFS volume layout.", refApple},
		{"LASA-MACOS-STOR-020", "macos-storage", "high", "/private/tmp enforces the sticky bit (01777)", "macos.storage.tmp_sticky_bit", "bool", "true", 0, 0, macAllBaselines, "Ensure sticky bit is set on /private/tmp ('chmod 1777 /private/tmp').", refApple},
		{"LASA-MACOS-STOR-021", "macos-storage", "high", "/private/var/tmp enforces the sticky bit (01777)", "macos.storage.var_tmp_sticky_bit", "bool", "true", 0, 0, macAllBaselines, "Ensure sticky bit is set on /private/var/tmp ('chmod 1777 /private/var/tmp').", refApple},
		{"LASA-MACOS-STOR-022", "macos-storage", "medium", "/cores directory is owned by root and not world-writable", "macos.storage.cores_dir_not_world_writable", "bool", "true", 0, 0, macAllBaselines, "Ensure /cores is owned by root:admin and mode 0755 or stricter.", refApple},

		// --- Filesystem Integrity & Critical Directory Permissions (14: LASA-MACOS-FS-015..028) ---
		{"LASA-MACOS-FS-015", "macos-filesystem", "high", "/etc/hosts is owned by root and non-group/world-writable", "macos.fs.etc_hosts_perm_valid", "bool", "true", 0, 0, macAllBaselines, "Ensure /etc/hosts is root:wheel mode 0644.", refApple},
		{"LASA-MACOS-FS-016", "macos-filesystem", "high", "/etc/resolv.conf target is owned by root and non-world-writable", "macos.fs.etc_resolv_perm_valid", "bool", "true", 0, 0, macAllBaselines, "Ensure /etc/resolv.conf target is root-owned and non-world-writable.", refApple},
		{"LASA-MACOS-FS-017", "macos-filesystem", "medium", "/etc/newsyslog.conf is owned by root and non-group/world-writable", "macos.fs.newsyslog_conf_perm_valid", "bool", "true", 0, 0, macAllBaselines, "Ensure /etc/newsyslog.conf is root:wheel mode 0644.", refApple},
		{"LASA-MACOS-FS-018", "macos-filesystem", "medium", "/etc/asl.conf is owned by root and non-group/world-writable", "macos.fs.asl_conf_perm_valid", "bool", "true", 0, 0, macAllBaselines, "Ensure /etc/asl.conf is root:wheel mode 0644.", refApple},
		{"LASA-MACOS-FS-019", "macos-filesystem", "medium", "/etc/cups/cupsd.conf is owned by root and non-world-writable", "macos.fs.cupsd_conf_perm_valid", "bool", "true", 0, 0, macAllBaselines, "Ensure /etc/cups/cupsd.conf is root:_lp mode 0640 or 0644.", refApple},
		{"LASA-MACOS-FS-020", "macos-filesystem", "high", "/Library/Preferences is owned by root and non-world-writable", "macos.fs.lib_prefs_perm_valid", "bool", "true", 0, 0, macAllBaselines, "Ensure /Library/Preferences is owned by root and not world-writable.", refApple},
		{"LASA-MACOS-FS-021", "macos-filesystem", "high", "/Library/Application Support is owned by root and non-world-writable", "macos.fs.lib_appsupport_perm_valid", "bool", "true", 0, 0, macAllBaselines, "Ensure /Library/Application Support is root-owned and not world-writable.", refApple},
		{"LASA-MACOS-FS-022", "macos-filesystem", "high", "/Library/Extensions is owned by root and non-world-writable", "macos.fs.lib_extensions_perm_valid", "bool", "true", 0, 0, macAllBaselines, "Ensure /Library/Extensions is root:wheel mode 0755.", refApple},
		{"LASA-MACOS-FS-023", "macos-filesystem", "critical", "/Library/LaunchDaemons is owned by root and mode 0755 or stricter", "macos.fs.lib_launchdaemons_perm_valid", "bool", "true", 0, 0, macAllBaselines, "Ensure /Library/LaunchDaemons is root:wheel mode 0755.", refApple},
		{"LASA-MACOS-FS-024", "macos-filesystem", "high", "/Library/LaunchAgents is owned by root and mode 0755 or stricter", "macos.fs.lib_launchagents_perm_valid", "bool", "true", 0, 0, macAllBaselines, "Ensure /Library/LaunchAgents is root:wheel mode 0755.", refApple},
		{"LASA-MACOS-FS-025", "macos-filesystem", "critical", "/Library/PrivilegedHelperTools is owned by root and mode 0755 or stricter", "macos.fs.lib_helpers_perm_valid", "bool", "true", 0, 0, macAllBaselines, "Ensure /Library/PrivilegedHelperTools is root:wheel mode 0755.", refApple},
		{"LASA-MACOS-FS-026", "macos-filesystem", "high", "/Library/Security is owned by root and non-world-writable", "macos.fs.lib_security_perm_valid", "bool", "true", 0, 0, macAllBaselines, "Ensure /Library/Security is root:wheel mode 0755.", refApple},
		{"LASA-MACOS-FS-027", "macos-filesystem", "high", "/Applications directory is owned by root and non-world-writable", "macos.fs.applications_dir_perm_valid", "bool", "true", 0, 0, macAllBaselines, "Ensure /Applications is root:admin mode 0775 or 0755.", refApple},
		{"LASA-MACOS-FS-028", "macos-filesystem", "high", "/usr/local/bin is owned by root and non-world-writable", "macos.fs.usr_local_bin_perm_valid", "bool", "true", 0, 0, macEnterpriseHardened, "Ensure /usr/local/bin is not world-writable.", refApple},

		// --- Logging, Newsyslog, ASL & Daemons (8: LASA-MACOS-LOG-013..020) ---
		{"LASA-MACOS-LOG-013", "macos-logging", "medium", "newsyslog.conf contains active log rotation rules", "macos.logging.newsyslog_configured", "bool", "true", 0, 0, macAllBaselines, "Verify /etc/newsyslog.conf defines active rotation schedules.", refApple},
		{"LASA-MACOS-LOG-014", "macos-logging", "medium", "/etc/newsyslog.d drop-in configs are root-owned and non-world-writable", "macos.logging.newsyslog_d_perm_valid", "bool", "true", 0, 0, macAllBaselines, "Ensure all files in /etc/newsyslog.d are root:wheel mode 0644.", refApple},
		{"LASA-MACOS-LOG-015", "macos-logging", "low", "ASL configuration enforces log retention thresholds (ttl/all_max)", "macos.logging.asl_retention_configured", "bool", "true", 0, 0, macEnterpriseHardened, "Verify retention directives in /etc/asl.conf.", refApple},
		{"LASA-MACOS-LOG-016", "macos-logging", "low", "Automatic timezone synchronization is enabled", "macos.logging.auto_timezone_enabled", "bool", "true", 0, 0, macWorkstationBaselines, "Enable 'Set time zone automatically' in System Settings > Date & Time.", refApple},
		{"LASA-MACOS-LOG-017", "macos-logging", "high", "Unified Logging daemon (logd) is actively running", "macos.logging.logd_running", "bool", "true", 0, 0, macAllBaselines, "Verify com.apple.logd is loaded and running.", refApple},
		{"LASA-MACOS-LOG-018", "macos-logging", "medium", "System log daemon (syslogd) is actively running", "macos.logging.syslogd_running", "bool", "true", 0, 0, macAllBaselines, "Verify com.apple.syslogd is loaded and running.", refApple},
		{"LASA-MACOS-LOG-019", "macos-logging", "medium", "macOS time synchronization daemon (timed) is actively running", "macos.logging.timed_running", "bool", "true", 0, 0, macAllBaselines, "Verify com.apple.timed is running for accurate audit timestamps.", refApple},
		{"LASA-MACOS-LOG-020", "macos-logging", "high", "/private/var/log is owned by root and non-world-writable", "macos.logging.var_log_perm_valid", "bool", "true", 0, 0, macAllBaselines, "Ensure /private/var/log is root:wheel mode 0755.", refApple},

		// --- Sharing & Legacy Network Daemons (8: LASA-MACOS-SHR-015..022) ---
		{"LASA-MACOS-SHR-015", "macos-sharing", "high", "Legacy FTP daemon (ftpd) is disabled and not listening externally", "macos.sharing.ftp_disabled", "bool", "true", 0, 0, macAllBaselines, "Ensure ftpd is disabled and no daemon listens on TCP 21.", refApple},
		{"LASA-MACOS-SHR-016", "macos-sharing", "high", "Legacy TFTP daemon (tftpd) is disabled and not listening externally", "macos.sharing.tftp_disabled", "bool", "true", 0, 0, macAllBaselines, "Ensure tftpd is disabled and no daemon listens on UDP 69.", refApple},
		{"LASA-MACOS-SHR-017", "macos-sharing", "high", "NFS server daemon (nfsd) is disabled and not listening externally", "macos.sharing.nfsd_disabled", "bool", "true", 0, 0, macAllBaselines, "Disable nfsd ('sudo nfsd disable') when NFS exports are not required.", refApple},
		{"LASA-MACOS-SHR-018", "macos-sharing", "medium", "Built-in Apache HTTP server (httpd) is disabled", "macos.sharing.httpd_disabled", "bool", "true", 0, 0, macEnterpriseHardened, "Stop and disable org.apache.httpd when not required.", refApple},
		{"LASA-MACOS-SHR-019", "macos-sharing", "medium", "CUPS printing web administration interface is disabled", "macos.sharing.cups_web_interface_disabled", "bool", "true", 0, 0, macAllBaselines, "Run 'cupsctl WebInterface=no' to disable the CUPS web UI.", refApple},
		{"LASA-MACOS-SHR-020", "macos-sharing", "medium", "CUPS daemon listens strictly on localhost or Unix sockets", "macos.sharing.cups_localhost_only", "bool", "true", 0, 0, macAllBaselines, "Restrict Listen directives in /etc/cups/cupsd.conf to localhost:631.", refApple},
		{"LASA-MACOS-SHR-021", "macos-sharing", "high", "SMB/NetBIOS ports (139/445) are not exposed on non-loopback interfaces", "macos.sharing.smb_netbios_restricted", "bool", "true", 0, 0, macEnterpriseHardened, "Disable File Sharing (SMB) when not actively required.", refApple},
		{"LASA-MACOS-SHR-022", "macos-sharing", "high", "VNC Screen Sharing port (5900) is not listening externally", "macos.sharing.vnc_not_listening", "bool", "true", 0, 0, macEnterpriseHardened, "Disable Screen Sharing in System Settings > General > Sharing.", refApple},

		// --- Apps, Mach-O, Finder & Terminal Hardening (10: LASA-MACOS-APP-015..024) ---
		{"LASA-MACOS-APP-015", "macos-apps", "critical", "Core init binary (/sbin/launchd) carries a valid Apple code signature", "macos.apps.system_core_daemons_signed", "bool", "true", 0, 0, macAllBaselines, "Verify system volume integrity; reinstall macOS if /sbin/launchd signature is invalid.", refApple},
		{"LASA-MACOS-APP-016", "macos-apps", "high", "Homebrew bin directories contain zero world-writable paths", "macos.apps.homebrew_bin_world_writable_count", "zero", "0", 0, 0, macAllBaselines, "Remove world-write permission from /opt/homebrew/bin and /usr/local/bin.", refApple},
		{"LASA-MACOS-APP-017", "macos-apps", "high", "Homebrew Cellar directories are not world-writable", "macos.apps.homebrew_cellar_world_writable_count", "zero", "0", 0, 0, macAllBaselines, "Remove world-write permission from /opt/homebrew/Cellar.", refApple},
		{"LASA-MACOS-APP-018", "macos-apps", "low", "Finder displays all filename extensions (AppleShowAllExtensions)", "macos.apps.finder_show_all_extensions", "bool", "true", 0, 0, macWorkstationBaselines, "Enable 'Show all filename extensions' in Finder > Settings > Advanced.", refApple},
		{"LASA-MACOS-APP-019", "macos-apps", "medium", "macOS Terminal enables Secure Keyboard Entry", "macos.apps.terminal_secure_keyboard_entry", "bool", "true", 0, 0, macEnterpriseHardened, "Enable Terminal > Secure Keyboard Entry to block keystroke interception.", refApple},
		{"LASA-MACOS-APP-020", "macos-apps", "high", "XProtect.bundle is owned by root and non-group/world-writable", "macos.apps.xprotect_meta_perm_valid", "bool", "true", 0, 0, macAllBaselines, "Verify XProtect.bundle ownership and permissions under /Library/Apple/System/Library/CoreServices.", refApple},
		{"LASA-MACOS-APP-021", "macos-apps", "medium", "Xcode Command Line Tools directory is root-owned and non-group/world-writable", "macos.apps.xcode_tools_perm_valid", "bool", "true", 0, 0, macDeveloperBuild, "Ensure /Library/Developer/CommandLineTools is root:wheel mode 0755.", refApple},
		{"LASA-MACOS-APP-022", "macos-apps", "high", "Safari browser binary carries a valid non-ad-hoc code signature", "macos.apps.safari_app_signed", "bool", "true", 0, 0, macAllBaselines, "Verify Safari integrity via macOS Software Update.", refApple},
		{"LASA-MACOS-APP-023", "macos-apps", "medium", "Safari browser binary is compiled with PIE ASLR enabled", "macos.apps.safari_pie_enabled", "bool", "true", 0, 0, macAllBaselines, "Keep Safari updated to a current Apple-signed release.", refApple},
		{"LASA-MACOS-APP-024", "macos-apps", "high", "/Applications contains zero symlinks pointing into temporary directories", "macos.apps.applications_symlink_escape_count", "zero", "0", 0, 0, macAllBaselines, "Remove suspicious symlinks under /Applications targeting /tmp or /var/tmp.", refApple},

		// --- Exposed Workload Ports (8: LASA-MACOS-WKL-013..020) ---
		{"LASA-MACOS-WKL-013", "macos-workloads", "critical", "Docker daemon TCP API ports (2375/2376) are not exposed externally", "macos.workloads.docker_api_unexposed", "bool", "true", 0, 0, macAllBaselines, "Bind Docker daemon exclusively to local Unix sockets.", refApple},
		{"LASA-MACOS-WKL-014", "macos-workloads", "critical", "Kubernetes API/Kubelet ports (6443/10250) are not exposed externally", "macos.workloads.k8s_api_unexposed", "bool", "true", 0, 0, macWorkstationBaselines, "Bind local Kubernetes clusters to 127.0.0.1.", refApple},
		{"LASA-MACOS-WKL-015", "macos-workloads", "high", "Elasticsearch/OpenSearch ports (9200/9300) are not exposed externally", "macos.workloads.elasticsearch_unexposed", "bool", "true", 0, 0, macAllBaselines, "Set network.host: 127.0.0.1 in elasticsearch.yml.", refApple},
		{"LASA-MACOS-WKL-016", "macos-workloads", "high", "Memcached port (11211) is not exposed externally", "macos.workloads.memcached_unexposed", "bool", "true", 0, 0, macAllBaselines, "Bind memcached to 127.0.0.1 (-l 127.0.0.1).", refApple},
		{"LASA-MACOS-WKL-017", "macos-workloads", "high", "MongoDB port (27017) is not exposed externally", "macos.workloads.mongodb_unexposed", "bool", "true", 0, 0, macAllBaselines, "Set net.bindIp: 127.0.0.1 in mongod.conf.", refApple},
		{"LASA-MACOS-WKL-018", "macos-workloads", "high", "PostgreSQL port (5432) is not exposed externally", "macos.workloads.postgres_unexposed", "bool", "true", 0, 0, macWorkstationBaselines, "Set listen_addresses = 'localhost' in postgresql.conf.", refApple},
		{"LASA-MACOS-WKL-019", "macos-workloads", "high", "Redis port (6379) is not exposed externally", "macos.workloads.redis_unexposed", "bool", "true", 0, 0, macAllBaselines, "Set bind 127.0.0.1 ::1 and protected-mode yes in redis.conf.", refApple},
		{"LASA-MACOS-WKL-020", "macos-workloads", "high", "MySQL/MariaDB port (3306) is not exposed externally", "macos.workloads.mysql_unexposed", "bool", "true", 0, 0, macWorkstationBaselines, "Set bind-address = 127.0.0.1 in my.cnf.", refApple},

		// --- Software Updates & Runtime Hygiene (8: LASA-MACOS-PKG-013..020) ---
		{"LASA-MACOS-PKG-013", "macos-software", "high", "/Library/Preferences/com.apple.SoftwareUpdate.plist is root-owned and mode <= 0644", "macos.software.update_prefs_perm_valid", "bool", "true", 0, 0, macAllBaselines, "Ensure com.apple.SoftwareUpdate.plist is root:wheel mode 0644.", refApple},
		{"LASA-MACOS-PKG-014", "macos-software", "medium", "macOS Software Update has recorded a successful update catalog scan", "macos.software.recent_update_scan", "bool", "true", 0, 0, macAllBaselines, "Run Software Update in System Settings to verify catalog connectivity.", refApple},
		{"LASA-MACOS-PKG-015", "macos-software", "medium", "Most recent macOS Software Update session completed without error", "macos.software.last_update_session_ok", "bool", "true", 0, 0, macAllBaselines, "Check System Settings > Software Update for stalled or failed updates.", refApple},
		{"LASA-MACOS-PKG-016", "macos-software", "high", "XProtect Remediator application bundle is present on disk", "macos.software.xprotect_daemon_present", "bool", "true", 0, 0, macAllBaselines, "Enable automatic security data file updates so XProtect.app stays installed.", refApple},
		{"LASA-MACOS-PKG-017", "macos-software", "medium", "Rosetta 2 translation runtime is root-owned and non-group/world-writable", "macos.software.rosetta_runtime_perm_valid", "bool", "true", 0, 0, macAppleSiliconBaselines, "Verify /Library/Apple/usr/libexec/oah/libRosettaRuntime ownership and permissions.", refApple},
		{"LASA-MACOS-PKG-018", "macos-software", "high", "Homebrew prefix directory is not world-writable", "macos.software.homebrew_prefix_perm_valid", "bool", "true", 0, 0, macDeveloperBuild, "Remove world-write permission from /opt/homebrew or /usr/local.", refApple},
		{"LASA-MACOS-PKG-019", "macos-software", "medium", "No end-of-life Python runtimes (<= 3.9) are installed in Homebrew", "macos.software.python_eol_absent", "bool", "true", 0, 0, macDeveloperBuild, "Uninstall end-of-life Python formulas (python@3.8, python@3.9) and migrate to Python 3.12+.", refApple},
		{"LASA-MACOS-PKG-020", "macos-software", "medium", "No end-of-life Node.js runtimes (<= 18) are installed in Homebrew", "macos.software.node_eol_absent", "bool", "true", 0, 0, macDeveloperBuild, "Uninstall end-of-life Node.js formulas (node@14, node@16, node@18) and upgrade to an active LTS release.", refApple},
	})
}
