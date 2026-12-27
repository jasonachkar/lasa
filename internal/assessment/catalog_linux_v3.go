package assessment

import "strings"

type linuxCompactSpec struct {
	id, domain, sev, title, key, kind, want string
	minVal, maxVal                          int
	mandatory                               []string
	nativeOnly                              bool
	remediation, ref                        string
}

func buildLinuxCompact(items []linuxCompactSpec) []ControlSpec {
	out := make([]ControlSpec, 0, len(items))
	for _, it := range items {
		app := appAlways
		if it.nativeOnly {
			app = appNativeHost
		}
		switch it.domain {
		case "sudo":
			app = appSudoInstalled
		case "ssh":
			app = appSSHInstalled
		}
		switch {
		case strings.HasPrefix(it.key, "auth.pwquality."):
			app = appPAMPwquality
		case it.key == "auth.faillock.deny" || it.key == "auth.faillock.unlock_time":
			app = appPAMFaillock
		}
		var eval func(*EvalContext) evalOutcome
		expected := it.key
		switch it.kind {
		case "eq":
			eval = evalEq(it.key, it.want)
			expected = it.key + " = " + it.want
		case "bool1":
			eval = evalBoolIs(it.key, true)
			expected = it.key + " = 1"
		case "min":
			eval = evalIntMin(it.key, it.minVal)
			expected = it.key + " >= " + it.want
		case "max":
			eval = evalIntMax(it.key, it.maxVal)
			expected = it.key + " <= " + it.want
		case "range":
			eval = evalIntRange(it.key, it.minVal, it.maxVal)
			expected = it.key + " = " + it.want
		}
		out = append(out, ControlSpec{
			ID:           it.id,
			Version:      "1",
			Domain:       it.domain,
			Severity:     it.sev,
			Title:        it.title,
			Expected:     expected,
			Explanation:  "Evaluates observed Linux host evidence for " + it.key + ".",
			Impact:       "Unenforced " + it.domain + " hardening increases local or network attack surface.",
			Remediation:  it.remediation,
			Verification: "Verify " + it.key + " against expected baseline value (" + expected + ").",
			References:   []string{it.ref},
			Limitations:  []string{"Evaluated from read-only local Linux procfs/sysfs/config telemetry within the invoking user's privileges."},
			MandatoryIn:  it.mandatory,
			Applicable:   app,
			Evaluate:     eval,
		})
	}
	return out
}

// linuxV3Catalog adds 128 genuinely distinct, evidence-backed Linux security
// controls (bringing Linux from 252 to 380 controls) backed by kernel.Collector
// and hardening.Collector with zero subprocess execution.
func linuxV3Catalog() []ControlSpec {
	const (
		refKernel  = "https://docs.kernel.org/admin-guide/sysctl/kernel.html"
		refNet     = "https://docs.kernel.org/networking/ip-sysctl.html"
		refSSH     = "https://man.openbsd.org/sshd_config"
		refPAM     = "https://man7.org/linux/man-pages/man5/pwquality.conf.5.html"
		refSystemd = "https://www.freedesktop.org/software/systemd/man/latest/systemd-system.conf.html"
		refAudit   = "https://man7.org/linux/man-pages/man7/audit.rules.7.html"
		refSudo    = "https://www.sudo.ws/docs/man/sudoers.man/"
	)
	return buildLinuxCompact([]linuxCompactSpec{
		// --- Kernel Hardening Sysctls (14: LASA-KRN-034..047) ---
		{"LASA-KRN-034", "kernel", "high", "Unprivileged userfaultfd is disabled", "vm.unprivileged_userfaultfd", "eq", "0", 0, 0, serverHardened, true, "Set vm.unprivileged_userfaultfd = 0 in /etc/sysctl.d/99-lasa.conf.", refKernel},
		{"LASA-KRN-035", "kernel", "medium", "Unprivileged io_uring system calls are restricted", "kernel.io_uring_disabled", "min", "1", 1, 0, hardenedOnly, true, "Set kernel.io_uring_disabled = 1 or 2 in /etc/sysctl.d/.", refKernel},
		{"LASA-KRN-036", "kernel", "medium", "Automatic loading of TTY line disciplines is disabled", "dev.tty.ldisc_autoload", "eq", "0", 0, 0, serverHardened, true, "Set dev.tty.ldisc_autoload = 0 in /etc/sysctl.d/.", refKernel},
		{"LASA-KRN-037", "kernel", "low", "Console Ctrl-Alt-Del immediate reboot is disabled", "kernel.ctrl-alt-del", "eq", "0", 0, 0, serverHardened, true, "Set kernel.ctrl-alt-del = 0 in /etc/sysctl.d/.", refKernel},
		{"LASA-KRN-038", "kernel", "low", "Kernel panic automatic reboot timer is configured", "kernel.panic", "min", "1", 1, 0, hardenedOnly, true, "Set kernel.panic = 10 in /etc/sysctl.d/.", refKernel},
		{"LASA-KRN-039", "kernel", "low", "Core dump filenames include the originating PID", "kernel.core_uses_pid", "eq", "1", 0, 0, hostBaselines, true, "Set kernel.core_uses_pid = 1 in /etc/sysctl.d/.", refKernel},
		{"LASA-KRN-040", "kernel", "low", "Kernel ftrace dynamic function tracing is disabled", "kernel.ftrace_enabled", "eq", "0", 0, 0, hardenedOnly, true, "Set kernel.ftrace_enabled = 0 on hardened hosts not requiring ftrace.", refKernel},
		{"LASA-KRN-041", "kernel", "low", "Kernel BPF runtime statistics collection is disabled", "kernel.bpf_stats_enabled", "eq", "0", 0, 0, hardenedOnly, true, "Set kernel.bpf_stats_enabled = 0 in /etc/sysctl.d/.", refKernel},
		{"LASA-KRN-042", "kernel", "medium", "Running kernel reports zero taint flags", "kernel.tainted", "eq", "0", 0, 0, serverHardened, true, "Remove unsigned, out-of-tree, or proprietary kernel modules and reboot.", refKernel},
		{"LASA-KRN-043", "kernel", "low", "Legacy 32-bit vsyscall ABI is disabled", "abi.vsyscall32", "eq", "0", 0, 0, hardenedOnly, true, "Set abi.vsyscall32 = 0 in /etc/sysctl.d/.", refKernel},
		{"LASA-KRN-044", "kernel", "high", "AppArmor restricts unprivileged user namespace creation", "kernel.apparmor_restrict_unprivileged_userns", "eq", "1", 0, 0, serverHardened, true, "Set kernel.apparmor_restrict_unprivileged_userns = 1 on AppArmor kernels.", refKernel},
		{"LASA-KRN-045", "kernel", "medium", "AppArmor restricts unconfined unprivileged processes", "kernel.apparmor_restrict_unprivileged_unconfined", "eq", "1", 0, 0, hardenedOnly, true, "Set kernel.apparmor_restrict_unprivileged_unconfined = 1 on supported kernels.", refKernel},
		{"LASA-KRN-046", "kernel", "medium", "AppArmor restricts unprivileged io_uring usage", "kernel.apparmor_restrict_unprivileged_io_uring", "eq", "1", 0, 0, hardenedOnly, true, "Set kernel.apparmor_restrict_unprivileged_io_uring = 1 on supported kernels.", refKernel},
		{"LASA-KRN-047", "kernel", "high", "Legacy TIOCSTI terminal input injection ioctl is disabled", "dev.tty.legacy_tiocsti", "eq", "0", 0, 0, serverHardened, true, "Set dev.tty.legacy_tiocsti = 0 in /etc/sysctl.d/.", refKernel},

		// --- Kernel Module Blacklists (14: LASA-KRN-048..061) ---
		{"LASA-KRN-048", "kernel", "low", "cramfs filesystem kernel module is disabled", "kernel.modprobe.cramfs_disabled", "bool1", "1", 0, 0, serverHardened, true, "Add 'install cramfs /bin/false' and 'blacklist cramfs' to /etc/modprobe.d/.", refKernel},
		{"LASA-KRN-049", "kernel", "low", "freevxfs filesystem kernel module is disabled", "kernel.modprobe.freevxfs_disabled", "bool1", "1", 0, 0, serverHardened, true, "Add 'install freevxfs /bin/false' and 'blacklist freevxfs' to /etc/modprobe.d/.", refKernel},
		{"LASA-KRN-050", "kernel", "low", "hfs filesystem kernel module is disabled", "kernel.modprobe.hfs_disabled", "bool1", "1", 0, 0, serverHardened, true, "Add 'install hfs /bin/false' and 'blacklist hfs' to /etc/modprobe.d/.", refKernel},
		{"LASA-KRN-051", "kernel", "low", "hfsplus filesystem kernel module is disabled", "kernel.modprobe.hfsplus_disabled", "bool1", "1", 0, 0, serverHardened, true, "Add 'install hfsplus /bin/false' and 'blacklist hfsplus' to /etc/modprobe.d/.", refKernel},
		{"LASA-KRN-052", "kernel", "low", "jffs2 filesystem kernel module is disabled", "kernel.modprobe.jffs2_disabled", "bool1", "1", 0, 0, serverHardened, true, "Add 'install jffs2 /bin/false' and 'blacklist jffs2' to /etc/modprobe.d/.", refKernel},
		{"LASA-KRN-053", "kernel", "low", "squashfs filesystem kernel module is disabled on servers without snaps", "kernel.modprobe.squashfs_disabled", "bool1", "1", 0, 0, hardenedOnly, true, "Add 'install squashfs /bin/false' where squashfs is unused.", refKernel},
		{"LASA-KRN-054", "kernel", "low", "udf filesystem kernel module is disabled", "kernel.modprobe.udf_disabled", "bool1", "1", 0, 0, serverHardened, true, "Add 'install udf /bin/false' and 'blacklist udf' to /etc/modprobe.d/.", refKernel},
		{"LASA-KRN-055", "kernel", "medium", "usb-storage kernel module is disabled on headless servers", "kernel.modprobe.usb_storage_disabled", "bool1", "1", 0, 0, hardenedOnly, true, "Add 'install usb-storage /bin/false' and 'blacklist usb-storage' to /etc/modprobe.d/.", refKernel},
		{"LASA-KRN-056", "kernel", "medium", "DCCP network protocol kernel module is disabled", "kernel.modprobe.dccp_disabled", "bool1", "1", 0, 0, serverHardened, true, "Add 'install dccp /bin/false' and 'blacklist dccp' to /etc/modprobe.d/.", refNet},
		{"LASA-KRN-057", "kernel", "medium", "SCTP network protocol kernel module is disabled", "kernel.modprobe.sctp_disabled", "bool1", "1", 0, 0, serverHardened, true, "Add 'install sctp /bin/false' and 'blacklist sctp' to /etc/modprobe.d/.", refNet},
		{"LASA-KRN-058", "kernel", "medium", "RDS network protocol kernel module is disabled", "kernel.modprobe.rds_disabled", "bool1", "1", 0, 0, serverHardened, true, "Add 'install rds /bin/false' and 'blacklist rds' to /etc/modprobe.d/.", refNet},
		{"LASA-KRN-059", "kernel", "medium", "TIPC network protocol kernel module is disabled", "kernel.modprobe.tipc_disabled", "bool1", "1", 0, 0, serverHardened, true, "Add 'install tipc /bin/false' and 'blacklist tipc' to /etc/modprobe.d/.", refNet},
		{"LASA-KRN-060", "kernel", "low", "FireWire DMA kernel module (firewire-core) is disabled", "kernel.modprobe.firewire_core_disabled", "bool1", "1", 0, 0, hardenedOnly, true, "Add 'install firewire-core /bin/false' and 'blacklist firewire-core' to /etc/modprobe.d/.", refKernel},
		{"LASA-KRN-061", "kernel", "low", "Thunderbolt DMA kernel module is disabled on servers", "kernel.modprobe.thunderbolt_disabled", "bool1", "1", 0, 0, hardenedOnly, true, "Add 'install thunderbolt /bin/false' and 'blacklist thunderbolt' where unused.", refKernel},

		// --- Network Stack IPv4/IPv6/TCP/ARP Sysctls (26: LASA-NET-019..044) ---
		{"LASA-NET-019", "network", "medium", "Default IPv4 interfaces reject secure ICMP redirects", "net.ipv4.conf.default.secure_redirects", "eq", "0", 0, 0, serverHardened, true, "Set net.ipv4.conf.default.secure_redirects = 0 in /etc/sysctl.d/.", refNet},
		{"LASA-NET-020", "network", "medium", "Default IPv4 interfaces do not send ICMP redirects", "net.ipv4.conf.default.send_redirects", "eq", "0", 0, 0, serverHardened, true, "Set net.ipv4.conf.default.send_redirects = 0 in /etc/sysctl.d/.", refNet},
		{"LASA-NET-021", "network", "low", "Default IPv4 interfaces log martian packets", "net.ipv4.conf.default.log_martians", "eq", "1", 0, 0, serverHardened, true, "Set net.ipv4.conf.default.log_martians = 1 in /etc/sysctl.d/.", refNet},
		{"LASA-NET-022", "network", "medium", "TCP RFC 1337 TIME-WAIT assassination protection is enabled", "net.ipv4.tcp_rfc1337", "eq", "1", 0, 0, serverHardened, true, "Set net.ipv4.tcp_rfc1337 = 1 in /etc/sysctl.d/.", refNet},
		{"LASA-NET-023", "network", "medium", "IPv4 ARP ignore restricts replies to target interface addresses", "net.ipv4.conf.all.arp_ignore", "min", "1", 1, 0, hardenedOnly, true, "Set net.ipv4.conf.all.arp_ignore = 1 in /etc/sysctl.d/.", refNet},
		{"LASA-NET-024", "network", "medium", "IPv4 ARP announce uses optimal local source address", "net.ipv4.conf.all.arp_announce", "min", "2", 2, 0, hardenedOnly, true, "Set net.ipv4.conf.all.arp_announce = 2 in /etc/sysctl.d/.", refNet},
		{"LASA-NET-025", "network", "medium", "IPv4 ARP filter prevents ARP flux across interfaces", "net.ipv4.conf.all.arp_filter", "eq", "1", 0, 0, hardenedOnly, true, "Set net.ipv4.conf.all.arp_filter = 1 in /etc/sysctl.d/.", refNet},
		{"LASA-NET-026", "network", "medium", "Gratuitous ARP packets are dropped to resist ARP spoofing", "net.ipv4.conf.all.drop_gratuitous_arp", "eq", "1", 0, 0, hardenedOnly, true, "Set net.ipv4.conf.all.drop_gratuitous_arp = 1 on fixed-network hosts.", refNet},
		{"LASA-NET-027", "network", "low", "IPv4 shared media assumption is disabled", "net.ipv4.conf.all.shared_media", "eq", "0", 0, 0, hardenedOnly, true, "Set net.ipv4.conf.all.shared_media = 0 in /etc/sysctl.d/.", refNet},
		{"LASA-NET-028", "network", "high", "IPv4 route_localnet is disabled on all interfaces (CVE-2020-8558)", "net.ipv4.conf.all.route_localnet", "eq", "0", 0, 0, serverHardened, true, "Set net.ipv4.conf.all.route_localnet = 0 in /etc/sysctl.d/.", refNet},
		{"LASA-NET-029", "network", "high", "IPv4 route_localnet is disabled on default interfaces", "net.ipv4.conf.default.route_localnet", "eq", "0", 0, 0, serverHardened, true, "Set net.ipv4.conf.default.route_localnet = 0 in /etc/sysctl.d/.", refNet},
		{"LASA-NET-030", "network", "low", "TCP SYN backlog queue is sized for SYN flood resilience (>= 1024)", "net.ipv4.tcp_max_syn_backlog", "min", "1024", 1024, 0, hardenedOnly, true, "Set net.ipv4.tcp_max_syn_backlog = 2048 in /etc/sysctl.d/.", refNet},
		{"LASA-NET-031", "network", "low", "TCP SYN-ACK retries are bounded (<= 3)", "net.ipv4.tcp_synack_retries", "max", "3", 0, 3, hardenedOnly, true, "Set net.ipv4.tcp_synack_retries = 2 in /etc/sysctl.d/.", refNet},
		{"LASA-NET-032", "network", "low", "TCP FIN timeout is bounded (<= 30s)", "net.ipv4.tcp_fin_timeout", "max", "30", 0, 30, hardenedOnly, true, "Set net.ipv4.tcp_fin_timeout = 15 in /etc/sysctl.d/.", refNet},
		{"LASA-NET-033", "network", "medium", "Default IPv6 interfaces reject ICMPv6 redirects", "net.ipv6.conf.default.accept_redirects", "eq", "0", 0, 0, serverHardened, true, "Set net.ipv6.conf.default.accept_redirects = 0 in /etc/sysctl.d/.", refNet},
		{"LASA-NET-034", "network", "medium", "Default IPv6 interfaces reject source-routed packets", "net.ipv6.conf.default.accept_source_route", "eq", "0", 0, 0, serverHardened, true, "Set net.ipv6.conf.default.accept_source_route = 0 in /etc/sysctl.d/.", refNet},
		{"LASA-NET-035", "network", "medium", "Default IPv6 interfaces reject router advertisements", "net.ipv6.conf.default.accept_ra", "eq", "0", 0, 0, hardenedOnly, true, "Set net.ipv6.conf.default.accept_ra = 0 on statically addressed hosts.", refNet},
		{"LASA-NET-036", "network", "medium", "IPv6 interfaces do not learn default routers from RA messages", "net.ipv6.conf.all.accept_ra_defrtr", "eq", "0", 0, 0, hardenedOnly, true, "Set net.ipv6.conf.all.accept_ra_defrtr = 0 in /etc/sysctl.d/.", refNet},
		{"LASA-NET-037", "network", "medium", "IPv6 interfaces ignore RA prefix information", "net.ipv6.conf.all.accept_ra_pinfo", "eq", "0", 0, 0, hardenedOnly, true, "Set net.ipv6.conf.all.accept_ra_pinfo = 0 in /etc/sysctl.d/.", refNet},
		{"LASA-NET-038", "network", "low", "IPv6 interfaces ignore RA router preferences", "net.ipv6.conf.all.accept_ra_rtr_pref", "eq", "0", 0, 0, hardenedOnly, true, "Set net.ipv6.conf.all.accept_ra_rtr_pref = 0 in /etc/sysctl.d/.", refNet},
		{"LASA-NET-039", "network", "medium", "IPv6 SLAAC autoconfiguration is disabled on all interfaces", "net.ipv6.conf.all.autoconf", "eq", "0", 0, 0, hardenedOnly, true, "Set net.ipv6.conf.all.autoconf = 0 in /etc/sysctl.d/.", refNet},
		{"LASA-NET-040", "network", "medium", "IPv6 SLAAC autoconfiguration is disabled on default interfaces", "net.ipv6.conf.default.autoconf", "eq", "0", 0, 0, hardenedOnly, true, "Set net.ipv6.conf.default.autoconf = 0 in /etc/sysctl.d/.", refNet},
		{"LASA-NET-041", "network", "low", "IPv6 maximum autoconfigured addresses per interface is bounded", "net.ipv6.conf.all.max_addresses", "max", "1", 0, 1, hardenedOnly, true, "Set net.ipv6.conf.all.max_addresses = 1 in /etc/sysctl.d/.", refNet},
		{"LASA-NET-042", "network", "low", "IPv6 temporary privacy extensions are preferred on workstations", "net.ipv6.conf.all.use_tempaddr", "min", "2", 2, 0, hardenedOnly, true, "Set net.ipv6.conf.all.use_tempaddr = 2 on client workstations.", refNet},
		{"LASA-NET-043", "network", "low", "ICMPv6 echo requests to anycast addresses are ignored", "net.ipv6.icmp.echo_ignore_anycast", "eq", "1", 0, 0, hardenedOnly, true, "Set net.ipv6.icmp.echo_ignore_anycast = 1 in /etc/sysctl.d/.", refNet},
		{"LASA-NET-044", "network", "low", "ICMPv6 echo requests to multicast addresses are ignored", "net.ipv6.icmp.echo_ignore_multicast", "eq", "1", 0, 0, hardenedOnly, true, "Set net.ipv6.icmp.echo_ignore_multicast = 1 in /etc/sysctl.d/.", refNet},

		// --- OpenSSH Deep Hardening (12: LASA-SSH-022..033) ---
		{"LASA-SSH-022", "ssh", "medium", "OpenSSH logs authentication events at VERBOSE or INFO level", "ssh.hardening.loglevel_verbose", "bool1", "1", 0, 0, serverHardened, false, "Set 'LogLevel VERBOSE' in /etc/ssh/sshd_config.", refSSH},
		{"LASA-SSH-023", "ssh", "medium", "OpenSSH bounds unauthenticated concurrent startups (MaxStartups <= 10:30:60)", "ssh.hardening.max_startups_bounded", "bool1", "1", 0, 0, serverHardened, false, "Set 'MaxStartups 10:30:60' in /etc/ssh/sshd_config.", refSSH},
		{"LASA-SSH-024", "ssh", "low", "OpenSSH disables pre-authentication compression (Compression no)", "ssh.hardening.compression_no", "bool1", "1", 0, 0, hardenedOnly, false, "Set 'Compression no' in /etc/ssh/sshd_config.", refSSH},
		{"LASA-SSH-025", "ssh", "medium", "OpenSSH limits unanswered client alive probes (ClientAliveCountMax <= 3)", "ssh.hardening.client_alive_count_max", "max", "3", 0, 3, serverHardened, false, "Set 'ClientAliveCountMax 3' (or stricter) in /etc/ssh/sshd_config.", refSSH},
		{"LASA-SSH-026", "ssh", "high", "OpenSSH ignores legacy .rhosts and .shosts files", "ssh.hardening.ignore_rhosts_yes", "bool1", "1", 0, 0, hostBaselines, false, "Set 'IgnoreRhosts yes' in /etc/ssh/sshd_config.", refSSH},
		{"LASA-SSH-027", "ssh", "medium", "OpenSSH disables Kerberos password authentication where unused", "ssh.hardening.kerberos_auth_no", "bool1", "1", 0, 0, serverHardened, false, "Set 'KerberosAuthentication no' in /etc/ssh/sshd_config.", refSSH},
		{"LASA-SSH-028", "ssh", "medium", "OpenSSH disables GSSAPI authentication where unused", "ssh.hardening.gssapi_auth_no", "bool1", "1", 0, 0, serverHardened, false, "Set 'GSSAPIAuthentication no' in /etc/ssh/sshd_config.", refSSH},
		{"LASA-SSH-029", "ssh", "medium", "OpenSSH integrates with PAM account and session controls", "ssh.hardening.use_pam_yes", "bool1", "1", 0, 0, serverHardened, false, "Set 'UsePAM yes' in /etc/ssh/sshd_config.", refSSH},
		{"LASA-SSH-030", "ssh", "medium", "OpenSSH disables all port/stream/X11 forwarding globally", "ssh.hardening.disable_forwarding_yes", "bool1", "1", 0, 0, hardenedOnly, false, "Set 'DisableForwarding yes' in /etc/ssh/sshd_config where forwarding is unused.", refSSH},
		{"LASA-SSH-031", "ssh", "low", "OpenSSH displays a legal authorization login banner", "ssh.hardening.banner_configured", "bool1", "1", 0, 0, serverHardened, false, "Configure 'Banner /etc/issue.net' in /etc/ssh/sshd_config.", refSSH},
		{"LASA-SSH-032", "ssh", "medium", "OpenSSH limits multiplexed sessions per connection (MaxSessions <= 4)", "ssh.hardening.max_sessions", "max", "4", 0, 4, serverHardened, false, "Set 'MaxSessions 4' in /etc/ssh/sshd_config.", refSSH},
		{"LASA-SSH-033", "ssh", "low", "OpenSSH enforces explicit session rekeying limits (RekeyLimit)", "ssh.hardening.rekey_limit_configured", "bool1", "1", 0, 0, hardenedOnly, false, "Set 'RekeyLimit 512M 1h' in /etc/ssh/sshd_config.", refSSH},

		// --- PAM / Password Quality / Faillock / Login Defs / Limits (16: LASA-AUTH-017..032) ---
		{"LASA-AUTH-017", "auth", "medium", "PAM pwquality enforces minimum password length >= 14", "auth.pwquality.minlen", "min", "14", 14, 0, serverHardened, false, "Set 'minlen = 14' in /etc/security/pwquality.conf.", refPAM},
		{"LASA-AUTH-018", "auth", "medium", "PAM pwquality requires at least 3 character classes", "auth.pwquality.minclass", "min", "3", 3, 0, serverHardened, false, "Set 'minclass = 3' or 'minclass = 4' in /etc/security/pwquality.conf.", refPAM},
		{"LASA-AUTH-019", "auth", "low", "PAM pwquality restricts consecutive repeated characters (1 to 3)", "auth.pwquality.maxrepeat", "range", "1..3", 1, 3, hardenedOnly, false, "Set 'maxrepeat = 3' in /etc/security/pwquality.conf. A value of 0 disables the check.", refPAM},
		{"LASA-AUTH-020", "auth", "low", "PAM pwquality restricts monotonic character sequences (1 to 3)", "auth.pwquality.maxsequence", "range", "1..3", 1, 3, hardenedOnly, false, "Set 'maxsequence = 3' in /etc/security/pwquality.conf. A value of 0 disables the check.", refPAM},
		{"LASA-AUTH-021", "auth", "medium", "PAM pwquality dictionary check is enabled", "auth.pwquality.dictcheck", "bool1", "1", 0, 0, serverHardened, false, "Set 'dictcheck = 1' in /etc/security/pwquality.conf.", refPAM},
		{"LASA-AUTH-022", "auth", "medium", "PAM pwquality enforces password checks rather than warn-only mode", "auth.pwquality.enforcing", "bool1", "1", 0, 0, serverHardened, false, "Set 'enforcing = 1' in /etc/security/pwquality.conf.", refPAM},
		{"LASA-AUTH-023", "auth", "low", "PAM pwquality rejects passwords containing the username", "auth.pwquality.usercheck", "bool1", "1", 0, 0, serverHardened, false, "Set 'usercheck = 1' in /etc/security/pwquality.conf.", refPAM},
		{"LASA-AUTH-024", "auth", "high", "PAM faillock locks accounts after 1 to 5 failed attempts", "auth.faillock.deny", "range", "1..5", 1, 5, serverHardened, false, "Set 'deny = 5' in /etc/security/faillock.conf. A value of 0 disables lockout.", refPAM},
		{"LASA-AUTH-025", "auth", "medium", "PAM faillock unlock interval is at least 600 seconds", "auth.faillock.unlock_time", "min", "600", 600, 0, serverHardened, false, "Set 'unlock_time = 900' in /etc/security/faillock.conf.", refPAM},
		{"LASA-AUTH-026", "auth", "medium", "PAM faillock enforces lockout policy for root account", "auth.faillock.even_deny_root", "bool1", "1", 0, 0, hardenedOnly, false, "Enable 'even_deny_root' in /etc/security/faillock.conf.", refPAM},
		{"LASA-AUTH-027", "auth", "low", "login.defs enforces minimum password age >= 1 day", "auth.login_defs.pass_min_days", "min", "1", 1, 0, serverHardened, false, "Set 'PASS_MIN_DAYS 1' in /etc/login.defs.", refPAM},
		{"LASA-AUTH-028", "auth", "medium", "login.defs enforces maximum password age <= 365 days", "auth.login_defs.pass_max_days", "max", "365", 0, 365, serverHardened, false, "Set 'PASS_MAX_DAYS 365' (or stricter) in /etc/login.defs.", refPAM},
		{"LASA-AUTH-029", "auth", "low", "login.defs warns users >= 7 days before password expiration", "auth.login_defs.pass_warn_age", "min", "7", 7, 0, serverHardened, false, "Set 'PASS_WARN_AGE 7' in /etc/login.defs.", refPAM},
		{"LASA-AUTH-030", "auth", "low", "login.defs enforces post-failure login delay >= 4 seconds (FAIL_DELAY)", "auth.login_defs.fail_delay", "min", "4", 4, 0, hardenedOnly, false, "Set 'FAIL_DELAY 4' in /etc/login.defs.", refPAM},
		{"LASA-AUTH-031", "auth", "high", "login.defs configures SHA512 or YESCRYPT password hashing", "auth.login_defs.strong_encrypt", "bool1", "1", 0, 0, hostBaselines, false, "Set 'ENCRYPT_METHOD YESCRYPT' or 'SHA512' in /etc/login.defs.", refPAM},
		{"LASA-AUTH-032", "auth", "medium", "PAM limits disables core dumps for all users (* hard core 0)", "auth.limits.hard_core_zero", "bool1", "1", 0, 0, serverHardened, false, "Add '* hard core 0' to /etc/security/limits.d/99-lasa.conf.", refPAM},

		// --- Systemd Daemon Hardening (14: LASA-SVC-019..032) ---
		{"LASA-SVC-019", "services", "medium", "systemd-coredump disables core dump storage (Storage=none)", "systemd.coredump.storage_none", "bool1", "1", 0, 0, serverHardened, true, "Set 'Storage=none' in /etc/systemd/coredump.conf.", refSystemd},
		{"LASA-SVC-020", "services", "medium", "systemd-coredump sets ProcessSizeMax=0", "systemd.coredump.process_size_zero", "bool1", "1", 0, 0, serverHardened, true, "Set 'ProcessSizeMax=0' in /etc/systemd/coredump.conf.", refSystemd},
		{"LASA-SVC-021", "services", "low", "systemd-journald splits per-user journal files by UID (SplitMode=uid)", "systemd.journald.split_mode_uid", "bool1", "1", 0, 0, hardenedOnly, true, "Set 'SplitMode=uid' in /etc/systemd/journald.conf.", refSystemd},
		{"LASA-SVC-022", "services", "low", "systemd-journald compresses large log entries (Compress=yes)", "systemd.journald.compress_yes", "bool1", "1", 0, 0, serverHardened, true, "Set 'Compress=yes' in /etc/systemd/journald.conf.", refSystemd},
		{"LASA-SVC-023", "services", "medium", "systemd-journald enables forward secure sealing or syslog forwarding", "systemd.journald.seal_or_forward", "bool1", "1", 0, 0, hardenedOnly, true, "Set 'Seal=yes' or 'ForwardToSyslog=yes' in /etc/systemd/journald.conf.", refSystemd},
		{"LASA-SVC-024", "services", "low", "systemd-journald bounds disk consumption via SystemMaxUse", "systemd.journald.max_use_set", "bool1", "1", 0, 0, serverHardened, true, "Configure 'SystemMaxUse=' in /etc/systemd/journald.conf.", refSystemd},
		{"LASA-SVC-025", "services", "medium", "systemd-resolved enables DNSSEC validation", "systemd.resolved.dnssec_enabled", "bool1", "1", 0, 0, hardenedOnly, true, "Set 'DNSSEC=yes' or 'DNSSEC=allow-downgrade' in /etc/systemd/resolved.conf.", refSystemd},
		{"LASA-SVC-026", "services", "high", "systemd-resolved disables LLMNR multicast name resolution", "systemd.resolved.llmnr_no", "bool1", "1", 0, 0, serverHardened, true, "Set 'LLMNR=no' in /etc/systemd/resolved.conf.", refSystemd},
		{"LASA-SVC-027", "services", "medium", "systemd-resolved disables mDNS multicast name resolution", "systemd.resolved.mdns_no", "bool1", "1", 0, 0, serverHardened, true, "Set 'MulticastDNS=no' in /etc/systemd/resolved.conf.", refSystemd},
		{"LASA-SVC-028", "services", "low", "systemd-resolved enables DNS-over-TLS", "systemd.resolved.dot_enabled", "bool1", "1", 0, 0, hardenedOnly, true, "Set 'DNSOverTLS=opportunistic' or 'yes' in /etc/systemd/resolved.conf.", refSystemd},
		{"LASA-SVC-029", "services", "low", "systemd disables Ctrl-Alt-Del burst reboot action", "systemd.system.ctrl_alt_del_none", "bool1", "1", 0, 0, serverHardened, true, "Set 'CtrlAltDelBurstAction=none' in /etc/systemd/system.conf.", refSystemd},
		{"LASA-SVC-030", "services", "medium", "systemd disables manager core dumping (DumpCore=no)", "systemd.system.dump_core_no", "bool1", "1", 0, 0, serverHardened, true, "Set 'DumpCore=no' in /etc/systemd/system.conf.", refSystemd},
		{"LASA-SVC-031", "services", "medium", "systemd sets DefaultLimitCORE=0 for all managed services", "systemd.system.default_limit_core_zero", "bool1", "1", 0, 0, serverHardened, true, "Set 'DefaultLimitCORE=0' in /etc/systemd/system.conf.", refSystemd},
		{"LASA-SVC-032", "services", "low", "systemd-logind configures session idle lock or process cleanup", "systemd.logind.idle_or_kill_configured", "bool1", "1", 0, 0, hardenedOnly, true, "Configure 'KillUserProcesses=yes' or 'IdleAction=lock' in /etc/systemd/logind.conf.", refSystemd},

		// --- Granular Auditd Rule Coverage (12: LASA-LOG-011..022) ---
		{"LASA-LOG-011", "logging", "medium", "auditd rules monitor system date and time modification events", "audit.rule.time_change", "bool1", "1", 0, 0, serverHardened, true, "Add audit rules for adjtimex, settimeofday, clock_settime, and /etc/localtime.", refAudit},
		{"LASA-LOG-012", "logging", "high", "auditd rules monitor user and group identity database changes", "audit.rule.identity", "bool1", "1", 0, 0, serverHardened, true, "Add audit watches on /etc/passwd, /etc/shadow, /etc/group, and /etc/gshadow.", refAudit},
		{"LASA-LOG-013", "logging", "medium", "auditd rules monitor system network environment changes", "audit.rule.network_env", "bool1", "1", 0, 0, serverHardened, true, "Add audit rules for sethostname, setdomainname, and /etc/hosts.", refAudit},
		{"LASA-LOG-014", "logging", "medium", "auditd rules monitor MAC policy (SELinux/AppArmor) changes", "audit.rule.mac_policy", "bool1", "1", 0, 0, serverHardened, true, "Add audit watches on /etc/apparmor/ and /etc/selinux/.", refAudit},
		{"LASA-LOG-015", "logging", "medium", "auditd rules monitor login and logout failure records", "audit.rule.logins", "bool1", "1", 0, 0, serverHardened, true, "Add audit watches on /var/log/faillog, /var/log/lastlog, and /var/run/faillock.", refAudit},
		{"LASA-LOG-016", "logging", "medium", "auditd rules monitor session initiation records (utmp/wtmp/btmp)", "audit.rule.session", "bool1", "1", 0, 0, serverHardened, true, "Add audit watches on /var/run/utmp, /var/log/wtmp, and /var/log/btmp.", refAudit},
		{"LASA-LOG-017", "logging", "medium", "auditd rules monitor discretionary access control permission modifications", "audit.rule.perm_mod", "bool1", "1", 0, 0, serverHardened, true, "Add audit rules for chmod, fchmod, chown, fchown, and setxattr syscalls.", refAudit},
		{"LASA-LOG-018", "logging", "medium", "auditd rules monitor unsuccessful unauthorized file access (EACCES/EPERM)", "audit.rule.unauth_access", "bool1", "1", 0, 0, serverHardened, true, "Add audit rules capturing EACCES and EPERM file-open failures.", refAudit},
		{"LASA-LOG-019", "logging", "medium", "auditd rules monitor filesystem mount operations", "audit.rule.mounts", "bool1", "1", 0, 0, serverHardened, true, "Add audit rules monitoring the mount syscall for non-system UIDs.", refAudit},
		{"LASA-LOG-020", "logging", "medium", "auditd rules monitor file deletion and rename events", "audit.rule.deletions", "bool1", "1", 0, 0, hardenedOnly, true, "Add audit rules for unlink, unlinkat, rename, and renameat syscalls.", refAudit},
		{"LASA-LOG-021", "logging", "high", "auditd rules monitor /etc/sudoers and /etc/sudoers.d changes", "audit.rule.sudoers", "bool1", "1", 0, 0, serverHardened, true, "Add audit watches on /etc/sudoers and /etc/sudoers.d.", refAudit},
		{"LASA-LOG-022", "logging", "high", "auditd rules monitor kernel module loading and unloading", "audit.rule.modules", "bool1", "1", 0, 0, serverHardened, true, "Add audit rules for init_module, finit_module, and delete_module syscalls.", refAudit},

		// --- Mounts, Critical /etc Perms, Sudo Deep, TLS, Package Supply Chain (20) ---
		{"LASA-MNT-009", "storage", "low", "/var is mounted on a separate filesystem", "mount.var.separate", "bool1", "1", 0, 0, hardenedOnly, true, "Provision a dedicated partition for /var with nodev.", refKernel},
		{"LASA-MNT-010", "storage", "low", "/var/log is mounted on a separate filesystem", "mount.var_log.separate", "bool1", "1", 0, 0, hardenedOnly, true, "Provision a dedicated partition for /var/log.", refKernel},
		{"LASA-MNT-011", "storage", "medium", "/var/log separate mount includes nodev, nosuid, and noexec", "mount.var_log.hardened_opts", "bool1", "1", 0, 0, serverHardened, true, "Add nodev,nosuid,noexec to /var/log in /etc/fstab and remount.", refKernel},
		{"LASA-MNT-012", "storage", "medium", "/home separate mount includes nosuid", "mount.home.nosuid", "bool1", "1", 0, 0, serverHardened, true, "Add nosuid to /home in /etc/fstab and remount.", refKernel},
		{"LASA-MNT-013", "storage", "medium", "/boot separate mount includes nodev and nosuid", "mount.boot.nodev_nosuid", "bool1", "1", 0, 0, serverHardened, true, "Add nodev,nosuid to /boot in /etc/fstab and remount.", refKernel},
		{"LASA-MNT-014", "storage", "low", "/var/log/audit is mounted on a dedicated filesystem", "mount.var_log_audit.separate", "bool1", "1", 0, 0, hardenedOnly, true, "Provision a dedicated partition for /var/log/audit.", refAudit},

		{"LASA-FS-007", "filesystem", "high", "/etc/passwd- backup file is owned by root and mode 0644 or stricter", "fs.etc_passwd_backup.perm_valid", "bool1", "1", 0, 0, allBaselines, false, "Run 'chown root:root /etc/passwd- && chmod 0644 /etc/passwd-'.", refPAM},
		{"LASA-FS-008", "filesystem", "critical", "/etc/shadow- backup file is owned by root and not world-accessible", "fs.etc_shadow_backup.perm_valid", "bool1", "1", 0, 0, allBaselines, false, "Run 'chown root:shadow /etc/shadow- && chmod 0640 /etc/shadow-' (or 0000 on RHEL).", refPAM},
		{"LASA-FS-009", "filesystem", "high", "/etc/group- backup file is owned by root and mode 0644 or stricter", "fs.etc_group_backup.perm_valid", "bool1", "1", 0, 0, allBaselines, false, "Run 'chown root:root /etc/group- && chmod 0644 /etc/group-'.", refPAM},
		{"LASA-FS-010", "filesystem", "low", "/etc/issue login banner file is owned by root and mode 0644 or stricter", "fs.etc_issue.perm_valid", "bool1", "1", 0, 0, serverHardened, false, "Run 'chown root:root /etc/issue && chmod 0644 /etc/issue'.", refPAM},
		{"LASA-FS-011", "filesystem", "medium", "/etc/crontab is owned by root and mode 0600 or stricter", "fs.etc_crontab.perm_valid", "bool1", "1", 0, 0, serverHardened, false, "Run 'chown root:root /etc/crontab && chmod 0600 /etc/crontab'.", refPAM},
		{"LASA-FS-012", "filesystem", "medium", "/etc/cron.d is owned by root and mode 0700 or stricter", "fs.etc_cron_d.perm_valid", "bool1", "1", 0, 0, serverHardened, false, "Run 'chown root:root /etc/cron.d && chmod 0700 /etc/cron.d'.", refPAM},

		{"LASA-SUDO-013", "sudo", "medium", "sudo limits password authentication retries (Defaults passwd_tries <= 3)", "sudo.passwd_tries_bounded", "bool1", "1", 0, 0, serverHardened, false, "Set 'Defaults passwd_tries=3' in /etc/sudoers via visudo.", refSudo},
		{"LASA-SUDO-014", "sudo", "low", "sudo enables session I/O logging (Defaults log_input or log_output)", "sudo.log_io_enabled", "bool1", "1", 0, 0, hardenedOnly, false, "Add 'Defaults log_output' to /etc/sudoers via visudo.", refSudo},
		{"LASA-SUDO-015", "sudo", "medium", "sudo authentication credential cache timeout is <= 15 minutes", "sudo.timestamp_timeout_min", "max", "15", 0, 15, serverHardened, false, "Set 'Defaults timestamp_timeout=5' (<= 15) in /etc/sudoers.", refSudo},

		{"LASA-TLS-004", "tls", "high", "System OpenSSL configuration enforces MinProtocol >= TLSv1.2", "tls.openssl.min_protocol_hardened", "bool1", "1", 0, 0, serverHardened, false, "Configure 'MinProtocol = TLSv1.2' in /etc/ssl/openssl.cnf.", "https://www.openssl.org/docs/manmaster/man5/config.html"},
		{"LASA-TLS-005", "tls", "high", "System-wide crypto-policy is not set to LEGACY", "tls.crypto_policy.not_legacy", "bool1", "1", 0, 0, serverHardened, false, "Run 'update-crypto-policies --set DEFAULT' (or FUTURE).", "https://docs.redhat.com/en/documentation/red_hat_enterprise_linux/9/html/security_hardening/using-the-system-wide-cryptographic-policies_security-hardening"},
		{"LASA-TLS-006", "tls", "high", "System CA trust anchor directory is owned by root and non-world-writable", "tls.ca_trust_dir.perm_valid", "bool1", "1", 0, 0, hostBaselines, false, "Ensure /etc/ssl/certs and /etc/pki/tls/certs are owned by root and mode 0755.", "https://www.openssl.org/docs/manmaster/man5/config.html"},

		{"LASA-PKG-007", "packages", "high", "Package manager enforces GPG checks on local packages and blocks insecure downgrades", "pkg.localpkg_gpgcheck", "bool1", "1", 0, 0, hostBaselines, false, "Set localpkg_gpgcheck=1 in /etc/dnf/dnf.conf or disable APT AllowDowngradeToInsecureRepositories.", "https://wiki.debian.org/SecureApt"},
		{"LASA-PKG-008", "packages", "medium", "Deprecated global /etc/apt/trusted.gpg keyring is not used", "pkg.no_legacy_apt_trusted_gpg", "bool1", "1", 0, 0, serverHardened, false, "Migrate APT repository keys out of /etc/apt/trusted.gpg into per-repo signed-by keyrings under /etc/apt/keyrings/.", "https://wiki.debian.org/DebianRepository/UseThirdParty"},
	})
}
