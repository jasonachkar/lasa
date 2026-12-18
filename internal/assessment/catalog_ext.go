package assessment

import (
	"fmt"
	"strings"

	"github.com/jasonachkar/lasa/internal/domain"
)

func extendedCatalog() []ControlSpec {
	return []ControlSpec{
		// =====================================================================
		// EXTENDED KERNEL EXPLOIT MITIGATIONS
		// =====================================================================
		{
			ID: "LASA-KRN-021", Version: "1", Domain: "kernel", Severity: "medium",
			Title:        "No unsigned or out-of-tree kernel modules loaded",
			Expected:     "kernel.unsigned_modules_count = 0 AND kernel.out_of_tree_modules_count = 0",
			Explanation:  "Inspects /proc/modules flags (O = out-of-tree, E = unsigned) and kernel taint indicators.",
			Impact:       "Unsigned or out-of-tree modules bypass kernel module trust verification and expand ring-0 attack surface.",
			Remediation:  "Remove untrusted out-of-tree kernel modules and enable kernel module signature enforcement.",
			Verification: "cat /proc/sys/kernel/tainted && grep -E '\\([A-Z]*[OE]' /proc/modules || true",
			References:   []string{"https://docs.kernel.org/admin-guide/tainted-kernels.html"},
			MandatoryIn:  hardenedOnly, Applicable: appNativeHost,
			Evaluate: func(ctx *EvalContext) evalOutcome {
				un, okU, _ := ctx.obsInt("kernel.unsigned_modules_count")
				oot, okO, _ := ctx.obsInt("kernel.out_of_tree_modules_count")
				if !okU || !okO {
					return evalOutcome{Status: domain.ControlUnknown, Actual: "not collected", Reason: "/proc/modules was not observed", Confidence: "low"}
				}
				if un == 0 && oot == 0 {
					return evalOutcome{Status: domain.ControlPass, Actual: "unsigned=0 out_of_tree=0", Reason: "no unsigned or out-of-tree kernel modules observed", Confidence: "high"}
				}
				return evalOutcome{Status: domain.ControlFail, Actual: fmt.Sprintf("unsigned=%d out_of_tree=%d", un, oot), Reason: "unsigned or out-of-tree kernel modules are loaded", Confidence: "high"}
			},
		},
		{
			ID: "LASA-KRN-022", Version: "1", Domain: "kernel", Severity: "medium",
			Title:        "Kernel build enforces strict kernel and module RWX memory protections",
			Expected:     "CONFIG_STRICT_KERNEL_RWX=y AND CONFIG_STRICT_MODULE_RWX=y",
			Explanation:  "Verifies compile-time kernel configuration from /proc/config.gz or /boot/config-<release> for W^X kernel and module page tables.",
			Impact:       "Without strict RWX protections, kernel memory corruption can directly overwrite executable kernel text.",
			Remediation:  "Use a distribution kernel compiled with CONFIG_STRICT_KERNEL_RWX=y and CONFIG_STRICT_MODULE_RWX=y.",
			Verification: "grep -E 'CONFIG_STRICT_(KERNEL|MODULE)_RWX' /boot/config-$(uname -r)",
			References:   []string{"https://docs.kernel.org/security/self-protection.html"},
			MandatoryIn:  hardenedOnly, Applicable: appNativeHost,
			Evaluate: func(ctx *EvalContext) evalOutcome {
				k, okK, _ := ctx.obsBool("kernel.build.strict_kernel_rwx")
				m, okM, _ := ctx.obsBool("kernel.build.strict_module_rwx")
				if !okK || !okM {
					return evalOutcome{Status: domain.ControlUnknown, Actual: "kernel build config unavailable", Reason: "neither /proc/config.gz nor /boot/config-* was readable", Confidence: "low"}
				}
				if k && m {
					return evalOutcome{Status: domain.ControlPass, Actual: "strict_kernel_rwx=1 strict_module_rwx=1", Reason: "kernel compiled with strict kernel and module RWX protections", Confidence: "high"}
				}
				return evalOutcome{Status: domain.ControlFail, Actual: fmt.Sprintf("strict_kernel_rwx=%t strict_module_rwx=%t", k, m), Reason: "kernel build lacks strict kernel or module RWX protection", Confidence: "high"}
			},
		},
		{
			ID: "LASA-KRN-023", Version: "1", Domain: "kernel", Severity: "medium",
			Title:        "Kernel build enables KASLR and strong stack protector",
			Expected:     "CONFIG_RANDOMIZE_BASE=y AND CONFIG_STACKPROTECTOR_STRONG=y",
			Explanation:  "Checks kernel build configuration for kernel address space layout randomization and strong stack canaries.",
			Impact:       "Missing KASLR or stack protector simplifies kernel memory exploitation.",
			Remediation:  "Run a supported vendor kernel built with CONFIG_RANDOMIZE_BASE=y and CONFIG_STACKPROTECTOR_STRONG=y.",
			Verification: "grep -E 'CONFIG_(RANDOMIZE_BASE|STACKPROTECTOR_STRONG)' /boot/config-$(uname -r)",
			References:   []string{"https://docs.kernel.org/security/self-protection.html"},
			MandatoryIn:  hardenedOnly, Applicable: appNativeHost,
			Evaluate: func(ctx *EvalContext) evalOutcome {
				k, okK, _ := ctx.obsBool("kernel.build.kaslr")
				s, okS, _ := ctx.obsBool("kernel.build.stackprotector_strong")
				if !okK || !okS {
					return evalOutcome{Status: domain.ControlUnknown, Actual: "kernel build config unavailable", Reason: "kernel build config was not readable", Confidence: "low"}
				}
				if k && s {
					return evalOutcome{Status: domain.ControlPass, Actual: "kaslr=1 stackprotector_strong=1", Reason: "kernel compiled with KASLR and strong stack protector", Confidence: "high"}
				}
				return evalOutcome{Status: domain.ControlFail, Actual: fmt.Sprintf("kaslr=%t stackprotector_strong=%t", k, s), Reason: "kernel build lacks KASLR or strong stack protector", Confidence: "high"}
			},
		},
		{
			ID: "LASA-KRN-024", Version: "1", Domain: "kernel", Severity: "low",
			Title:        "Kernel build enables hardened usercopy bounds checking",
			Expected:     "CONFIG_HARDENED_USERCOPY=y",
			Explanation:  "Checks compile-time CONFIG_HARDENED_USERCOPY to harden copy_to_user/copy_from_user boundaries.",
			Impact:       "Without hardened usercopy, kernel heap leaks and out-of-bounds copies across slab objects are easier to exploit.",
			Remediation:  "Use a kernel compiled with CONFIG_HARDENED_USERCOPY=y.",
			Verification: "grep CONFIG_HARDENED_USERCOPY /boot/config-$(uname -r)",
			References:   []string{"https://docs.kernel.org/security/self-protection.html"},
			MandatoryIn:  hardenedOnly, Applicable: appNativeHost,
			Evaluate: evalBoolIs("kernel.build.hardened_usercopy", true),
		},
		{
			ID: "LASA-KRN-025", Version: "1", Domain: "kernel", Severity: "low",
			Title:        "IOMMU DMA isolation active on physical host",
			Expected:     "kernel.iommu_enabled = 1",
			Explanation:  "Checks /sys/kernel/iommu_groups for active hardware IOMMU isolation against rogue PCI/Thunderbolt DMA.",
			Impact:       "Without IOMMU protection, physically attached PCIe or Thunderbolt devices can perform unrestricted DMA.",
			Remediation:  "Enable VT-d / AMD-Vi in firmware and boot with intel_iommu=on or amd_iommu=on and iommu=force where supported.",
			Verification: "ls /sys/kernel/iommu_groups",
			References:   []string{"https://docs.kernel.org/admin-guide/kernel-parameters.html"},
			MandatoryIn:  hardenedOnly, Applicable: appNativeHost,
			Evaluate: evalBoolIs("kernel.iommu_enabled", true),
		},

		// =====================================================================
		// EXTENDED AUTHENTICATION & PAM STACK CONTROLS
		// =====================================================================
		{
			ID: "LASA-AUTH-013", Version: "1", Domain: "auth", Severity: "critical",
			Title:        "Recursive PAM authentication stack prohibits nullok empty-password login",
			Expected:     "auth.pam_nullok_present = 0",
			Explanation:  "Walks /etc/pam.d auth entrypoints across @include, include, and substack directives to detect nullok or nullok_secure.",
			Impact:       "PAM nullok allows local or remote authentication for accounts with blank passwords.",
			Remediation:  "Remove nullok and nullok_secure from all active PAM auth configuration files.",
			Verification: "grep -rnE 'nullok' /etc/pam.d/",
			References:   []string{"https://man7.org/linux/man-pages/man8/pam_unix.8.html"},
			MandatoryIn:  allBaselines, Applicable: appNotContainer,
			Evaluate: evalBoolIs("auth.pam_nullok_present", false),
		},
		{
			ID: "LASA-AUTH-014", Version: "1", Domain: "auth", Severity: "high",
			Title:        "SSSD LDAP identity integration enforces TLS certificate verification",
			Expected:     "auth.sssd_ldap_tls_weak = 0",
			Explanation:  "Checks /etc/sssd/sssd.conf for insecure ldap_tls_reqcert=never/allow or ldap_id_use_start_tls=false.",
			Impact:       "Disabled LDAP TLS verification allows credential interception or directory spoofing.",
			Remediation:  "Configure ldap_tls_reqcert = demand and ldaps:// or ldap_id_use_start_tls = true in /etc/sssd/sssd.conf.",
			Verification: "grep -iE 'ldap_tls_reqcert|ldap_id_use_start_tls' /etc/sssd/sssd.conf",
			References:   []string{"https://sssd.io/docs/"},
			MandatoryIn:  allBaselines,
			Applicable: func(c *EvalContext) (bool, string) {
				if v, ok, _ := c.obsBool("auth.sssd_configured"); !ok || !v {
					return false, "SSSD is not configured on this system"
				}
				return true, ""
			},
			Evaluate: evalBoolIs("auth.sssd_ldap_tls_weak", false),
		},
		{
			ID: "LASA-AUTH-015", Version: "1", Domain: "auth", Severity: "high",
			Title:        "Kerberos host keytab permissions restricted to root (0600)",
			Expected:     "auth.krb5_keytab_unsafe_perms = 0",
			Explanation:  "Verifies /etc/krb5.keytab ownership and mode bits without reading keytab contents.",
			Impact:       "Readable Kerberos host keytabs allow impersonating the host principal across the realm.",
			Remediation:  "Run: chown root:root /etc/krb5.keytab && chmod 0600 /etc/krb5.keytab",
			Verification: "stat -c '%U:%G %a' /etc/krb5.keytab",
			References:   []string{"https://web.mit.edu/kerberos/krb5-latest/doc/"},
			MandatoryIn:  allBaselines,
			Applicable: func(c *EvalContext) (bool, string) {
				if v, ok, _ := c.obsBool("auth.krb5_keytab_present"); !ok || !v {
					return false, "no /etc/krb5.keytab present"
				}
				return true, ""
			},
			Evaluate: evalBoolIs("auth.krb5_keytab_unsafe_perms", false),
		},
		{
			ID: "LASA-AUTH-016", Version: "1", Domain: "auth", Severity: "medium",
			Title:        "Default skeleton directory /etc/skel is root-owned and non-writable by others",
			Expected:     "auth.skel_unsafe_perms = 0",
			Explanation:  "Ensures /etc/skel is owned by root and not group- or world-writable.",
			Impact:       "A writable /etc/skel allows planting malicious shell initialization scripts copied into every newly created user's home directory.",
			Remediation:  "Run: chown root:root /etc/skel && chmod 0755 /etc/skel",
			Verification: "stat -c '%U:%G %a' /etc/skel",
			References:   []string{"https://man7.org/linux/man-pages/man8/useradd.8.html"},
			MandatoryIn:  serverHardened, Applicable: appNotContainer,
			Evaluate: evalBoolIs("auth.skel_unsafe_perms", false),
		},

		// =====================================================================
		// EXTENDED OPENSSH CONTROLS
		// =====================================================================
		{
			ID: "LASA-SSH-017", Version: "1", Domain: "ssh", Severity: "medium",
			Title:        "OpenSSH server disables SSH agent forwarding",
			Expected:     "ssh.allow_agent_forwarding = no",
			Explanation:  "Checks effective AllowAgentForwarding directive in sshd_config.",
			Impact:       "SSH agent forwarding exposes the user's forwarded agent socket to root or compromised processes on jump hosts.",
			Remediation:  "Set 'AllowAgentForwarding no' in /etc/ssh/sshd_config and reload sshd.",
			Verification: "sshd -T | grep -i allowagentforwarding",
			References:   []string{"https://man.openbsd.org/sshd_config#AllowAgentForwarding"},
			MandatoryIn:  hardenedOnly, Applicable: appSSHInstalled,
			Evaluate: evalEq("ssh.allow_agent_forwarding", "no"),
		},
		{
			ID: "LASA-SSH-018", Version: "1", Domain: "ssh", Severity: "medium",
			Title:        "OpenSSH server disables PermitTunnel and GatewayPorts",
			Expected:     "ssh.permit_tunnel = no AND ssh.gateway_ports = no",
			Explanation:  "Ensures SSH does not expose tun/tap layer-2/3 tunnels or externally bound forwarded ports.",
			Impact:       "Permitting SSH tunnels or gateway ports bypasses network segmentation and firewall boundaries.",
			Remediation:  "Set 'PermitTunnel no' and 'GatewayPorts no' in /etc/ssh/sshd_config.",
			Verification: "sshd -T | grep -iE 'permittunnel|gatewayports'",
			References:   []string{"https://man.openbsd.org/sshd_config#PermitTunnel"},
			MandatoryIn:  serverHardened, Applicable: appSSHInstalled,
			Evaluate: func(ctx *EvalContext) evalOutcome {
				pt := strings.ToLower(ctx.obsVal("ssh.permit_tunnel"))
				gp := strings.ToLower(ctx.obsVal("ssh.gateway_ports"))
				if pt == "" || gp == "" {
					return evalOutcome{Status: domain.ControlUnknown, Actual: "not collected", Reason: "PermitTunnel/GatewayPorts not observed", Confidence: "low"}
				}
				if pt == "no" && gp == "no" {
					return evalOutcome{Status: domain.ControlPass, Actual: "PermitTunnel=no GatewayPorts=no", Reason: "SSH tunneling and gateway port binding are disabled", Confidence: "high"}
				}
				return evalOutcome{Status: domain.ControlFail, Actual: fmt.Sprintf("PermitTunnel=%s GatewayPorts=%s", pt, gp), Reason: "SSH permits tunnel devices or gateway port forwarding", Confidence: "high"}
			},
		},
		{
			ID: "LASA-SSH-019", Version: "1", Domain: "ssh", Severity: "high",
			Title:        "OpenSSH server enforces StrictModes yes",
			Expected:     "ssh.strict_modes = yes",
			Explanation:  "StrictModes instructs sshd to verify ownership and permissions of user home directories and authorized_keys before accepting authentication.",
			Impact:       "Disabling StrictModes allows login even when authorized_keys or home directories are writable by other users.",
			Remediation:  "Set 'StrictModes yes' in /etc/ssh/sshd_config.",
			Verification: "sshd -T | grep -i strictmodes",
			References:   []string{"https://man.openbsd.org/sshd_config#StrictModes"},
			MandatoryIn:  allBaselines, Applicable: appSSHInstalled,
			Evaluate: evalEq("ssh.strict_modes", "yes"),
		},
		{
			ID: "LASA-SSH-020", Version: "1", Domain: "ssh", Severity: "high",
			Title:        "OpenSSH AuthorizedKeysCommand binary is root-owned and non-writable",
			Expected:     "ssh.authorized_keys_command_unsafe = 0",
			Explanation:  "Verifies file ownership and permissions of any configured AuthorizedKeysCommand helper without executing it.",
			Impact:       "A writable AuthorizedKeysCommand binary enables arbitrary SSH key injection and root command execution during login.",
			Remediation:  "Ensure the AuthorizedKeysCommand binary is owned by root:root with mode 0755 or stricter.",
			Verification: "stat -c '%U:%G %a' <AuthorizedKeysCommand-path>",
			References:   []string{"https://man.openbsd.org/sshd_config#AuthorizedKeysCommand"},
			MandatoryIn:  allBaselines,
			Applicable: func(c *EvalContext) (bool, string) {
				if c.obsVal("ssh.authorized_keys_command") == "" {
					return false, "AuthorizedKeysCommand is not configured"
				}
				return true, ""
			},
			Evaluate: evalBoolIs("ssh.authorized_keys_command_unsafe", false),
		},
		{
			ID: "LASA-SSH-021", Version: "1", Domain: "ssh", Severity: "medium",
			Title:        "System-wide SSH client config enforces host key verification",
			Expected:     "ssh.client_weak_trust_count = 0",
			Explanation:  "Inspects /etc/ssh/ssh_config for global StrictHostKeyChecking=no, UserKnownHostsFile=/dev/null, or ForwardAgent=yes.",
			Impact:       "Disabling SSH host key checks exposes outbound SSH sessions to active MITM interception.",
			Remediation:  "Remove StrictHostKeyChecking no, UserKnownHostsFile /dev/null, and global ForwardAgent yes from /etc/ssh/ssh_config.",
			Verification: "grep -iE 'StrictHostKeyChecking|UserKnownHostsFile|ForwardAgent' /etc/ssh/ssh_config",
			References:   []string{"https://man.openbsd.org/ssh_config"},
			MandatoryIn:  serverHardened, Applicable: appNotContainer,
			Evaluate: evalZero("ssh.client_weak_trust_count"),
		},

		// =====================================================================
		// EXTENDED PRIVILEGE MANAGEMENT (DOAS, POLKIT, DBUS, ADMIN GROUPS)
		// =====================================================================
		{
			ID: "LASA-SUDO-009", Version: "1", Domain: "sudo", Severity: "high",
			Title:        "OpenDoas configuration has no unrestricted passwordless root rules",
			Expected:     "priv.doas_nopass_unrestricted = 0",
			Explanation:  "Audits /etc/doas.conf for 'permit nopass' rules lacking explicit 'cmd' restrictions.",
			Impact:       "Unrestricted passwordless doas rules allow any compromised user session to become root without authentication.",
			Remediation:  "Remove 'nopass' or restrict rules to specific commands in /etc/doas.conf.",
			Verification: "cat /etc/doas.conf",
			References:   []string{"https://man.openbsd.org/doas.conf"},
			MandatoryIn:  allBaselines,
			Applicable: func(c *EvalContext) (bool, string) {
				if v, ok, _ := c.obsBool("priv.doas_installed"); !ok || !v {
					return false, "/etc/doas.conf is not present"
				}
				return true, ""
			},
			Evaluate: evalZero("priv.doas_nopass_unrestricted"),
		},
		{
			ID: "LASA-SUDO-010", Version: "1", Domain: "sudo", Severity: "high",
			Title:        "Polkit rules are root-owned, non-writable, and free of unconditional Result.YES bypasses",
			Expected:     "priv.polkit_writable_rules = 0 AND priv.polkit_unconditional_allow = 0",
			Explanation:  "Checks file ownership, permissions, and static policy patterns in /etc/polkit-1/rules.d without executing JavaScript.",
			Impact:       "Writable or overly permissive Polkit rules allow unprivileged local users to execute privileged administrative actions without authentication.",
			Remediation:  "Restrict Polkit rules to root:root 0644 and scope Result.YES rules to explicit subject groups and actions.",
			Verification: "ls -la /etc/polkit-1/rules.d/",
			References:   []string{"https://www.freedesktop.org/software/polkit/docs/latest/polkit.8.html"},
			MandatoryIn:  allBaselines,
			Applicable: func(c *EvalContext) (bool, string) {
				if n, ok, _ := c.obsInt("priv.polkit_rules_count"); !ok || n == 0 {
					return false, "no Polkit rules observed"
				}
				return true, ""
			},
			Evaluate: func(ctx *EvalContext) evalOutcome {
				w, okW, _ := ctx.obsInt("priv.polkit_writable_rules")
				u, okU, _ := ctx.obsInt("priv.polkit_unconditional_allow")
				if !okW || !okU {
					return evalOutcome{Status: domain.ControlUnknown, Actual: "not collected", Reason: "Polkit rules were not evaluated", Confidence: "low"}
				}
				if w == 0 && u == 0 {
					return evalOutcome{Status: domain.ControlPass, Actual: "writable=0 unconditional_allow=0", Reason: "Polkit rules have safe ownership and no unconditional bypass detected", Confidence: "high"}
				}
				return evalOutcome{Status: domain.ControlFail, Actual: fmt.Sprintf("writable=%d unconditional_allow=%d", w, u), Reason: "writable or overly permissive Polkit rules detected", Confidence: "high"}
			},
		},
		{
			ID: "LASA-SUDO-011", Version: "1", Domain: "sudo", Severity: "medium",
			Title:        "Custom D-Bus system bus policies avoid wildcard default allow directives",
			Expected:     "priv.dbus_broad_default_policies = 0",
			Explanation:  "Audits /etc/dbus-1/system.d/*.conf for context='default' wildcard send_destination='*' or own='*' allow rules.",
			Impact:       "Broad default D-Bus allow rules can let unprivileged local users invoke privileged system bus methods.",
			Remediation:  "Restrict custom D-Bus system.d policies to explicit destinations, interfaces, and user/group contexts.",
			Verification: "grep -rn 'send_destination=\"\\*\"' /etc/dbus-1/system.d/ || true",
			References:   []string{"https://dbus.freedesktop.org/doc/dbus-daemon.1.html"},
			MandatoryIn:  serverHardened,
			Applicable: func(c *EvalContext) (bool, string) {
				if _, ok := c.Obs["priv.dbus_broad_default_policies"]; !ok {
					return false, "/etc/dbus-1/system.d not present"
				}
				return true, ""
			},
			Evaluate: evalZero("priv.dbus_broad_default_policies"),
		},
		{
			ID: "LASA-SUDO-012", Version: "1", Domain: "sudo", Severity: "high",
			Title:        "No non-root users hold root-equivalent host group memberships (docker/lxd/incus/libvirt/disk/shadow)",
			Expected:     "priv.root_equiv_group_members = 0",
			Explanation:  "Checks /etc/group for non-root members of groups that grant direct host root escalation without sudo auditing.",
			Impact:       "Membership in docker, lxd, incus, libvirt, disk, or shadow groups allows trivial escalation to host root.",
			Remediation:  "Remove non-root users from root-equivalent groups or migrate to rootless container runtimes.",
			Verification: "grep -E '^(docker|lxd|incus|libvirt|disk|shadow):' /etc/group",
			References:   []string{"https://docs.docker.com/engine/security/"},
			MandatoryIn:  hardenedOnly, Applicable: appNotContainer,
			Evaluate: evalZero("priv.root_equiv_group_members"),
		},

		// =====================================================================
		// GRANULAR SYSTEMD & NON-SYSTEMD SERVICE SECURITY
		// =====================================================================
		{
			ID: "LASA-SVC-005", Version: "1", Domain: "services", Severity: "medium",
			Title:        "Enabled systemd services enforce NoNewPrivileges=yes",
			Expected:     "svc.missing_no_new_privs_count = 0",
			Explanation:  "Checks enabled and custom systemd service units independently for NoNewPrivileges=yes.",
			Impact:       "Without NoNewPrivileges, compromised services can gain elevated privileges via SUID/SGID binaries or file capabilities.",
			Remediation:  "Add 'NoNewPrivileges=yes' in systemd drop-in overrides for applicable services.",
			Verification: "systemd-analyze security",
			References:   []string{"https://www.freedesktop.org/software/systemd/man/systemd.exec.html#NoNewPrivileges="},
			MandatoryIn:  hardenedOnly, Applicable: appSystemdPresent,
			Evaluate: evalZero("svc.missing_no_new_privs_count"),
		},
		{
			ID: "LASA-SVC-006", Version: "1", Domain: "services", Severity: "medium",
			Title:        "Enabled systemd services enforce filesystem isolation via ProtectSystem",
			Expected:     "svc.missing_protect_system_count = 0",
			Explanation:  "Checks enabled and custom systemd service units independently for ProtectSystem=strict or full.",
			Impact:       "Services lacking ProtectSystem can modify /etc, /usr, or host state if compromised.",
			Remediation:  "Configure 'ProtectSystem=strict' (with explicit ReadWritePaths where required) in service drop-ins.",
			Verification: "systemd-analyze security",
			References:   []string{"https://www.freedesktop.org/software/systemd/man/systemd.exec.html#ProtectSystem="},
			MandatoryIn:  hardenedOnly, Applicable: appSystemdPresent,
			Evaluate: evalZero("svc.missing_protect_system_count"),
		},
		{
			ID: "LASA-SVC-007", Version: "1", Domain: "services", Severity: "low",
			Title:        "Enabled systemd services enforce PrivateTmp and PrivateDevices",
			Expected:     "svc.missing_private_tmp_count = 0 AND svc.missing_private_devices_count = 0",
			Explanation:  "Checks enabled systemd services for isolated /tmp namespaces and minimal /dev device exposure.",
			Impact:       "Shared /tmp and host /dev nodes expand local symlink and device-node attack surface.",
			Remediation:  "Add 'PrivateTmp=yes' and 'PrivateDevices=yes' to applicable service drop-in files.",
			Verification: "systemd-analyze security",
			References:   []string{"https://www.freedesktop.org/software/systemd/man/systemd.exec.html#PrivateTmp="},
			MandatoryIn:  hardenedOnly, Applicable: appSystemdPresent,
			Evaluate: func(ctx *EvalContext) evalOutcome {
				t, okT, _ := ctx.obsInt("svc.missing_private_tmp_count")
				d, okD, _ := ctx.obsInt("svc.missing_private_devices_count")
				if !okT || !okD {
					return evalOutcome{Status: domain.ControlUnknown, Actual: "not collected", Reason: "systemd PrivateTmp/PrivateDevices metrics not observed", Confidence: "low"}
				}
				if t == 0 && d == 0 {
					return evalOutcome{Status: domain.ControlPass, Actual: "missing_private_tmp=0 missing_private_devices=0", Reason: "all evaluated systemd services enable PrivateTmp and PrivateDevices", Confidence: "high"}
				}
				return evalOutcome{Status: domain.ControlFail, Actual: fmt.Sprintf("missing_private_tmp=%d missing_private_devices=%d", t, d), Reason: "evaluated systemd services lack PrivateTmp or PrivateDevices", Confidence: "high"}
			},
		},
		{
			ID: "LASA-SVC-008", Version: "1", Domain: "services", Severity: "low",
			Title:        "Enabled systemd services apply SystemCallFilter and RestrictSUIDSGID",
			Expected:     "svc.missing_syscall_filter_count = 0 AND svc.missing_restrict_suid_sgid_count = 0",
			Explanation:  "Checks enabled systemd units for seccomp syscall filtering and SUID/SGID creation restriction.",
			Impact:       "Services without seccomp filtering expose the full Linux syscall surface to post-compromise payloads.",
			Remediation:  "Configure 'SystemCallFilter=@system-service' and 'RestrictSUIDSGID=yes' in service drop-ins.",
			Verification: "systemd-analyze security",
			References:   []string{"https://www.freedesktop.org/software/systemd/man/systemd.exec.html#SystemCallFilter="},
			MandatoryIn:  hardenedOnly, Applicable: appSystemdPresent,
			Evaluate: func(ctx *EvalContext) evalOutcome {
				sc, okSC, _ := ctx.obsInt("svc.missing_syscall_filter_count")
				su, okSU, _ := ctx.obsInt("svc.missing_restrict_suid_sgid_count")
				if !okSC || !okSU {
					return evalOutcome{Status: domain.ControlUnknown, Actual: "not collected", Reason: "systemd seccomp/RestrictSUIDSGID metrics not observed", Confidence: "low"}
				}
				if sc == 0 && su == 0 {
					return evalOutcome{Status: domain.ControlPass, Actual: "missing_syscall_filter=0 missing_restrict_suid_sgid=0", Reason: "all evaluated systemd services enforce SystemCallFilter and RestrictSUIDSGID", Confidence: "high"}
				}
				return evalOutcome{Status: domain.ControlFail, Actual: fmt.Sprintf("missing_syscall_filter=%d missing_restrict_suid_sgid=%d", sc, su), Reason: "evaluated systemd services lack seccomp or SUID/SGID restrictions", Confidence: "high"}
			},
		},
		{
			ID: "LASA-SVC-009", Version: "1", Domain: "services", Severity: "critical",
			Title:        "Init scripts and extended persistence hooks are not group- or world-writable",
			Expected:     "svc.writable_init_scripts = 0 AND persist.writable_extended_hooks = 0",
			Explanation:  "Audits /etc/init.d, /etc/anacrontab, /etc/xdg/autostart, /etc/NetworkManager/dispatcher.d, /etc/dhcp/dhclient-enter-hooks.d, and /etc/modules-load.d.",
			Impact:       "Writable init or network dispatcher hooks enable persistent root code execution.",
			Remediation:  "Ensure all init scripts and startup hooks are owned by root:root and mode 0755 or 0644 (never group/world-writable).",
			Verification: "find /etc/init.d /etc/NetworkManager/dispatcher.d /etc/modules-load.d -perm /022 2>/dev/null",
			References:   []string{"https://attack.mitre.org/tactics/TA0003/"},
			MandatoryIn:  allBaselines, Applicable: appNotContainer,
			Evaluate: func(ctx *EvalContext) evalOutcome {
				initW, okI, _ := ctx.obsInt("svc.writable_init_scripts")
				extW, okE, _ := ctx.obsInt("persist.writable_extended_hooks")
				if (okI && initW > 0) || (okE && extW > 0) {
					return evalOutcome{Status: domain.ControlFail, Actual: fmt.Sprintf("writable_init=%d writable_hooks=%d", initW, extW), Reason: "writable init scripts or persistence hooks detected", Confidence: "high"}
				}
				if !okI || !okE {
					return evalOutcome{Status: domain.ControlUnknown, Actual: fmt.Sprintf("init_observed=%t hooks_observed=%t", okI, okE), Reason: "both init script and extended persistence hook permission inventories are required before passing", Confidence: "low"}
				}
				return evalOutcome{Status: domain.ControlPass, Actual: "writable_init=0 writable_hooks=0", Reason: "no group- or world-writable init scripts or extended persistence hooks observed", Confidence: "high"}
			},
		},

		// =====================================================================
		// EXTENDED MAC / STACKED LSM CONTROLS
		// =====================================================================
		{
			ID: "LASA-MAC-005", Version: "1", Domain: "mac", Severity: "low",
			Title:        "Landlock LSM enabled in running kernel LSM stack",
			Expected:     "mac.landlock_enabled = 1",
			Explanation:  "Verifies Landlock appears in /sys/kernel/security/lsm so unprivileged applications can self-sandbox filesystem and network access.",
			Impact:       "Without Landlock, modern sandboxing applications cannot enforce kernel-enforced filesystem access restrictions without root.",
			Remediation:  "Include 'landlock' in the kernel lsm= boot parameter on Linux 5.13+ kernels.",
			Verification: "cat /sys/kernel/security/lsm",
			References:   []string{"https://docs.kernel.org/userspace-api/landlock.html"},
			MandatoryIn:  hardenedOnly, Applicable: appNativeHost,
			Evaluate: evalBoolIs("mac.landlock_enabled", true),
		},
		{
			ID: "LASA-MAC-006", Version: "1", Domain: "mac", Severity: "medium",
			Title:        "Kernel Lockdown LSM active (integrity or confidentiality mode)",
			Expected:     "mac.lockdown_mode = integrity or confidentiality",
			Explanation:  "Checks active kernel lockdown mode in /sys/kernel/security/lockdown.",
			Impact:       "Without lockdown, root processes can directly modify running kernel memory via /dev/mem, kexec, or unsigned modules.",
			Remediation:  "Enable Secure Boot or pass lockdown=integrity (or lockdown=confidentiality) on the kernel command line.",
			Verification: "cat /sys/kernel/security/lockdown",
			References:   []string{"https://man7.org/linux/man-pages/man7/kernel_lockdown.7.html"},
			MandatoryIn:  hardenedOnly, Applicable: appNativeHost,
			Evaluate: func(ctx *EvalContext) evalOutcome {
				m := strings.ToLower(ctx.obsVal("mac.lockdown_mode"))
				if m == "" {
					return evalOutcome{Status: domain.ControlUnknown, Actual: "not collected", Reason: "/sys/kernel/security/lockdown was not observed", Confidence: "low"}
				}
				if m == "integrity" || m == "confidentiality" {
					return evalOutcome{Status: domain.ControlPass, Actual: m, Reason: "kernel lockdown LSM is active in " + m + " mode", Confidence: "high"}
				}
				return evalOutcome{Status: domain.ControlFail, Actual: m, Reason: "kernel lockdown LSM is inactive (mode=" + m + ")", Confidence: "high"}
			},
		},

		// =====================================================================
		// EXTENDED AUDIT NETLINK & TELEMETRY CONTROLS
		// =====================================================================
		{
			ID: "LASA-LOG-008", Version: "1", Domain: "logging", Severity: "high",
			Title:        "Linux kernel audit subsystem enabled at runtime (NETLINK_AUDIT AUDIT_GET)",
			Expected:     "audit.kernel_enabled >= 1",
			Explanation:  "Queries live kernel audit status directly via read-only NETLINK_AUDIT AUDIT_GET without relying solely on /etc/audit/auditd.conf.",
			Impact:       "If kernel auditing is disabled at runtime (enabled=0), audit rules on disk are not enforced.",
			Remediation:  "Start and enable auditd and load audit rules so kernel audit status reports enabled=1 or 2.",
			Verification: "auditctl -s",
			References:   []string{"https://man7.org/linux/man-pages/man8/auditd.8.html"},
			MandatoryIn:  serverHardened, Applicable: appNativeHost,
			Evaluate: func(ctx *EvalContext) evalOutcome {
				en, ok, _ := ctx.obsInt("audit.kernel_enabled")
				if !ok {
					return evalOutcome{Status: domain.ControlUnknown, Actual: "not collected", Reason: "kernel NETLINK_AUDIT status was not observed (CAP_AUDIT_READ or root may be required)", Confidence: "low"}
				}
				if en >= 1 {
					return evalOutcome{Status: domain.ControlPass, Actual: fmt.Sprintf("enabled=%d", en), Reason: "kernel audit subsystem is active at runtime", Confidence: "high"}
				}
				return evalOutcome{Status: domain.ControlFail, Actual: "enabled=0", Reason: "kernel audit subsystem is disabled at runtime", Confidence: "high"}
			},
		},
		{
			ID: "LASA-LOG-009", Version: "1", Domain: "logging", Severity: "medium",
			Title:        "Linux kernel audit subsystem has zero lost audit events",
			Expected:     "audit.kernel_lost = 0",
			Explanation:  "Checks live kernel audit lost-event counter via read-only NETLINK_AUDIT AUDIT_GET.",
			Impact:       "Lost audit events indicate audit backlog overflow and blind spots in security telemetry.",
			Remediation:  "Increase audit backlog_limit (-b) in /etc/audit/rules.d and investigate high-volume audit noise.",
			Verification: "auditctl -s | grep lost",
			References:   []string{"https://man7.org/linux/man-pages/man8/auditctl.8.html"},
			MandatoryIn:  hardenedOnly, Applicable: appNativeHost,
			Evaluate: evalZero("audit.kernel_lost"),
		},
		{
			ID: "LASA-LOG-010", Version: "1", Domain: "logging", Severity: "medium",
			Title:        "Remote syslog forwarding uses TLS encryption",
			Expected:     "log.remote_forwarding_tls = 1",
			Explanation:  "When remote syslog forwarding is configured in /etc/rsyslog.conf or /etc/rsyslog.d/*, verifies TLS stream driver (gtls/ossl) is enabled.",
			Impact:       "Unencrypted remote syslog leaks sensitive host telemetry and allows network log spoofing.",
			Remediation:  "Configure rsyslog TLS (StreamDriver gtls/ossl with StreamDriverMode 1 and certificate verification).",
			Verification: "grep -rnE 'StreamDriver|gtls|ossl' /etc/rsyslog.conf /etc/rsyslog.d/",
			References:   []string{"https://www.rsyslog.com/doc/"},
			MandatoryIn:  serverHardened,
			Applicable: func(c *EvalContext) (bool, string) {
				if v, ok, _ := c.obsBool("log.remote_forwarding"); !ok || !v {
					return false, "no remote syslog forwarding configured"
				}
				return true, ""
			},
			Evaluate: evalBoolIs("log.remote_forwarding_tls", true),
		},

		// =====================================================================
		// STORAGE, BOOT, HARDWARE, ELF HARDENING & CREDENTIAL POSTURE (M3)
		// =====================================================================
		{
			ID: "LASA-MNT-008", Version: "1", Domain: "storage", Severity: "medium",
			Title:        "Active swap space is encrypted (or swap is disabled)",
			Expected:     "storage.swap_unencrypted_count = 0",
			Explanation:  "Correlates /proc/swaps against dm-crypt/LUKS and zram devices to identify unencrypted swap partitions or files.",
			Impact:       "Unencrypted swap can persist sensitive memory pages, session keys, or credentials to disk across power cycles.",
			Remediation:  "Configure encrypted swap via dm-crypt/LUKS or zram, or disable unneeded swap partitions.",
			Verification: "cat /proc/swaps && lsblk -o NAME,TYPE,FSTYPE",
			References:   []string{"https://docs.kernel.org/admin-guide/device-mapper/dm-crypt.html"},
			MandatoryIn:  hardenedOnly, Applicable: appNativeHost,
			Evaluate: evalZero("storage.swap_unencrypted_count"),
		},
		{
			ID: "LASA-BOOT-005", Version: "1", Domain: "boot", Severity: "high",
			Title:        "UEFI firmware is not left in Setup Mode",
			Expected:     "boot.uefi_setup_mode = 0",
			Explanation:  "Inspects UEFI SetupMode EFI variable when UEFI is active; SetupMode=1 allows unauthenticated enrollment of Platform Keys.",
			Impact:       "UEFI Setup Mode disables Secure Boot key authentication and permits unauthorized boot key replacement.",
			Remediation:  "Enroll Platform Key (PK) and lock UEFI firmware into User Mode with Secure Boot enabled.",
			Verification: "mokutil --sb-state",
			References:   []string{"https://uefi.org/specifications"},
			MandatoryIn:  hardenedOnly,
			Applicable: func(c *EvalContext) (bool, string) {
				if _, ok := c.Obs["boot.uefi_setup_mode"]; !ok {
					return false, "UEFI SetupMode variable not present on this system"
				}
				return true, ""
			},
			Evaluate: evalBoolIs("boot.uefi_setup_mode", false),
		},
		{
			ID: "LASA-BOOT-006", Version: "1", Domain: "boot", Severity: "low",
			Title:        "Initramfs boot images are not world-readable",
			Expected:     "boot.initramfs_world_readable_count = 0",
			Explanation:  "Audits permissions on /boot/initrd* and /boot/initramfs* images.",
			Impact:       "World-readable initramfs images can expose early-boot scripts, disk layout hints, or embedded configuration to unprivileged users.",
			Remediation:  "Configure initramfs UMASK=0077 (e.g., /etc/initramfs-tools/initramfs.conf or dracut) and regenerate initramfs.",
			Verification: "ls -la /boot/initrd* /boot/initramfs* 2>/dev/null",
			References:   []string{"https://manpages.debian.org/initramfs.conf.5"},
			MandatoryIn:  hardenedOnly, Applicable: appNativeHost,
			Evaluate: evalZero("boot.initramfs_world_readable_count"),
		},
		{
			ID: "LASA-BOOT-007", Version: "1", Domain: "boot", Severity: "low",
			Title:        "TPM 2.0 device available for hardware-backed measured boot and key sealing",
			Expected:     "boot.tpm_present = 1",
			Explanation:  "Checks /sys/class/tpm/tpm0 presence for hardware or vTPM availability.",
			Impact:       "Without a TPM, boot measurements and disk encryption unlock keys cannot be sealed to hardware PCR state.",
			Remediation:  "Enable TPM 2.0 in firmware or attach a vTPM on supported hypervisors.",
			Verification: "ls -la /sys/class/tpm/",
			References:   []string{"https://docs.kernel.org/security/tpm/"},
			MandatoryIn:  hardenedOnly, Applicable: appNativeHost,
			Evaluate: evalBoolIs("boot.tpm_present", true),
		},
		{
			ID: "LASA-ELF-001", Version: "1", Domain: "integrity", Severity: "high",
			Title:        "Audited running executables enforce non-executable stacks (NX / PT_GNU_STACK)",
			Expected:     "elf.executable_stack_count = 0",
			Explanation:  "Inspects PT_GNU_STACK flags of running Linux executables via LASA's bounded pure-Go ELF analyzer.",
			Impact:       "Executable stacks allow stack-based shellcode execution if a memory corruption bug occurs.",
			Remediation:  "Rebuild or upgrade affected binaries without -z execstack so PT_GNU_STACK omits PF_X.",
			Verification: "readelf -lW <binary> | grep GNU_STACK",
			References:   []string{"https://man7.org/linux/man-pages/man5/elf.5.html"},
			MandatoryIn:  allBaselines,
			Applicable: func(c *EvalContext) (bool, string) {
				if n, ok, _ := c.obsInt("elf.binaries_audited"); !ok || n == 0 {
					return false, "no running ELF executables were audited"
				}
				return true, ""
			},
			Evaluate: evalZero("elf.executable_stack_count"),
		},
		{
			ID: "LASA-ELF-002", Version: "1", Domain: "integrity", Severity: "high",
			Title:        "Audited running executables contain no unsafe RPATH/RUNPATH entries",
			Expected:     "elf.unsafe_rpath_count = 0",
			Explanation:  "Checks DT_RPATH and DT_RUNPATH entries of running executables for relative, empty, parent-traversal, or temporary directory paths.",
			Impact:       "Unsafe RPATH/RUNPATH entries allow shared-library hijacking when privileged or service binaries load dependencies.",
			Remediation:  "Relink affected executables with trusted absolute library paths and remove empty/relative/temp RPATH entries.",
			Verification: "readelf -d <binary> | grep -E 'RPATH|RUNPATH'",
			References:   []string{"https://man7.org/linux/man-pages/man8/ld.so.8.html"},
			MandatoryIn:  allBaselines,
			Applicable: func(c *EvalContext) (bool, string) {
				if n, ok, _ := c.obsInt("elf.binaries_audited"); !ok || n == 0 {
					return false, "no running ELF executables were audited"
				}
				return true, ""
			},
			Evaluate: evalZero("elf.unsafe_rpath_count"),
		},
		{
			ID: "LASA-ELF-003", Version: "1", Domain: "integrity", Severity: "medium",
			Title:        "No running processes execute from deleted on-disk executables",
			Expected:     "proc.deleted_executables_count = 0",
			Explanation:  "Inspects /proc/<pid>/exe targets for '(deleted)' markers indicating unpatched services pending restart or fileless/replaced binaries.",
			Impact:       "Processes running deleted executables may still execute vulnerable pre-patch code or indicate unauthorized binary replacement.",
			Remediation:  "Restart affected services after package updates or investigate unexpected deleted running binaries.",
			Verification: "ls -la /proc/*/exe 2>/dev/null | grep deleted || true",
			References:   []string{"https://man7.org/linux/man-pages/man5/proc.5.html"},
			MandatoryIn:  serverHardened, Applicable: appAlways,
			Evaluate: evalZero("proc.deleted_executables_count"),
		},
		{
			ID: "LASA-ELF-004", Version: "1", Domain: "integrity", Severity: "high",
			Title:        "Dynamic linker configuration contains no relative or world-writable search paths",
			Expected:     "pkg.ldso_unsafe_paths_count = 0",
			Explanation:  "Audits /etc/ld.so.conf and /etc/ld.so.conf.d/*.conf for relative, temp, or world-writable shared-library search directories.",
			Impact:       "An attacker who can write to a dynamic linker directory can hijack shared libraries across all dynamically linked processes.",
			Remediation:  "Remove unsafe entries from /etc/ld.so.conf.d and secure directory permissions to root:root 0755.",
			Verification: "cat /etc/ld.so.conf /etc/ld.so.conf.d/*.conf 2>/dev/null",
			References:   []string{"https://man7.org/linux/man-pages/man8/ld.so.8.html"},
			MandatoryIn:  allBaselines,
			Applicable: func(c *EvalContext) (bool, string) {
				if _, ok := c.Obs["pkg.ldso_unsafe_paths_count"]; !ok {
					return false, "/etc/ld.so.conf not present"
				}
				return true, ""
			},
			Evaluate: evalZero("pkg.ldso_unsafe_paths_count"),
		},
		{
			ID: "LASA-CRED-001", Version: "1", Domain: "credentials", Severity: "critical",
			Title:        "System TLS private key files are not world-readable or group/world-writable",
			Expected:     "cred.unsafe_tls_private_keys = 0",
			Explanation:  "Verifies file permissions under /etc/ssl/private, /etc/pki/tls/private, and /etc/kubernetes/pki using stat metadata only (never reads key material).",
			Impact:       "Exposed TLS private keys allow traffic decryption and server impersonation.",
			Remediation:  "Restrict private key permissions to 0600 or 0640 owned by root and the dedicated service group.",
			Verification: "find /etc/ssl/private /etc/pki/tls/private -type f -perm /027 2>/dev/null",
			References:   []string{"https://ssl-config.mozilla.org/"},
			MandatoryIn:  allBaselines, Applicable: appAlways,
			Evaluate: evalZero("cred.unsafe_tls_private_keys"),
		},
		{
			ID: "LASA-CRED-002", Version: "1", Domain: "credentials", Severity: "high",
			Title:        "Cloud, Kubernetes, SSH, and client credential files restrict permissions to owner-only (0600)",
			Expected:     "cred.unsafe_secret_file_perms = 0",
			Explanation:  "Checks permissions on kubeconfigs, AWS/Azure/GCP credential files, .docker/config.json, .netrc, .pgpass, and user SSH private keys without reading file contents.",
			Impact:       "Group- or world-readable credential files allow lateral movement to cloud accounts, clusters, or remote hosts by local users.",
			Remediation:  "Run chmod 0600 on affected credential and private-key files.",
			Verification: "lasa scan --profile deep --verbose",
			References:   []string{"https://man.openbsd.org/ssh#FILES"},
			MandatoryIn:  allBaselines, Applicable: appAlways,
			Evaluate: evalZero("cred.unsafe_secret_file_perms"),
		},
		{
			ID: "LASA-CRED-003", Version: "1", Domain: "credentials", Severity: "medium",
			Title:        "Core dump directories contain no world-readable crash dump files",
			Expected:     "cred.world_readable_coredumps = 0",
			Explanation:  "Audits /var/lib/systemd/coredump and /var/crash for world-readable core dump files.",
			Impact:       "Crash dumps frequently contain process memory with session tokens, keys, or sensitive user data.",
			Remediation:  "Restrict crash dump directory permissions to 0700 and remove stale world-readable dumps.",
			Verification: "find /var/lib/systemd/coredump /var/crash -type f -perm /004 2>/dev/null",
			References:   []string{"https://www.freedesktop.org/software/systemd/man/coredump.conf.html"},
			MandatoryIn:  serverHardened, Applicable: appNotContainer,
			Evaluate: evalZero("cred.world_readable_coredumps"),
		},

		// =====================================================================
		// TLS, WORKLOADS, CLOUD-HOST & DESKTOP POSTURE (M4)
		// =====================================================================
		{
			ID: "LASA-TLS-001", Version: "1", Domain: "tls", Severity: "high",
			Title:        "No expired public TLS certificates installed in audited service directories",
			Expected:     "tls.expired_certs_count = 0",
			Explanation:  "Parses public X.509 certificates under /etc/letsencrypt/live, /etc/nginx/ssl, /etc/apache2/ssl, /etc/haproxy/certs, and /etc/pki/tls/certs without reading private keys.",
			Impact:       "Expired certificates disrupt TLS trust and encourage clients to disable certificate verification.",
			Remediation:  "Renew and reload expired service certificates.",
			Verification: "openssl x509 -enddate -noout -in <cert.pem>",
			References:   []string{"https://ssl-config.mozilla.org/"},
			MandatoryIn:  allBaselines,
			Applicable: func(c *EvalContext) (bool, string) {
				if n, ok, _ := c.obsInt("tls.certs_scanned"); !ok || n == 0 {
					return false, "no service TLS certificates found in audited directories"
				}
				return true, ""
			},
			Evaluate: evalZero("tls.expired_certs_count"),
		},
		{
			ID: "LASA-TLS-002", Version: "1", Domain: "tls", Severity: "high",
			Title:        "Audited TLS certificates use strong signatures and >= 2048-bit RSA keys",
			Expected:     "tls.weak_sig_certs_count = 0 AND tls.weak_key_certs_count = 0",
			Explanation:  "Flags MD5/SHA-1 signed certificates and RSA keys shorter than 2048 bits.",
			Impact:       "Weak certificate signatures or short RSA keys enable forgery and practical cryptographic attacks.",
			Remediation:  "Reissue certificates with SHA-256+ signatures and >= 2048-bit RSA or P-256/Ed25519 keys.",
			Verification: "openssl x509 -text -noout -in <cert.pem>",
			References:   []string{"https://ssl-config.mozilla.org/"},
			MandatoryIn:  allBaselines,
			Applicable: func(c *EvalContext) (bool, string) {
				if n, ok, _ := c.obsInt("tls.certs_scanned"); !ok || n == 0 {
					return false, "no service TLS certificates found in audited directories"
				}
				return true, ""
			},
			Evaluate: func(ctx *EvalContext) evalOutcome {
				s, okS, _ := ctx.obsInt("tls.weak_sig_certs_count")
				k, okK, _ := ctx.obsInt("tls.weak_key_certs_count")
				if !okS || !okK {
					return evalOutcome{Status: domain.ControlUnknown, Actual: "not collected", Reason: "certificate strength metrics unavailable", Confidence: "low"}
				}
				if s == 0 && k == 0 {
					return evalOutcome{Status: domain.ControlPass, Actual: "weak_sig=0 weak_key=0", Reason: "all audited certificates use strong signatures and key lengths", Confidence: "high"}
				}
				return evalOutcome{Status: domain.ControlFail, Actual: fmt.Sprintf("weak_sig=%d weak_key=%d", s, k), Reason: "weak TLS certificate signatures or key lengths detected", Confidence: "high"}
			},
		},
		{
			ID: "LASA-TLS-003", Version: "1", Domain: "tls", Severity: "high",
			Title:        "No sensitive plaintext protocols (FTP/Telnet/Redis/Memcached/Elasticsearch/MongoDB) bound beyond loopback",
			Expected:     "tls.plaintext_sensitive_listeners = 0",
			Explanation:  "Detects listening sockets on standard plaintext sensitive service ports bound to non-loopback interfaces.",
			Impact:       "Exposing plaintext caches, databases, or legacy protocols beyond loopback risks credential disclosure and unauthenticated data access.",
			Remediation:  "Bind internal services to 127.0.0.1/::1 or require TLS and authentication with strict firewall rules.",
			Verification: "ss -tulpn",
			References:   []string{"https://owasp.org/www-project-top-ten/"},
			MandatoryIn:  serverHardened, Applicable: appAlways,
			Evaluate: evalZero("tls.plaintext_sensitive_listeners"),
		},
		{
			ID: "LASA-WKL-001", Version: "1", Domain: "workloads", Severity: "high",
			Title:        "Installed web servers and reverse proxies (Nginx/Apache/Caddy/HAProxy/Traefik) avoid insecure TLS and unauthenticated dashboards",
			Expected:     "workload.web_proxy_issues_count = 0",
			Explanation:  "Audits Nginx, Apache, Caddy, HAProxy, and Traefik configuration files for legacy TLSv1/1.1/SSLv3, TraceEnable, autoindex, or unauthenticated admin dashboards.",
			Impact:       "Insecure web/proxy settings expose encrypted traffic to downgrade attacks or expose unauthenticated control planes.",
			Remediation:  "Enforce TLS 1.2+, disable autoindex/TraceEnable, and require authentication on HAProxy/Traefik admin endpoints.",
			Verification: "lasa scan --profile deep --verbose",
			References:   []string{"https://ssl-config.mozilla.org/"},
			MandatoryIn:  allBaselines,
			Applicable: func(c *EvalContext) (bool, string) {
				if _, ok := c.Obs["workload.web_proxy_issues_count"]; !ok {
					return false, "no web/proxy workload configuration collected"
				}
				return true, ""
			},
			Evaluate: evalZero("workload.web_proxy_issues_count"),
		},
		{
			ID: "LASA-WKL-002", Version: "1", Domain: "workloads", Severity: "critical",
			Title:        "Installed databases (PostgreSQL/MySQL/MariaDB/MongoDB) enforce authentication and TLS",
			Expected:     "workload.database_issues_count = 0",
			Explanation:  "Audits PostgreSQL pg_hba.conf/postgresql.conf, MySQL/MariaDB configs, and mongod.conf for trust auth, skip-grant-tables, disabled SSL, or unauthenticated 0.0.0.0 binds.",
			Impact:       "Unauthenticated or plaintext database exposure allows immediate full data compromise.",
			Remediation:  "Replace trust auth with scram-sha-256, remove skip-grant-tables, enable TLS, and restrict listen/bind addresses.",
			Verification: "lasa scan --profile deep --verbose",
			References:   []string{"https://www.postgresql.org/docs/current/auth-pg-hba-conf.html"},
			MandatoryIn:  allBaselines,
			Applicable: func(c *EvalContext) (bool, string) {
				if _, ok := c.Obs["workload.database_issues_count"]; !ok {
					return false, "no database workload configuration collected"
				}
				return true, ""
			},
			Evaluate: evalZero("workload.database_issues_count"),
		},
		{
			ID: "LASA-WKL-003", Version: "1", Domain: "workloads", Severity: "critical",
			Title:        "Installed caches (Redis/Memcached) enforce protected mode, authentication, and loopback binding",
			Expected:     "workload.cache_issues_count = 0",
			Explanation:  "Audits Redis and Memcached configs for protected-mode no or unauthenticated 0.0.0.0 network binding.",
			Impact:       "Unauthenticated network-exposed Redis or Memcached frequently leads to remote code execution or cache poisoning.",
			Remediation:  "Bind Redis/Memcached to 127.0.0.1, enable protected-mode yes, and configure ACL/requirepass authentication.",
			Verification: "grep -iE '^(bind|protected-mode|requirepass|aclfile)' /etc/redis/redis.conf 2>/dev/null",
			References:   []string{"https://redis.io/docs/latest/operate/oss_and_stack/management/security/"},
			MandatoryIn:  allBaselines,
			Applicable: func(c *EvalContext) (bool, string) {
				if _, ok := c.Obs["workload.cache_issues_count"]; !ok {
					return false, "no cache workload configuration collected"
				}
				return true, ""
			},
			Evaluate: evalZero("workload.cache_issues_count"),
		},
		{
			ID: "LASA-WKL-004", Version: "1", Domain: "workloads", Severity: "high",
			Title:        "Installed search engines and message brokers (Elasticsearch/OpenSearch/RabbitMQ/Kafka/Mosquitto) enforce authentication",
			Expected:     "workload.search_broker_issues_count = 0",
			Explanation:  "Audits Elasticsearch, OpenSearch, RabbitMQ, Kafka, and Mosquitto configs for disabled security, remote guest users, anonymous MQTT, or plaintext public listeners.",
			Impact:       "Unauthenticated search indices or message brokers expose sensitive organizational data and allow arbitrary event injection.",
			Remediation:  "Enable native security plugins, disable anonymous/remote-guest access, and enforce TLS.",
			Verification: "lasa scan --profile deep --verbose",
			References:   []string{"https://www.elastic.co/guide/en/elasticsearch/reference/current/security-minimal-setup.html"},
			MandatoryIn:  allBaselines,
			Applicable: func(c *EvalContext) (bool, string) {
				if _, ok := c.Obs["workload.search_broker_issues_count"]; !ok {
					return false, "no search/broker workload configuration collected"
				}
				return true, ""
			},
			Evaluate: evalZero("workload.search_broker_issues_count"),
		},
		{
			ID: "LASA-WKL-005", Version: "1", Domain: "workloads", Severity: "high",
			Title:        "File sharing services (Samba/NFS/FTP) prohibit anonymous/guest access, SMBv1, and NFS no_root_squash",
			Expected:     "workload.fileshare_issues_count = 0",
			Explanation:  "Audits /etc/samba/smb.conf, /etc/exports, and /etc/vsftpd.conf for guest shares, SMBv1/NT1, NFS no_root_squash, wildcard rw exports, and anonymous plaintext FTP.",
			Impact:       "NFS no_root_squash or anonymous file shares enable direct root privilege escalation or unauthorized data exfiltration.",
			Remediation:  "Replace no_root_squash with root_squash, restrict NFS exports to explicit subnets, disable SMBv1 and guest/anonymous access.",
			Verification: "cat /etc/exports 2>/dev/null",
			References:   []string{"https://man7.org/linux/man-pages/man5/exports.5.html"},
			MandatoryIn:  allBaselines,
			Applicable: func(c *EvalContext) (bool, string) {
				if _, ok := c.Obs["workload.fileshare_issues_count"]; !ok {
					return false, "no file-sharing workload configuration collected"
				}
				return true, ""
			},
			Evaluate: evalZero("workload.fileshare_issues_count"),
		},
		{
			ID: "LASA-WKL-006", Version: "1", Domain: "workloads", Severity: "high",
			Title:        "DNS and Mail servers (BIND/Postfix/Dovecot) prohibit open recursion, open relay, and disabled TLS",
			Expected:     "workload.dns_mail_issues_count = 0",
			Explanation:  "Audits BIND, Postfix, and Dovecot configurations for open recursion/zone transfers, open SMTP relay, and disabled TLS.",
			Impact:       "Open DNS resolvers and mail relays are actively abused for amplification DDoS and spoofing.",
			Remediation:  "Restrict allow-recursion/allow-transfer to authorized ranges, tighten Postfix mynetworks, and enforce TLS.",
			Verification: "lasa scan --profile deep --verbose",
			References:   []string{"https://www.postfix.org/TLS_README.html"},
			MandatoryIn:  allBaselines,
			Applicable: func(c *EvalContext) (bool, string) {
				if _, ok := c.Obs["workload.dns_mail_issues_count"]; !ok {
					return false, "no DNS/Mail workload configuration collected"
				}
				return true, ""
			},
			Evaluate: evalZero("workload.dns_mail_issues_count"),
		},
		{
			ID: "LASA-WKL-007", Version: "1", Domain: "workloads", Severity: "high",
			Title:        "Observability and CI/CD workloads (Grafana/Jenkins/GitLab Runner) enforce authentication and non-privileged execution",
			Expected:     "workload.obs_cicd_issues_count = 0",
			Explanation:  "Checks Grafana anonymous auth, Jenkins useSecurity=false, and GitLab Runner privileged=true Docker executors.",
			Impact:       "Privileged CI runners or unauthenticated Jenkins/Grafana instances allow immediate host takeover or credential theft.",
			Remediation:  "Enable authentication on Grafana/Jenkins and disable privileged Docker executors on CI runners.",
			Verification: "lasa scan --profile deep --verbose",
			References:   []string{"https://docs.gitlab.com/runner/security/"},
			MandatoryIn:  allBaselines,
			Applicable: func(c *EvalContext) (bool, string) {
				if _, ok := c.Obs["workload.obs_cicd_issues_count"]; !ok {
					return false, "no observability/CI workload configuration collected"
				}
				return true, ""
			},
			Evaluate: evalZero("workload.obs_cicd_issues_count"),
		},
		{
			ID: "LASA-WKL-008", Version: "1", Domain: "workloads", Severity: "high",
			Title:        "Virtualization services (libvirt/QEMU) prohibit unauthenticated TCP and public VNC bindings",
			Expected:     "workload.virtualization_issues_count = 0",
			Explanation:  "Audits /etc/libvirt/libvirtd.conf and /etc/libvirt/qemu.conf for insecure TCP listeners and vnc_listen=0.0.0.0.",
			Impact:       "Unauthenticated libvirt TCP or exposed VNC consoles grant direct control over virtual machines and host storage.",
			Remediation:  "Disable listen_tcp or require TLS+SASL, and restrict VNC/SPICE consoles to 127.0.0.1.",
			Verification: "grep -iE 'listen_tcp|auth_tcp|vnc_listen' /etc/libvirt/libvirtd.conf /etc/libvirt/qemu.conf 2>/dev/null",
			References:   []string{"https://libvirt.org/auth.html"},
			MandatoryIn:  allBaselines,
			Applicable: func(c *EvalContext) (bool, string) {
				if _, ok := c.Obs["workload.virtualization_issues_count"]; !ok {
					return false, "no virtualization workload configuration collected"
				}
				return true, ""
			},
			Evaluate: evalZero("workload.virtualization_issues_count"),
		},
		{
			ID: "LASA-CLD-001", Version: "1", Domain: "cloud", Severity: "high",
			Title:        "Cloud-init configuration does not enable password SSH login or root SSH access",
			Expected:     "cloud.cloud_init_insecure_ssh = 0",
			Explanation:  "Checks local /etc/cloud/cloud.cfg for ssh_pwauth: true or disable_root: false without performing any cloud metadata network requests.",
			Impact:       "Permissive cloud-init defaults can re-enable password or root SSH access on newly provisioned or rebooted cloud VMs.",
			Remediation:  "Set 'ssh_pwauth: false' and 'disable_root: true' in /etc/cloud/cloud.cfg.",
			Verification: "grep -iE 'ssh_pwauth|disable_root' /etc/cloud/cloud.cfg",
			References:   []string{"https://cloudinit.readthedocs.io/"},
			MandatoryIn:  serverHardened,
			Applicable: func(c *EvalContext) (bool, string) {
				if v, ok, _ := c.obsBool("cloud.cloud_init_present"); !ok || !v {
					return false, "/etc/cloud/cloud.cfg not present"
				}
				return true, ""
			},
			Evaluate: evalBoolIs("cloud.cloud_init_insecure_ssh", false),
		},
		{
			ID: "LASA-DSK-001", Version: "1", Domain: "desktop", Severity: "high",
			Title:        "Display manager automatic login is disabled",
			Expected:     "desktop.autologin_enabled = 0",
			Explanation:  "Audits GDM3, LightDM, and SDDM configuration files for enabled automatic graphical login.",
			Impact:       "Automatic desktop login allows anyone with physical or console access to enter a user session without authenticating.",
			Remediation:  "Disable AutomaticLoginEnable / autologin-user in your display manager configuration.",
			Verification: "grep -rnE 'AutomaticLogin|autologin' /etc/gdm3 /etc/lightdm /etc/sddm.conf 2>/dev/null",
			References:   []string{"https://help.gnome.org/admin/system-admin-guide/stable/login-automatic.html.en"},
			MandatoryIn:  allBaselines,
			Applicable: func(c *EvalContext) (bool, string) {
				if v, ok, _ := c.obsBool("desktop.display_manager_present"); !ok || !v {
					return false, "no graphical display manager configuration present"
				}
				return true, ""
			},
			Evaluate: evalBoolIs("desktop.autologin_enabled", false),
		},
		{
			ID: "LASA-DSK-002", Version: "1", Domain: "desktop", Severity: "low",
			Title:        "Unnecessary workstation peripheral daemons (CUPS/Avahi/Bluetooth) disabled on servers",
			Expected:     "desktop.peripheral_daemons_count = 0",
			Explanation:  "Checks running processes for cupsd, avahi-daemon, and bluetoothd on server/hardened hosts.",
			Impact:       "Print spoolers, mDNS responders, and Bluetooth stacks expand local and adjacent-network attack surface on headless servers.",
			Remediation:  "Disable and mask cups, avahi-daemon, and bluetooth services where not required.",
			Verification: "systemctl is-active cups avahi-daemon bluetooth 2>/dev/null || true",
			References:   []string{"https://www.cisecurity.org/cis-benchmarks"},
			MandatoryIn:  serverHardened, Applicable: appNativeHost,
			Evaluate: evalZero("desktop.peripheral_daemons_count"),
		},

		// =====================================================================
		// DEFENSIVE ANOMALY & INTEGRITY INDICATORS (M6)
		// =====================================================================
		{
			ID: "LASA-ANOM-001", Version: "1", Domain: "integrity", Severity: "high",
			Title:        "No unexpected shared library preload entries in /etc/ld.so.preload",
			Expected:     "anomaly.ld_so_preload_entries = 0",
			Explanation:  "Checks /etc/ld.so.preload for global dynamic-linker preload libraries. Reports configuration_deviation/observed_anomaly without claiming malware certainty.",
			Impact:       "Unauthorized /etc/ld.so.preload entries inject shared libraries into every dynamically linked process on the host.",
			Remediation:  "Review /etc/ld.so.preload and remove any unapproved or unexpected shared library paths.",
			Verification: "cat /etc/ld.so.preload 2>/dev/null || true",
			References:   []string{"https://man7.org/linux/man-pages/man8/ld.so.8.html"},
			MandatoryIn:  allBaselines, Applicable: appAlways,
			Evaluate: evalZero("anomaly.ld_so_preload_entries"),
		},
		{
			ID: "LASA-ANOM-002", Version: "1", Domain: "integrity", Severity: "high",
			Title:        "No running processes execute directly from /tmp, /var/tmp, /dev/shm, or memfd",
			Expected:     "anomaly.volatile_path_processes = 0",
			Explanation:  "Flags processes whose /proc/<pid>/exe resolves to /tmp, /var/tmp, /dev/shm, or anonymous memfd regions as observed_anomaly requiring investigation.",
			Impact:       "Executing binaries from world-writable temporary directories or memory-only descriptors bypasses package provenance and standard binary integrity checks.",
			Remediation:  "Inspect flagged processes, verify legitimate provenance, or terminate unauthorized workloads.",
			Verification: "ls -la /proc/*/exe 2>/dev/null | grep -E '/tmp/|/var/tmp/|/dev/shm/|memfd:' || true",
			References:   []string{"https://attack.mitre.org/techniques/T1620/"},
			MandatoryIn:  serverHardened, Applicable: appAlways,
			Evaluate: evalZero("anomaly.volatile_path_processes"),
		},
	}
}
