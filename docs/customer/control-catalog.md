# Security Control Catalog

LASA evaluates **252 original, evidence-backed Linux security controls** across **21 security domains**.
This catalog is generated directly from `lasa controls list --format json` so documented controls always match the scanner binary.

Each control evaluates to an explicit outcome (`PASS`, `FAIL`, `UNKNOWN`, `NOT_APPLICABLE`, `ERROR`, or `NOT_ASSESSED`).
Missing or inaccessible evidence never produces `PASS`.

## Summary by domain

| Domain | Controls |
| --- | ---: |
| `auth` | 16 |
| `boot` | 7 |
| `cloud` | 4 |
| `container` | 4 |
| `credentials` | 3 |
| `desktop` | 6 |
| `filesystem` | 6 |
| `integrity` | 10 |
| `kernel` | 33 |
| `logging` | 10 |
| `mac` | 9 |
| `network` | 18 |
| `packages` | 6 |
| `persistence` | 7 |
| `services` | 18 |
| `ssh` | 21 |
| `storage` | 8 |
| `sudo` | 12 |
| `tls` | 3 |
| `workloads` | 44 |
| `wsl` | 7 |

## Domain: `auth`

| ID | Severity | Mandatory baselines | Title | Expected secure state |
| --- | --- | --- | --- | --- |
| `LASA-AUTH-001` | `critical` | `general`, `workstation`, `server`, `hardened`, `container`, `wsl` | No non-root accounts share UID 0 | `auth.uid0_extra_accounts = 0` |
| `LASA-AUTH-002` | `critical` | `general`, `workstation`, `server`, `hardened`, `wsl` | No accounts have empty passwords in /etc/shadow | `auth.shadow_empty_passwords = 0` |
| `LASA-AUTH-003` | `high` | `general`, `workstation`, `server`, `hardened`, `container`, `wsl` | No accounts have empty password fields in /etc/passwd | `auth.passwd_empty_field_accounts = 0` |
| `LASA-AUTH-004` | `medium` | `general`, `workstation`, `server`, `hardened`, `container`, `wsl` | No duplicate UIDs in /etc/passwd | `auth.duplicate_uids = 0` |
| `LASA-AUTH-005` | `medium` | `general`, `workstation`, `server`, `hardened`, `container`, `wsl` | No duplicate GIDs in /etc/group | `auth.duplicate_gids = 0` |
| `LASA-AUTH-006` | `medium` | `general`, `workstation`, `server`, `hardened`, `wsl` | System accounts do not have interactive login shells | `auth.system_accounts_interactive_shell = 0` |
| `LASA-AUTH-007` | `high` | `general`, `workstation`, `server`, `hardened`, `container`, `wsl` | Account database files (/etc/passwd, group, shadow, gshadow) have safe permissions | `auth.account_db_unsafe_perms = 0` |
| `LASA-AUTH-008` | `medium` | `general`, `workstation`, `server`, `hardened`, `wsl` | Interactive user home directories have safe ownership and permissions | `auth.unsafe_home_dirs = 0` |
| `LASA-AUTH-009` | `high` | `general`, `workstation`, `server`, `hardened`, `wsl` | PAM configuration does not permit null passwords (nullok) | `auth.pam_nullok = false` |
| `LASA-AUTH-010` | `medium` | `server`, `hardened` | PAM password quality enforcement configured (pwquality/cracklib) | `auth.pam_pwquality = true` |
| `LASA-AUTH-011` | `medium` | `server`, `hardened` | PAM authentication lockout configured (pam_faillock) | `auth.pam_faillock = true` |
| `LASA-AUTH-012` | `low` | `server`, `hardened` | Default user creation umask is 027 or stricter | `auth.umask in [027, 0027, 077, 0077]` |
| `LASA-AUTH-013` | `critical` | `general`, `workstation`, `server`, `hardened`, `container`, `wsl` | Recursive PAM authentication stack prohibits nullok empty-password login | `auth.pam_nullok_present = 0` |
| `LASA-AUTH-014` | `high` | `general`, `workstation`, `server`, `hardened`, `container`, `wsl` | SSSD LDAP identity integration enforces TLS certificate verification | `auth.sssd_ldap_tls_weak = 0` |
| `LASA-AUTH-015` | `high` | `general`, `workstation`, `server`, `hardened`, `container`, `wsl` | Kerberos host keytab permissions restricted to root (0600) | `auth.krb5_keytab_unsafe_perms = 0` |
| `LASA-AUTH-016` | `medium` | `server`, `hardened` | Default skeleton directory /etc/skel is root-owned and non-writable by others | `auth.skel_unsafe_perms = 0` |

## Domain: `boot`

| ID | Severity | Mandatory baselines | Title | Expected secure state |
| --- | --- | --- | --- | --- |
| `LASA-BOOT-001` | `medium` | `hardened` | UEFI Secure Boot is enabled | `boot.secure_boot = 1` |
| `LASA-BOOT-002` | `high` | `general`, `workstation`, `server`, `hardened` | GRUB bootloader configuration has strict root-only permissions | `boot.grub_perms_ok = 1` |
| `LASA-BOOT-003` | `medium` | `hardened` | GRUB bootloader authentication password configured | `boot.grub_password_set = 1` |
| `LASA-BOOT-004` | `critical` | `general`, `workstation`, `server`, `hardened` | Kernel boot parameters do not disable CPU mitigations or MAC | `boot.cmdline_mitigations_off=0 and boot.cmdline_mac_disabled=0` |
| `LASA-BOOT-005` | `high` | `hardened` | UEFI firmware is not left in Setup Mode | `boot.uefi_setup_mode = 0` |
| `LASA-BOOT-006` | `low` | `hardened` | Initramfs boot images are not world-readable | `boot.initramfs_world_readable_count = 0` |
| `LASA-BOOT-007` | `low` | `hardened` | TPM 2.0 device available for hardware-backed measured boot and key sealing | `boot.tpm_present = 1` |

## Domain: `cloud`

| ID | Severity | Mandatory baselines | Title | Expected secure state |
| --- | --- | --- | --- | --- |
| `LASA-CLD-001` | `high` | `server`, `hardened` | Cloud-init configuration does not enable password SSH login or root SSH access | `cloud.cloud_init_insecure_ssh = 0` |
| `LASA-CLD-002` | `medium` | `hardened` | cloud-init provisioning does not grant unrestricted NOPASSWD:ALL sudo | `cloud.cloud_init_nopasswd_sudo = 0` |
| `LASA-CLD-003` | `medium` | `hardened` | Azure Linux Agent (waagent) disables remote system user password reset | `cloud.waagent_allow_reset_sysuser = 0` |
| `LASA-CLD-004` | `medium` | `hardened` | GCP Linux guest agent does not explicitly disable OS Login | `cloud.gcp_oslogin_disabled = 0` |

## Domain: `container`

| ID | Severity | Mandatory baselines | Title | Expected secure state |
| --- | --- | --- | --- | --- |
| `LASA-CTR-001` | `high` | `container` | Container workload does not run with full host root capabilities (privileged) | `No container processes with CAP_SYS_ADMIN / full capability sets` |
| `LASA-CTR-002` | `high` | `container` | Container processes enforce NoNewPrivs and seccomp filtering | `Workload processes have NoNewPrivs=1 and seccomp enabled` |
| `LASA-CTR-003` | `medium` | `container` | Container workload avoids running as UID 0 | `PID 1 runs as non-root UID (or mapped rootless user namespace)` |
| `LASA-CTR-004` | `critical` | `container` | Host container runtime sockets are not mounted into containers | `No docker.sock or containerd.sock accessible inside container` |

## Domain: `credentials`

| ID | Severity | Mandatory baselines | Title | Expected secure state |
| --- | --- | --- | --- | --- |
| `LASA-CRED-001` | `critical` | `general`, `workstation`, `server`, `hardened`, `container`, `wsl` | System TLS private key files are not world-readable or group/world-writable | `cred.unsafe_tls_private_keys = 0` |
| `LASA-CRED-002` | `high` | `general`, `workstation`, `server`, `hardened`, `container`, `wsl` | Cloud, Kubernetes, SSH, and client credential files restrict permissions to owner-only (0600) | `cred.unsafe_secret_file_perms = 0` |
| `LASA-CRED-003` | `medium` | `server`, `hardened` | Core dump directories contain no world-readable crash dump files | `cred.world_readable_coredumps = 0` |

## Domain: `desktop`

| ID | Severity | Mandatory baselines | Title | Expected secure state |
| --- | --- | --- | --- | --- |
| `LASA-DSK-001` | `high` | `general`, `workstation`, `server`, `hardened`, `container`, `wsl` | Display manager automatic login is disabled | `desktop.autologin_enabled = 0` |
| `LASA-DSK-002` | `low` | `server`, `hardened` | Unnecessary workstation peripheral daemons (CUPS/Avahi/Bluetooth) disabled on servers | `desktop.peripheral_daemons_count = 0` |
| `LASA-DSK-003` | `high` | `server`, `hardened` | No unapproved remote desktop or screen-sharing daemons running | `desktop.remote_desktop_daemons_count = 0` |
| `LASA-DSK-004` | `medium` | `workstation` | GNOME workstation dconf policy enforces screen locking | `desktop.screen_lock_configured = 1` |
| `LASA-DSK-005` | `medium` | `workstation` | GNOME workstation dconf policy disables automatic removable media mounting | `desktop.automount_disabled = 1` |
| `LASA-DSK-006` | `low` | `hardened` | USBGuard device authorization policy is configured on physical workstations | `desktop.usbguard_configured = 1` |

## Domain: `filesystem`

| ID | Severity | Mandatory baselines | Title | Expected secure state |
| --- | --- | --- | --- | --- |
| `LASA-FS-001` | `high` | `general`, `workstation`, `server`, `hardened`, `container`, `wsl` | World-writable temporary directories have sticky bit set | `fs.tmp_missing_sticky = 0` |
| `LASA-FS-002` | `high` | `general`, `workstation`, `server`, `hardened`, `container`, `wsl` | No world-writable sensitive system or configuration files | `fs.writable_sensitive_count = 0` |
| `LASA-FS-003` | `medium` | `server`, `hardened` | No unexpected SUID binaries outside standard allowlisted utilities | `fs.unexpected_suid_count = 0` |
| `LASA-FS-004` | `high` | `general`, `workstation`, `server`, `hardened`, `container`, `wsl` | No writable executable paths on privileged or system search directories | `0 writable search-path directories or SUID binaries` |
| `LASA-FS-005` | `high` | `general`, `workstation`, `server`, `hardened`, `wsl` | No dangerous ambient/file capabilities on non-root-safe binaries | `0 unexpected CAP_SYS_ADMIN / CAP_SETUID / CAP_DAC_OVERRIDE file capabilities` |
| `LASA-FS-006` | `medium` | `general`, `workstation`, `server`, `hardened`, `container`, `wsl` | Runtime sockets are not world-writable unless intentionally public | `0 world-writable privileged control sockets (docker.sock, containerd.sock)` |

## Domain: `integrity`

| ID | Severity | Mandatory baselines | Title | Expected secure state |
| --- | --- | --- | --- | --- |
| `LASA-INT-001` | `critical` | `general`, `workstation`, `server`, `hardened`, `wsl` | Critical privileged system binaries match native package database digests | `fim.pkg_mismatch_count = 0 AND fim.pkg_missing_count = 0 AND fim.pkg_complete = true` |
| `LASA-INT-002` | `medium` | `hardened` | File integrity monitoring tool (AIDE) configured | `fim.aide_configured = 1` |
| `LASA-INT-003` | `low` | `hardened` | Linux Integrity Measurement Architecture (IMA) active | `fim.ima_enabled = 1` |
| `LASA-INT-004` | `critical` | `general`, `workstation`, `server`, `hardened`, `container`, `wsl` | User-supplied integrity baseline completely matches host files | `fim.baseline_mismatch_count = 0 AND fim.baseline_missing_count = 0 AND fim.baseline_complete = true` |
| `LASA-ELF-001` | `high` | `general`, `workstation`, `server`, `hardened`, `container`, `wsl` | Audited running executables enforce non-executable stacks (NX / PT_GNU_STACK) | `elf.executable_stack_count = 0` |
| `LASA-ELF-002` | `high` | `general`, `workstation`, `server`, `hardened`, `container`, `wsl` | Audited running executables contain no unsafe RPATH/RUNPATH entries | `elf.unsafe_rpath_count = 0` |
| `LASA-ELF-003` | `medium` | `server`, `hardened` | No running processes execute from deleted on-disk executables | `proc.deleted_executables_count = 0` |
| `LASA-ELF-004` | `high` | `general`, `workstation`, `server`, `hardened`, `container`, `wsl` | Dynamic linker configuration contains no relative or world-writable search paths | `pkg.ldso_unsafe_paths_count = 0` |
| `LASA-ANOM-001` | `high` | `general`, `workstation`, `server`, `hardened`, `container`, `wsl` | No unexpected shared library preload entries in /etc/ld.so.preload | `anomaly.ld_so_preload_entries = 0` |
| `LASA-ANOM-002` | `high` | `server`, `hardened` | No running processes execute directly from /tmp, /var/tmp, /dev/shm, or memfd | `anomaly.volatile_path_processes = 0` |

## Domain: `kernel`

| ID | Severity | Mandatory baselines | Title | Expected secure state |
| --- | --- | --- | --- | --- |
| `LASA-KRN-001` | `high` | `general`, `workstation`, `server`, `hardened`, `wsl` | Full address space layout randomization (ASLR) enabled | `kernel.randomize_va_space = 2` |
| `LASA-KRN-002` | `medium` | `general`, `workstation`, `server`, `hardened`, `wsl` | Kernel pointer addresses restricted from unprivileged users | `kernel.kptr_restrict >= 1 (2 for hardened)` |
| `LASA-KRN-003` | `medium` | `general`, `workstation`, `server`, `hardened`, `wsl` | Kernel ring buffer (dmesg) restricted from unprivileged users | `kernel.dmesg_restrict = 1` |
| `LASA-KRN-004` | `medium` | `general`, `workstation`, `server`, `hardened`, `wsl` | Yama ptrace scope restricts process memory inspection | `kernel.yama.ptrace_scope >= 1` |
| `LASA-KRN-005` | `high` | `general`, `workstation`, `server`, `hardened`, `wsl` | Unprivileged eBPF syscall disabled | `kernel.unprivileged_bpf_disabled >= 1` |
| `LASA-KRN-006` | `medium` | `server`, `hardened` | eBPF JIT compiler hardening enabled | `net.core.bpf_jit_harden = 2` |
| `LASA-KRN-007` | `medium` | `general`, `workstation`, `server`, `hardened`, `wsl` | Symlink following restricted in world-writable sticky directories | `fs.protected_symlinks = 1` |
| `LASA-KRN-008` | `medium` | `general`, `workstation`, `server`, `hardened`, `wsl` | Hardlink creation restricted to owned readable/writable files | `fs.protected_hardlinks = 1` |
| `LASA-KRN-009` | `medium` | `general`, `workstation`, `server`, `hardened`, `wsl` | Protected FIFO creation enabled in sticky directories | `fs.protected_fifos >= 1 (2 for hardened)` |
| `LASA-KRN-010` | `medium` | `general`, `workstation`, `server`, `hardened`, `wsl` | Protected regular file creation enabled in sticky directories | `fs.protected_regular >= 1 (2 for hardened)` |
| `LASA-KRN-011` | `medium` | `general`, `workstation`, `server`, `hardened`, `wsl` | Core dumps disabled for SUID/privileged processes | `fs.suid_dumpable = 0` |
| `LASA-KRN-012` | `medium` | `general`, `workstation`, `server`, `hardened`, `wsl` | Minimum virtual address for mmap enforces null-dereference protection | `vm.mmap_min_addr >= 65536` |
| `LASA-KRN-013` | `low` | `server`, `hardened` | Kernel performance events restricted from unprivileged users | `kernel.perf_event_paranoid >= 2` |
| `LASA-KRN-014` | `medium` | `hardened` | kexec kernel replacement disabled | `kernel.kexec_load_disabled = 1` |
| `LASA-KRN-015` | `low` | `hardened` | Magic SysRq key disabled or strictly restricted | `kernel.sysrq = 0` |
| `LASA-KRN-016` | `medium` | `hardened` | Kernel lockdown LSM enabled (integrity or confidentiality) | `kernel.security.lockdown in [integrity] or [confidentiality]` |
| `LASA-KRN-017` | `medium` | `hardened` | Kernel module signature enforcement enabled | `kernel.module.sig_enforce = Y or 1` |
| `LASA-KRN-018` | `medium` | `hardened` | Unprivileged user namespaces restricted on hardened hosts | `kernel.unprivileged_userns_clone = 0 or user.max_user_namespaces = 0` |
| `LASA-KRN-019` | `high` | `general`, `workstation`, `server`, `hardened` | CPU hardware vulnerability mitigations active | `kernel.cpu_vulns_unmitigated = 0` |
| `LASA-KRN-020` | `low` | `server`, `hardened` | Persistent sysctl configuration matches running kernel values | `kernel.sysctl_persistent_conflicts = 0` |
| `LASA-KRN-021` | `medium` | `hardened` | No unsigned or out-of-tree kernel modules loaded | `kernel.unsigned_modules_count = 0 AND kernel.out_of_tree_modules_count = 0` |
| `LASA-KRN-022` | `medium` | `hardened` | Kernel build enforces strict kernel and module RWX memory protections | `CONFIG_STRICT_KERNEL_RWX=y AND CONFIG_STRICT_MODULE_RWX=y` |
| `LASA-KRN-023` | `medium` | `hardened` | Kernel build enables KASLR and strong stack protector | `CONFIG_RANDOMIZE_BASE=y AND CONFIG_STACKPROTECTOR_STRONG=y` |
| `LASA-KRN-024` | `low` | `hardened` | Kernel build enables hardened usercopy bounds checking | `CONFIG_HARDENED_USERCOPY=y` |
| `LASA-KRN-025` | `low` | `hardened` | IOMMU DMA isolation active on physical host | `kernel.iommu_enabled = 1` |
| `LASA-KRN-026` | `high` | `server`, `hardened` | Hardware CPU vulnerability mitigations are active (no unmitigated sysfs entries) | `kernel.cpu_vulns_unmitigated_count = 0` |
| `LASA-KRN-027` | `low` | `hardened` | Kernel build initializes heap allocations to zero by default | `CONFIG_INIT_ON_ALLOC_DEFAULT_ON=y` |
| `LASA-KRN-028` | `low` | `hardened` | Kernel build zeroes freed memory pages by default | `CONFIG_INIT_ON_FREE_DEFAULT_ON=y` |
| `LASA-KRN-029` | `low` | `hardened` | Kernel build hardens SLAB/SLUB allocator freelists | `CONFIG_SLAB_FREELIST_HARDENED=y` |
| `LASA-KRN-030` | `low` | `hardened` | Kernel build enables Control-Flow Integrity (CFI / x86 IBT / ARM64 BTI) | `CONFIG_CFI_CLANG=y OR CONFIG_X86_KERNEL_IBT=y OR CONFIG_ARM64_BTI_KERNEL=y` |
| `LASA-KRN-031` | `medium` | `hardened` | Kernel build enforces kernel page table isolation (PTI / KPTI) | `CONFIG_PAGE_TABLE_ISOLATION=y OR CONFIG_UNMAP_KERNEL_AT_EL0=y` |
| `LASA-KRN-032` | `medium` | `hardened` | Kernel taint bitmask confirms no unsigned or out-of-tree module taint | `kernel.tainted_unsigned_module = 0 AND kernel.tainted_out_of_tree_module = 0` |
| `LASA-KRN-033` | `low` | `hardened` | Kernel build enforces mandatory module signature verification | `CONFIG_MODULE_SIG_FORCE=y` |

## Domain: `logging`

| ID | Severity | Mandatory baselines | Title | Expected secure state |
| --- | --- | --- | --- | --- |
| `LASA-LOG-001` | `high` | `server`, `hardened` | Linux Audit daemon (auditd) is installed and running | `audit.running = 1` |
| `LASA-LOG-002` | `medium` | `server`, `hardened` | Audit rules monitor identity, sudo scope, and kernel modules | `audit.covers_identity=1, audit.covers_sudo=1, audit.covers_modules=1` |
| `LASA-LOG-003` | `medium` | `hardened` | Audit configuration is locked immutable (-e 2) | `audit.immutable = 1` |
| `LASA-LOG-004` | `medium` | `general`, `workstation`, `server`, `hardened` | System logging daemon (journald or syslog) is active | `log.any_logging_active = 1` |
| `LASA-LOG-005` | `medium` | `server`, `hardened` | systemd-journald stores logs persistently to disk | `log.journald_persistent = 1` |
| `LASA-LOG-006` | `high` | `general`, `workstation`, `server`, `hardened`, `container`, `wsl` | /var/log directory is not world-writable | `log.var_log_world_writable = 0` |
| `LASA-LOG-007` | `medium` | `server`, `hardened` | Time synchronization daemon is active (chrony, timesyncd, or ntpd) | `time.sync_running = 1` |
| `LASA-LOG-008` | `high` | `server`, `hardened` | Linux kernel audit subsystem enabled at runtime (NETLINK_AUDIT AUDIT_GET) | `audit.kernel_enabled >= 1` |
| `LASA-LOG-009` | `medium` | `hardened` | Linux kernel audit subsystem has zero lost audit events | `audit.kernel_lost = 0` |
| `LASA-LOG-010` | `medium` | `server`, `hardened` | Remote syslog forwarding uses TLS encryption | `log.remote_forwarding_tls = 1` |

## Domain: `mac`

| ID | Severity | Mandatory baselines | Title | Expected secure state |
| --- | --- | --- | --- | --- |
| `LASA-MAC-001` | `high` | `general`, `workstation`, `server`, `hardened` | Mandatory Access Control (AppArmor or SELinux) is active and enforcing | `mac.enforcing = 1` |
| `LASA-MAC-002` | `medium` | `hardened` | No AppArmor profiles left in complain-only mode | `mac.apparmor_profiles_complain = 0` |
| `LASA-MAC-003` | `high` | `general`, `workstation`, `server`, `hardened` | SELinux persistent config matches enforcing policy | `mac.selinux_config = enforcing` |
| `LASA-MAC-004` | `medium` | `hardened` | Network-listening services are confined by MAC policies | `mac.unconfined_listeners = 0` |
| `LASA-MAC-005` | `low` | `hardened` | Landlock LSM enabled in running kernel LSM stack | `mac.landlock_enabled = 1` |
| `LASA-MAC-006` | `medium` | `hardened` | Kernel Lockdown LSM active (integrity or confidentiality mode) | `mac.lockdown_mode = integrity or confidentiality` |
| `LASA-MAC-007` | `low` | `hardened` | Landlock unprivileged sandboxing LSM is enabled in the kernel | `mac.landlock_enabled = 1` |
| `LASA-MAC-008` | `medium` | `server`, `hardened` | Yama ptrace-restriction LSM is stacked in the running kernel | `mac.yama_enabled = 1` |
| `LASA-MAC-009` | `medium` | `hardened` | Kernel Lockdown LSM active in integrity or confidentiality mode | `mac.lockdown_mode in [integrity, confidentiality]` |

## Domain: `network`

| ID | Severity | Mandatory baselines | Title | Expected secure state |
| --- | --- | --- | --- | --- |
| `LASA-NET-001` | `high` | `general`, `workstation`, `server`, `hardened` | Host firewall is actively filtering in the running kernel | `firewall.active = true (live kernel nftables or legacy iptables ruleset)` |
| `LASA-NET-002` | `high` | `server`, `hardened` | Host firewall enforces effective default-deny inbound policy (IPv4 and IPv6) | `firewall.default_input_deny = true (both IPv4 and IPv6 without unconditional broad accept overrides)` |
| `LASA-NET-003` | `medium` | `server`, `hardened` | IPv4 packet forwarding disabled (non-router host) | `net.ipv4.ip_forward = 0` |
| `LASA-NET-004` | `medium` | `server`, `hardened` | IPv6 packet forwarding disabled (non-router host) | `net.ipv6.conf.all.forwarding = 0` |
| `LASA-NET-005` | `medium` | `general`, `workstation`, `server`, `hardened`, `wsl` | IPv4 source-routed packets rejected (all interfaces) | `net.ipv4.conf.all.accept_source_route = 0` |
| `LASA-NET-006` | `medium` | `general`, `workstation`, `server`, `hardened`, `wsl` | IPv4 source-routed packets rejected (default interfaces) | `net.ipv4.conf.default.accept_source_route = 0` |
| `LASA-NET-007` | `medium` | `general`, `workstation`, `server`, `hardened`, `wsl` | IPv6 source-routed packets rejected | `net.ipv6.conf.all.accept_source_route = 0` |
| `LASA-NET-008` | `medium` | `general`, `workstation`, `server`, `hardened`, `wsl` | IPv4 ICMP redirects not accepted (all interfaces) | `net.ipv4.conf.all.accept_redirects = 0` |
| `LASA-NET-009` | `medium` | `general`, `workstation`, `server`, `hardened`, `wsl` | IPv4 ICMP redirects not accepted (default interfaces) | `net.ipv4.conf.default.accept_redirects = 0` |
| `LASA-NET-010` | `medium` | `general`, `workstation`, `server`, `hardened`, `wsl` | IPv6 ICMP redirects not accepted | `net.ipv6.conf.all.accept_redirects = 0` |
| `LASA-NET-011` | `medium` | `server`, `hardened` | IPv4 secure ICMP redirects disabled | `net.ipv4.conf.all.secure_redirects = 0` |
| `LASA-NET-012` | `low` | `server`, `hardened` | ICMP redirect transmission disabled (non-router host) | `net.ipv4.conf.all.send_redirects = 0` |
| `LASA-NET-013` | `medium` | `general`, `workstation`, `server`, `hardened`, `wsl` | Reverse path filtering enabled for IPv4 anti-spoofing | `net.ipv4.conf.all.rp_filter in [1, 2]` |
| `LASA-NET-014` | `medium` | `general`, `workstation`, `server`, `hardened`, `wsl` | TCP SYN cookies enabled | `net.ipv4.tcp_syncookies = 1` |
| `LASA-NET-015` | `low` | `general`, `workstation`, `server`, `hardened`, `wsl` | Broadcast ICMP echo requests ignored | `net.ipv4.icmp_echo_ignore_broadcasts = 1` |
| `LASA-NET-016` | `low` | `server`, `hardened` | Bogus ICMP error responses ignored and martian packets logged | `net.ipv4.icmp_ignore_bogus_error_responses = 1` |
| `LASA-NET-017` | `medium` | `server`, `hardened` | Live kernel firewall state matches persistent configuration (no policy drift) | `firewall.drift_count = 0` |
| `LASA-NET-018` | `high` | `hardened` | No non-loopback network listeners are broadly allowed by local firewall rules | `firewall.listeners_allowed_count = 0` |

## Domain: `packages`

| ID | Severity | Mandatory baselines | Title | Expected secure state |
| --- | --- | --- | --- | --- |
| `LASA-PKG-001` | `critical` | `general`, `workstation`, `server`, `hardened`, `container`, `wsl` | No unsigned or signature-bypassed package repositories configured | `pkg.repo_unsigned_count = 0` |
| `LASA-PKG-002` | `medium` | `general`, `workstation`, `server`, `hardened`, `container`, `wsl` | Package manager global signature verification enabled | `pkg.repo_gpgcheck_global = 1` |
| `LASA-PKG-003` | `low` | `hardened` | Package repositories use encrypted HTTPS transport | `pkg.repo_insecure_http_count = 0` |
| `LASA-PKG-004` | `critical` | `general`, `workstation`, `server`, `hardened`, `container`, `wsl` | No known critical or high installed-package vulnerabilities (offline advisory DB) | `Fresh offline advisory DB covering this distribution with 0 critical/high CVEs` |
| `LASA-PKG-005` | `low` | `server`, `hardened` | Automatic security updates configured | `pkg.auto_updates_enabled = 1` |
| `LASA-PKG-006` | `low` | `server`, `hardened` | Local package repository metadata is reasonably fresh (<= 14 days) | `pkg.cache_age_hours <= 336` |

## Domain: `persistence`

| ID | Severity | Mandatory baselines | Title | Expected secure state |
| --- | --- | --- | --- | --- |
| `LASA-PER-001` | `high` | `general`, `workstation`, `server`, `hardened`, `wsl` | Cron configuration directories and /etc/crontab have strict permissions | `cron.unsafe_perms_count = 0` |
| `LASA-PER-002` | `low` | `server`, `hardened` | Cron access restricted via /etc/cron.allow | `cron.allow_present = 1` |
| `LASA-PER-003` | `low` | `hardened` | Legacy /etc/cron.deny removed in favor of allowlisting | `cron.deny_absent = 1` |
| `LASA-PER-004` | `critical` | `general`, `workstation`, `server`, `hardened`, `container`, `wsl` | No unexpected shared libraries configured in /etc/ld.so.preload | `persist.ld_so_preload_present = 0` |
| `LASA-PER-005` | `high` | `general`, `workstation`, `server`, `hardened`, `container`, `wsl` | Startup, udev, and linker hooks have safe ownership and permissions | `persist.writable_hooks_count = 0` |
| `LASA-PER-006` | `high` | `general`, `workstation`, `server`, `hardened`, `container`, `wsl` | Extended startup and dispatcher hooks are root-owned and non-writable | `persist.writable_extended_hooks = 0` |
| `LASA-PER-007` | `low` | `hardened` | Systemd user lingering is restricted on hardened hosts | `persist.systemd_linger_users = 0` |

## Domain: `services`

| ID | Severity | Mandatory baselines | Title | Expected secure state |
| --- | --- | --- | --- | --- |
| `LASA-SVC-001` | `critical` | `general`, `workstation`, `server`, `hardened`, `container`, `wsl` | No systemd services execute group- or world-writable binaries | `svc.writable_exec_count = 0` |
| `LASA-SVC-002` | `high` | `general`, `workstation`, `server`, `hardened`, `container`, `wsl` | No systemd unit files are group- or world-writable | `svc.writable_unit_files = 0` |
| `LASA-SVC-003` | `high` | `general`, `workstation`, `server`, `hardened`, `wsl` | Systemd EnvironmentFile files are not world-readable or writable | `svc.permissive_env_files = 0` |
| `LASA-SVC-004` | `medium` | `hardened` | Enabled root systemd services apply sandboxing directives | `svc.root_unhardened_count = 0` |
| `LASA-SVC-005` | `medium` | `hardened` | Enabled systemd services enforce NoNewPrivileges=yes | `svc.missing_no_new_privs_count = 0` |
| `LASA-SVC-006` | `medium` | `hardened` | Enabled systemd services enforce filesystem isolation via ProtectSystem | `svc.missing_protect_system_count = 0` |
| `LASA-SVC-007` | `low` | `hardened` | Enabled systemd services enforce PrivateTmp and PrivateDevices | `svc.missing_private_tmp_count = 0 AND svc.missing_private_devices_count = 0` |
| `LASA-SVC-008` | `low` | `hardened` | Enabled systemd services apply SystemCallFilter and RestrictSUIDSGID | `svc.missing_syscall_filter_count = 0 AND svc.missing_restrict_suid_sgid_count = 0` |
| `LASA-SVC-009` | `critical` | `general`, `workstation`, `server`, `hardened`, `container`, `wsl` | Init scripts and extended persistence hooks are not group- or world-writable | `svc.writable_init_scripts = 0 AND persist.writable_extended_hooks = 0` |
| `LASA-SVC-010` | `medium` | `hardened` | Enabled systemd services enforce NoNewPrivileges=yes | `svc.missing_no_new_privs_count = 0` |
| `LASA-SVC-011` | `medium` | `hardened` | Enabled systemd services restrict host filesystem writes via ProtectSystem | `svc.missing_protect_system_count = 0` |
| `LASA-SVC-012` | `low` | `hardened` | Enabled systemd services isolate temporary storage via PrivateTmp=yes | `svc.missing_private_tmp_count = 0` |
| `LASA-SVC-013` | `medium` | `hardened` | Enabled systemd services isolate physical devices via PrivateDevices=yes | `svc.missing_private_devices_count = 0` |
| `LASA-SVC-014` | `medium` | `hardened` | Enabled systemd services protect kernel tunables and modules | `svc.missing_protect_kernel_count = 0` |
| `LASA-SVC-015` | `medium` | `hardened` | Enabled systemd services apply seccomp SystemCallFilter allowlists | `svc.missing_syscall_filter_count = 0` |
| `LASA-SVC-016` | `low` | `hardened` | Enabled systemd services block SUID/SGID creation via RestrictSUIDSGID=yes | `svc.missing_restrict_suid_sgid_count = 0` |
| `LASA-SVC-017` | `medium` | `hardened` | Enabled systemd services define explicit CapabilityBoundingSet limits | `svc.unbounded_cap_bounding_count = 0` |
| `LASA-SVC-018` | `high` | `general`, `workstation`, `server`, `hardened`, `container`, `wsl` | Legacy /etc/init.d service scripts are not group- or world-writable | `svc.writable_init_scripts = 0` |

## Domain: `ssh`

| ID | Severity | Mandatory baselines | Title | Expected secure state |
| --- | --- | --- | --- | --- |
| `LASA-SSH-001` | `high` | `general`, `workstation`, `server`, `hardened`, `wsl` | SSH direct root login disabled | `ssh.permit_root_login = no` |
| `LASA-SSH-002` | `high` | `server`, `hardened` | SSH password authentication disabled | `ssh.password_authentication = no` |
| `LASA-SSH-003` | `critical` | `general`, `workstation`, `server`, `hardened`, `container`, `wsl` | SSH empty password authentication disabled | `ssh.permit_empty_passwords = no` |
| `LASA-SSH-004` | `medium` | `general`, `workstation`, `server`, `hardened`, `wsl` | SSH public key authentication enabled | `ssh.pubkey_authentication = yes` |
| `LASA-SSH-005` | `medium` | `general`, `workstation`, `server`, `hardened`, `wsl` | SSH MaxAuthTries limited to 4 or fewer | `ssh.max_auth_tries <= 4` |
| `LASA-SSH-006` | `low` | `server`, `hardened` | SSH LoginGraceTime limited to 60 seconds or less | `ssh.login_grace_time in 1..60` |
| `LASA-SSH-007` | `low` | `server`, `hardened` | SSH idle session timeout configured | `ssh.client_alive_interval in 1..900` |
| `LASA-SSH-008` | `medium` | `general`, `workstation`, `server`, `hardened`, `wsl` | SSH X11 forwarding disabled | `ssh.x11_forwarding = no` |
| `LASA-SSH-009` | `medium` | `server`, `hardened` | SSH agent forwarding disabled | `ssh.allow_agent_forwarding = no` |
| `LASA-SSH-010` | `medium` | `hardened` | SSH TCP port forwarding disabled | `ssh.allow_tcp_forwarding = no` |
| `LASA-SSH-011` | `medium` | `general`, `workstation`, `server`, `hardened`, `wsl` | SSH user environment overrides disabled | `ssh.permit_user_environment = no` |
| `LASA-SSH-012` | `medium` | `general`, `workstation`, `server`, `hardened`, `wsl` | SSH host-based authentication disabled | `ssh.hostbased_authentication = no` |
| `LASA-SSH-013` | `medium` | `general`, `workstation`, `server`, `hardened`, `wsl` | SSH strict file permission checks enabled (StrictModes) | `ssh.strict_modes = yes` |
| `LASA-SSH-014` | `medium` | `server`, `hardened` | SSH access restricted to explicit users or groups | `ssh.access_restricted = true` |
| `LASA-SSH-015` | `high` | `general`, `workstation`, `server`, `hardened`, `wsl` | No deprecated or weak SSH cryptographic algorithms configured | `ssh.weak_crypto_count = 0` |
| `LASA-SSH-016` | `high` | `general`, `workstation`, `server`, `hardened`, `wsl` | SSH configuration and private host keys have strict permissions | `ssh.unsafe_file_perms = 0` |
| `LASA-SSH-017` | `medium` | `hardened` | OpenSSH server disables SSH agent forwarding | `ssh.allow_agent_forwarding = no` |
| `LASA-SSH-018` | `medium` | `server`, `hardened` | OpenSSH server disables PermitTunnel and GatewayPorts | `ssh.permit_tunnel = no AND ssh.gateway_ports = no` |
| `LASA-SSH-019` | `high` | `general`, `workstation`, `server`, `hardened`, `container`, `wsl` | OpenSSH server enforces StrictModes yes | `ssh.strict_modes = yes` |
| `LASA-SSH-020` | `high` | `general`, `workstation`, `server`, `hardened`, `container`, `wsl` | OpenSSH AuthorizedKeysCommand binary is root-owned and non-writable | `ssh.authorized_keys_command_unsafe = 0` |
| `LASA-SSH-021` | `medium` | `server`, `hardened` | System-wide SSH client config enforces host key verification | `ssh.client_weak_trust_count = 0` |

## Domain: `storage`

| ID | Severity | Mandatory baselines | Title | Expected secure state |
| --- | --- | --- | --- | --- |
| `LASA-MNT-001` | `medium` | `server`, `hardened` | /tmp is mounted on a separate filesystem with nodev and nosuid | `mount.tmp.separate=1, nodev=1, nosuid=1` |
| `LASA-MNT-002` | `low` | `hardened` | /tmp is mounted with noexec | `mount.tmp.noexec = 1` |
| `LASA-MNT-003` | `medium` | `server`, `hardened` | /dev/shm is mounted with nodev, nosuid, and noexec | `mount.dev_shm.nodev=1, nosuid=1, noexec=1` |
| `LASA-MNT-004` | `low` | `hardened` | /var/tmp is mounted separately with nodev, nosuid, noexec | `mount.var_tmp.separate=1, nodev=1, nosuid=1` |
| `LASA-MNT-005` | `low` | `hardened` | /home is mounted with nodev | `mount.home.nodev = 1` |
| `LASA-MNT-006` | `medium` | `workstation`, `hardened` | Disk encryption (LUKS / dm-crypt) evidence detected on workstations | `storage.disk_encryption_detected = 1` |
| `LASA-MNT-007` | `low` | `hardened` | No unexpected unencrypted network filesystems mounted | `mount.network_fs_count = 0` |
| `LASA-MNT-008` | `medium` | `hardened` | Active swap space is encrypted (or swap is disabled) | `storage.swap_unencrypted_count = 0` |

## Domain: `sudo`

| ID | Severity | Mandatory baselines | Title | Expected secure state |
| --- | --- | --- | --- | --- |
| `LASA-SUDO-001` | `critical` | `general`, `workstation`, `server`, `hardened`, `container`, `wsl` | Sudoers files have safe ownership and permissions | `sudo.unsafe_file_perms = 0` |
| `LASA-SUDO-002` | `high` | `server`, `hardened` | No unrestricted NOPASSWD: ALL rules in sudoers | `sudo.nopasswd_all = 0` |
| `LASA-SUDO-003` | `critical` | `general`, `workstation`, `server`, `hardened`, `wsl` | Sudo global authentication is not disabled (!authenticate) | `sudo.no_authenticate = false` |
| `LASA-SUDO-004` | `medium` | `server`, `hardened` | Sudo executes commands in a pseudo-terminal (use_pty) | `sudo.use_pty = true` |
| `LASA-SUDO-005` | `medium` | `server`, `hardened` | Sudo configures a dedicated audit log file | `sudo.logfile = true` |
| `LASA-SUDO-006` | `high` | `general`, `workstation`, `server`, `hardened`, `wsl` | Sudo resets caller environment (env_reset) | `sudo.env_reset = true` |
| `LASA-SUDO-007` | `high` | `general`, `workstation`, `server`, `hardened`, `wsl` | Sudo does not preserve dangerous environment variables | `sudo.unsafe_env_keep = 0` |
| `LASA-SUDO-008` | `medium` | `general`, `workstation`, `server`, `hardened`, `wsl` | Sudo enforces a trusted secure_path | `sudo.secure_path = true` |
| `LASA-SUDO-009` | `high` | `general`, `workstation`, `server`, `hardened`, `container`, `wsl` | OpenDoas configuration has no unrestricted passwordless root rules | `priv.doas_nopass_unrestricted = 0` |
| `LASA-SUDO-010` | `high` | `general`, `workstation`, `server`, `hardened`, `container`, `wsl` | Polkit rules are root-owned, non-writable, and free of unconditional Result.YES bypasses | `priv.polkit_writable_rules = 0 AND priv.polkit_unconditional_allow = 0` |
| `LASA-SUDO-011` | `medium` | `server`, `hardened` | Custom D-Bus system bus policies avoid wildcard default allow directives | `priv.dbus_broad_default_policies = 0` |
| `LASA-SUDO-012` | `high` | `hardened` | No non-root users hold root-equivalent host group memberships (docker/lxd/incus/libvirt/disk/shadow) | `priv.root_equiv_group_members = 0` |

## Domain: `tls`

| ID | Severity | Mandatory baselines | Title | Expected secure state |
| --- | --- | --- | --- | --- |
| `LASA-TLS-001` | `high` | `general`, `workstation`, `server`, `hardened`, `container`, `wsl` | No expired public TLS certificates installed in audited service directories | `tls.expired_certs_count = 0` |
| `LASA-TLS-002` | `high` | `general`, `workstation`, `server`, `hardened`, `container`, `wsl` | Audited TLS certificates use strong signatures and >= 2048-bit RSA keys | `tls.weak_sig_certs_count = 0 AND tls.weak_key_certs_count = 0` |
| `LASA-TLS-003` | `high` | `server`, `hardened` | No sensitive plaintext protocols (FTP/Telnet/Redis/Memcached/Elasticsearch/MongoDB) bound beyond loopback | `tls.plaintext_sensitive_listeners = 0` |

## Domain: `workloads`

| ID | Severity | Mandatory baselines | Title | Expected secure state |
| --- | --- | --- | --- | --- |
| `LASA-WKL-001` | `high` | `general`, `workstation`, `server`, `hardened`, `container`, `wsl` | Installed web servers and reverse proxies (Nginx/Apache/Caddy/HAProxy/Traefik) avoid insecure TLS and unauthenticated dashboards | `workload.web_proxy_issues_count = 0` |
| `LASA-WKL-002` | `critical` | `general`, `workstation`, `server`, `hardened`, `container`, `wsl` | Installed databases (PostgreSQL/MySQL/MariaDB/MongoDB) enforce authentication and TLS | `workload.database_issues_count = 0` |
| `LASA-WKL-003` | `critical` | `general`, `workstation`, `server`, `hardened`, `container`, `wsl` | Installed caches (Redis/Memcached) enforce protected mode, authentication, and loopback binding | `workload.cache_issues_count = 0` |
| `LASA-WKL-004` | `high` | `general`, `workstation`, `server`, `hardened`, `container`, `wsl` | Installed search engines and message brokers (Elasticsearch/OpenSearch/RabbitMQ/Kafka/Mosquitto) enforce authentication | `workload.search_broker_issues_count = 0` |
| `LASA-WKL-005` | `high` | `general`, `workstation`, `server`, `hardened`, `container`, `wsl` | File sharing services (Samba/NFS/FTP) prohibit anonymous/guest access, SMBv1, and NFS no_root_squash | `workload.fileshare_issues_count = 0` |
| `LASA-WKL-006` | `high` | `general`, `workstation`, `server`, `hardened`, `container`, `wsl` | DNS and Mail servers (BIND/Postfix/Dovecot) prohibit open recursion, open relay, and disabled TLS | `workload.dns_mail_issues_count = 0` |
| `LASA-WKL-007` | `high` | `general`, `workstation`, `server`, `hardened`, `container`, `wsl` | Observability and CI/CD workloads (Grafana/Jenkins/GitLab Runner) enforce authentication and non-privileged execution | `workload.obs_cicd_issues_count = 0` |
| `LASA-WKL-008` | `high` | `general`, `workstation`, `server`, `hardened`, `container`, `wsl` | Virtualization services (libvirt/QEMU) prohibit unauthenticated TCP and public VNC bindings | `workload.virtualization_issues_count = 0` |
| `LASA-WKL-009` | `high` | `server`, `hardened` | Nginx disables deprecated TLSv1.0/TLSv1.1/SSLv3 protocols | `workload.nginx.legacy_tls = 0` |
| `LASA-WKL-010` | `medium` | `server`, `hardened` | Nginx disables directory listing (autoindex) | `workload.nginx.autoindex_on = 0` |
| `LASA-WKL-011` | `medium` | `server`, `hardened` | Apache HTTP Server disables the HTTP TRACE method | `workload.apache.trace_enabled = 0` |
| `LASA-WKL-012` | `high` | `server`, `hardened` | Apache HTTP Server disables legacy SSLv3/TLSv1.0/TLSv1.1 protocols | `workload.apache.legacy_tls = 0` |
| `LASA-WKL-013` | `medium` | `server`, `hardened` | Caddy preserves automatic HTTPS enforcement | `workload.caddy.auto_https_off = 0` |
| `LASA-WKL-014` | `high` | `server`, `hardened` | HAProxy stats interface requires authentication | `workload.haproxy.unauth_stats = 0` |
| `LASA-WKL-015` | `high` | `general`, `workstation`, `server`, `hardened`, `container`, `wsl` | Traefik disables insecure unauthenticated dashboard/API mode | `workload.traefik.api_insecure = 0` |
| `LASA-WKL-016` | `critical` | `general`, `workstation`, `server`, `hardened`, `container`, `wsl` | PostgreSQL pg_hba.conf prohibits passwordless network 'trust' authentication | `workload.postgresql.host_trust_auth = 0` |
| `LASA-WKL-017` | `high` | `server`, `hardened` | PostgreSQL enables TLS encryption (ssl != off) | `workload.postgresql.ssl_off = 0` |
| `LASA-WKL-018` | `critical` | `general`, `workstation`, `server`, `hardened`, `container`, `wsl` | MySQL/MariaDB prohibits skip-grant-tables authentication bypass | `workload.mysql.skip_grant_tables = 0` |
| `LASA-WKL-019` | `high` | `server`, `hardened` | MySQL/MariaDB does not bind indiscriminately to 0.0.0.0 | `workload.mysql.public_bind = 0` |
| `LASA-WKL-020` | `critical` | `general`, `workstation`, `server`, `hardened`, `container`, `wsl` | MongoDB enforces role-based access control (security.authorization: enabled) | `workload.mongodb.auth_disabled = 0` |
| `LASA-WKL-021` | `high` | `general`, `workstation`, `server`, `hardened`, `container`, `wsl` | Redis keeps protected-mode enabled | `workload.redis.protected_mode_off = 0` |
| `LASA-WKL-022` | `critical` | `general`, `workstation`, `server`, `hardened`, `container`, `wsl` | Redis prohibits unauthenticated non-loopback network listeners | `workload.redis.unauth_public_bind = 0` |
| `LASA-WKL-023` | `high` | `general`, `workstation`, `server`, `hardened`, `container`, `wsl` | Memcached binds to loopback rather than 0.0.0.0 | `workload.memcached.public_bind = 0` |
| `LASA-WKL-024` | `critical` | `general`, `workstation`, `server`, `hardened`, `container`, `wsl` | Elasticsearch keeps xpack.security enabled | `workload.elasticsearch.security_disabled = 0` |
| `LASA-WKL-025` | `critical` | `general`, `workstation`, `server`, `hardened`, `container`, `wsl` | OpenSearch keeps the security plugin enabled | `workload.opensearch.security_disabled = 0` |
| `LASA-WKL-026` | `high` | `general`, `workstation`, `server`, `hardened`, `container`, `wsl` | RabbitMQ restricts the default guest account to loopback | `workload.rabbitmq.remote_guest = 0` |
| `LASA-WKL-027` | `high` | `server`, `hardened` | Kafka prohibits wildcard PLAINTEXT://0.0.0.0 listeners | `workload.kafka.plaintext_public = 0` |
| `LASA-WKL-028` | `high` | `server`, `hardened` | Mosquitto MQTT broker disables anonymous client connections | `workload.mosquitto.anonymous_allowed = 0` |
| `LASA-WKL-029` | `high` | `server`, `hardened` | Samba disables guest shares and legacy SMBv1/NT1 protocols | `workload.samba.guest_or_smb1 = 0` |
| `LASA-WKL-030` | `critical` | `general`, `workstation`, `server`, `hardened`, `container`, `wsl` | NFS exports prohibit no_root_squash and wildcard read-write exports | `workload.nfs.insecure_export = 0` |
| `LASA-WKL-031` | `high` | `server`, `hardened` | vsftpd disables anonymous login and enforces TLS | `workload.vsftpd.insecure = 0` |
| `LASA-WKL-032` | `high` | `server`, `hardened` | BIND DNS restricts recursion and zone transfers from 'any' | `workload.bind.open_recursion_or_transfer = 0` |
| `LASA-WKL-033` | `high` | `server`, `hardened` | Unbound DNS resolver does not allow recursion from 0.0.0.0/0 or ::0/0 | `workload.unbound.open_access = 0` |
| `LASA-WKL-034` | `medium` | `server`, `hardened` | dnsmasq restricts wildcard DNS listening with bind-interfaces | `workload.dnsmasq.public_dns = 0` |
| `LASA-WKL-035` | `high` | `server`, `hardened` | Postfix enables SMTP TLS and prohibits 0.0.0.0/0 open relay | `workload.postfix.tls_off_or_open_relay = 0` |
| `LASA-WKL-036` | `high` | `server`, `hardened` | Dovecot enforces TLS and prohibits unencrypted plaintext authentication | `workload.dovecot.insecure_ssl_or_plaintext_auth = 0` |
| `LASA-WKL-037` | `high` | `server`, `hardened` | Exim mail server prohibits wildcard open relay configuration | `workload.exim.open_relay = 0` |
| `LASA-WKL-038` | `medium` | `server`, `hardened` | Grafana disables anonymous dashboard authentication | `workload.grafana.anonymous_auth = 0` |
| `LASA-WKL-039` | `medium` | `server`, `hardened` | Prometheus server does not expose unauthenticated non-loopback listeners | `workload.prometheus.public_unauth = 0` |
| `LASA-WKL-040` | `critical` | `general`, `workstation`, `server`, `hardened`, `container`, `wsl` | Jenkins enforces authentication and does not execute as root | `workload.jenkins.security_disabled = 0` |
| `LASA-WKL-041` | `high` | `general`, `workstation`, `server`, `hardened`, `container`, `wsl` | GitLab Runner avoids privileged containers and host docker.sock mounts | `workload.gitlab_runner.privileged_or_sock = 0` |
| `LASA-WKL-042` | `high` | `general`, `workstation`, `server`, `hardened`, `container`, `wsl` | GitHub Actions self-hosted runner executes as a non-root user | `workload.github_runner.running_as_root = 0` |
| `LASA-WKL-043` | `high` | `general`, `workstation`, `server`, `hardened`, `container`, `wsl` | Azure DevOps self-hosted agent executes as a non-root user | `workload.azdo_agent.running_as_root = 0` |
| `LASA-WKL-044` | `high` | `general`, `workstation`, `server`, `hardened`, `container`, `wsl` | libvirt/QEMU prohibits unauthenticated TCP management and unconfined root QEMU | `workload.libvirt.insecure_management = 0` |

## Domain: `wsl`

| ID | Severity | Mandatory baselines | Title | Expected secure state |
| --- | --- | --- | --- | --- |
| `LASA-WSL-001` | `high` | `wsl` | WSL Windows binary interop disabled in configuration and runtime | `wsl.interop_enabled = false AND runtime binfmt_misc WSLInterop inactive` |
| `LASA-WSL-002` | `medium` | `wsl` | WSL does not append Windows PATH into Linux PATH | `wsl.append_windows_path = false AND wsl.windows_path_entries = 0` |
| `LASA-WSL-003` | `high` | `wsl` | WSL Windows DrvFs mounts enforce Linux permission metadata (or no Windows drives mounted) | `Mount table observed AND wsl.windows_mounts_without_metadata = 0 AND (wsl.automount_enabled = false OR wsl.automount_metadata = true)` |
| `LASA-WSL-004` | `medium` | `wsl` | WSL uses WSL2 architecture (isolated Linux kernel VM) rather than legacy WSL1 | `platform.wsl_version = 2` |
| `LASA-WSL-005` | `low` | `hardened` | WSL systemd support enabled and active for native service and logging controls | `wsl.systemd_enabled = true AND wsl.systemd_runtime_active = true` |
| `LASA-WSL-006` | `medium` | `wsl` | Saved /etc/wsl.conf matches active WSL runtime state (no pending-restart drift) | `wsl.config_runtime_drift_count = 0` |
| `LASA-WSL-007` | `medium` | `hardened` | WSL2 Linux guest has an active runtime inbound firewall (Windows host firewall not assumed) | `firewall.active = true AND firewall.default_input_deny = true` |
