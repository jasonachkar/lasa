# Security Control Catalog

LASA evaluates **131 original, evidence-backed Linux security controls** across **16 security domains**.
This catalog is generated directly from `lasa controls list --format json` so documented controls always match the scanner binary.

Each control evaluates to an explicit outcome (`PASS`, `FAIL`, `UNKNOWN`, `NOT_APPLICABLE`, `ERROR`, or `NOT_ASSESSED`).
Missing or inaccessible evidence never produces `PASS`.

## Summary by domain

| Domain | Controls |
| --- | ---: |
| `auth` | 12 |
| `boot` | 4 |
| `container` | 4 |
| `filesystem` | 6 |
| `integrity` | 4 |
| `kernel` | 20 |
| `logging` | 7 |
| `mac` | 4 |
| `network` | 18 |
| `packages` | 6 |
| `persistence` | 5 |
| `services` | 4 |
| `ssh` | 16 |
| `storage` | 7 |
| `sudo` | 8 |
| `wsl` | 6 |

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

## Domain: `boot`

| ID | Severity | Mandatory baselines | Title | Expected secure state |
| --- | --- | --- | --- | --- |
| `LASA-BOOT-001` | `medium` | `hardened` | UEFI Secure Boot is enabled | `boot.secure_boot = 1` |
| `LASA-BOOT-002` | `high` | `general`, `workstation`, `server`, `hardened` | GRUB bootloader configuration has strict root-only permissions | `boot.grub_perms_ok = 1` |
| `LASA-BOOT-003` | `medium` | `hardened` | GRUB bootloader authentication password configured | `boot.grub_password_set = 1` |
| `LASA-BOOT-004` | `critical` | `general`, `workstation`, `server`, `hardened` | Kernel boot parameters do not disable CPU mitigations or MAC | `boot.cmdline_mitigations_off=0 and boot.cmdline_mac_disabled=0` |

## Domain: `container`

| ID | Severity | Mandatory baselines | Title | Expected secure state |
| --- | --- | --- | --- | --- |
| `LASA-CTR-001` | `high` | `container` | Container workload does not run with full host root capabilities (privileged) | `No container processes with CAP_SYS_ADMIN / full capability sets` |
| `LASA-CTR-002` | `high` | `container` | Container processes enforce NoNewPrivs and seccomp filtering | `Workload processes have NoNewPrivs=1 and seccomp enabled` |
| `LASA-CTR-003` | `medium` | `container` | Container workload avoids running as UID 0 | `PID 1 runs as non-root UID (or mapped rootless user namespace)` |
| `LASA-CTR-004` | `critical` | `container` | Host container runtime sockets are not mounted into containers | `No docker.sock or containerd.sock accessible inside container` |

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

## Domain: `mac`

| ID | Severity | Mandatory baselines | Title | Expected secure state |
| --- | --- | --- | --- | --- |
| `LASA-MAC-001` | `high` | `general`, `workstation`, `server`, `hardened` | Mandatory Access Control (AppArmor or SELinux) is active and enforcing | `mac.enforcing = 1` |
| `LASA-MAC-002` | `medium` | `hardened` | No AppArmor profiles left in complain-only mode | `mac.apparmor_profiles_complain = 0` |
| `LASA-MAC-003` | `high` | `general`, `workstation`, `server`, `hardened` | SELinux persistent config matches enforcing policy | `mac.selinux_config = enforcing` |
| `LASA-MAC-004` | `medium` | `hardened` | Network-listening services are confined by MAC policies | `mac.unconfined_listeners = 0` |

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

## Domain: `services`

| ID | Severity | Mandatory baselines | Title | Expected secure state |
| --- | --- | --- | --- | --- |
| `LASA-SVC-001` | `critical` | `general`, `workstation`, `server`, `hardened`, `container`, `wsl` | No systemd services execute group- or world-writable binaries | `svc.writable_exec_count = 0` |
| `LASA-SVC-002` | `high` | `general`, `workstation`, `server`, `hardened`, `container`, `wsl` | No systemd unit files are group- or world-writable | `svc.writable_unit_files = 0` |
| `LASA-SVC-003` | `high` | `general`, `workstation`, `server`, `hardened`, `wsl` | Systemd EnvironmentFile files are not world-readable or writable | `svc.permissive_env_files = 0` |
| `LASA-SVC-004` | `medium` | `hardened` | Enabled root systemd services apply sandboxing directives | `svc.root_unhardened_count = 0` |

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

## Domain: `wsl`

| ID | Severity | Mandatory baselines | Title | Expected secure state |
| --- | --- | --- | --- | --- |
| `LASA-WSL-001` | `high` | `wsl` | WSL Windows binary interop disabled in configuration and runtime | `wsl.interop_enabled = false AND runtime binfmt_misc WSLInterop inactive` |
| `LASA-WSL-002` | `medium` | `wsl` | WSL does not append Windows PATH into Linux PATH | `wsl.append_windows_path = false AND wsl.windows_path_entries = 0` |
| `LASA-WSL-003` | `high` | `wsl` | WSL Windows DrvFs mounts enforce Linux permission metadata (or no Windows drives mounted) | `Mount table observed AND wsl.windows_mounts_without_metadata = 0 AND (wsl.automount_enabled = false OR wsl.automount_metadata = true)` |
| `LASA-WSL-004` | `medium` | `wsl` | WSL uses WSL2 architecture (isolated Linux kernel VM) rather than legacy WSL1 | `platform.wsl_version = 2` |
| `LASA-WSL-005` | `low` | `hardened` | WSL systemd support enabled and active for native service and logging controls | `wsl.systemd_enabled = true AND wsl.systemd_runtime_active = true` |
| `LASA-WSL-006` | `medium` | `wsl` | Saved /etc/wsl.conf matches active WSL runtime state (no pending-restart drift) | `wsl.config_runtime_drift_count = 0` |
