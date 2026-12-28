# Security Assessment & Strict Verdicts

LASA separates **collector completion** from **host security posture**. A scan that finishes with zero collector errors does not mean the system is secure.

## Explicit control outcomes

Every built-in security control in LASA evaluates to one of six explicit outcomes:

| Outcome | Meaning |
| --- | --- |
| `PASS` | Required local evidence was collected and satisfied the expected secure state. |
| `FAIL` | Required local evidence was collected and violated the expected secure state. |
| `UNKNOWN` | Required evidence was missing, inaccessible (for example permission denied), or stale (for example an unavailable vulnerability database). Never treated as `PASS`. |
| `NOT_APPLICABLE` | Applicability evidence confirmed the control does not apply to this environment (for example SSH controls when OpenSSH is not installed, pwquality controls when PAM password-quality enforcement is disabled, or GRUB controls inside a container or WSL). Missing applicability evidence stays `UNKNOWN`. |
| `ERROR` | An error occurred while parsing or evaluating a configured input (such as a malformed `--integrity-baseline` file). |
| `NOT_ASSESSED` | Explicitly excluded by an organizational `--baseline-file` policy with a documented reason. Excluded controls remain visible in policy accounting and are never counted as `PASS`. |

## Strict baseline verdicts

Every scan produces a `BaselineAssessment` verdict independent from collector coverage:

- **`PASS`**: All applicable mandatory controls under the active baseline evaluated to `PASS`.
- **`FAIL`**: One or more mandatory controls evaluated to `FAIL`.
- **`INCONCLUSIVE`**: Zero mandatory controls failed, but one or more mandatory controls were `UNKNOWN`, `ERROR`, or `NOT_ASSESSED` (for example running without root privileges or without a fresh offline vulnerability database).

## Enforcing verdicts in automation

Existing exit codes remain unchanged for script compatibility (`0` completed, `1` `--fail-on` threshold met, `2` operational error, `3` `--strict` incomplete collection, `130` interrupted).

To fail a CI pipeline or host compliance check whenever the baseline verdict is `FAIL` or `INCONCLUSIVE`, pass `--enforce-baseline` (exits `4` after writing the report):

<!-- lasa:os -->
<!-- lasa:os:windows -->
**Windows**

From a terminal opened with **Run as administrator**:

```powershell
lasa scan --profile deep --baseline windows-server --enforce-baseline
```
<!-- lasa:os:macos -->
**macOS**

```sh
sudo lasa scan --profile deep --baseline macos-enterprise --enforce-baseline
```
<!-- lasa:os:linux -->
**Linux**

```sh
sudo lasa scan --profile deep --baseline server --enforce-baseline
```
<!-- lasa:endos -->

## Assessed security domains

LASA includes **2,755 unique, zero-overlap built-in security controls** across three native engines — **935 Linux controls**, **1,058 Windows controls**, and **762 macOS controls** — all evaluated strictly from read-only local evidence without fabricating `PASS` on missing observations.

### Linux domains (935 controls)

- `kernel` — 43 allowlisted sysctl/sysfs controls, CPU vulnerability mitigations, and persistent `/etc/sysctl.d` drift
- `network` — Read-only live kernel Netlink `nftables` and legacy `iptables`/`ip6tables` inspection (IPv4 and IPv6), conservative base-chain policy evaluation, listening-socket firewall correlation, runtime-vs-persistent drift detection, and network hardening sysctls
- `auth` — UID 0 accounts, duplicate IDs, system shells, account DB permissions, PAM quality/lockout, data-minimizing empty-password check
- `ssh` — Effective `sshd_config` with bounded `Include` precedence, `Match` awareness, weak crypto detection, and key permissions
- `sudo` — Sudoers permissions, `#include`/`#includedir`, `NOPASSWD: ALL`, `!authenticate`, `use_pty`, `logfile`, `env_reset`, and `env_keep`
- `filesystem` — Sticky bits on temporary directories, world-writable sensitive paths, unexpected SUID binaries, file capabilities, and runtime sockets
- `storage` — Mount isolation (`nodev`, `nosuid`, `noexec`), LUKS/dm-crypt evidence, and network filesystem mounts
- `packages` — Zero-subprocess native read-only inventory (APT/dpkg, RPM SQLite, Pacman, APK), repository signature enforcement, transport security, and offline CVEs
- `services` — Systemd unit and drop-in sandboxing, writable `ExecStart` binaries, and `EnvironmentFile` permissions
- `persistence` — Cron permissions and allowlists, `/etc/ld.so.preload`, udev, and startup hooks
- `mac` — AppArmor and SELinux enforcement and MAC confinement of network-listening processes
- `logging` — `auditd` rules and immutability, `journald` persistence, syslog, `/var/log` permissions, and time synchronization
- `boot` — UEFI Secure Boot, GRUB permissions and password presence, and security-disabling `/proc/cmdline` flags
- `container` — Container capability, seccomp, non-root UID, and mounted runtime socket checks
- `integrity` — Cross-distribution read-only critical binary verification (`dpkg` md5sums, RPM SQLite SHA-256 headers, Alpine APK `Q1`/`Q2` digests, Arch Pacman mtree SHA-256), AIDE/IMA detection, and hardened `--integrity-baseline` SHA-256/SHA-512 verification with explicit completeness accounting
- `wsl` — WSL1/WSL2 architecture, saved `/etc/wsl.conf` and live runtime interop/PATH/DrvFs mount state, and pending-restart configuration drift detection

### Windows domains (1,058 `LASA-WIN-*` controls)

Ten native zero-subprocess collectors cover all 20 Windows domains (272/272 catalog keys): boot & virtualization security (Secure Boot, TPM, VBS/HVCI, Credential Guard), accounts & UAC/LAPS/user-rights, authentication (NTLM/WDigest/LSA PPL/Kerberos/LDAP/CredSSP), Microsoft Defender & ASR, Windows Firewall & sockets, SMB, Schannel TLS, RDP/WinRM/OpenSSH, SCM services & writable resources, persistence (Run/Winlogon/LSA/COM/Tasks/Print/Netsh), NTFS & registry ACLs, storage/BitLocker/DMA, logging & audit subcategories, Group Policy/MDM, software & offline MSRC CVEs, desktop browsers/Office, Hyper-V/Sandbox/WSL/containers, and server workloads (AD DC, ADCS, IIS, SQL, DNS, DHCP, Docker). See [Windows security assessment](windows-security.md).

### macOS domains (762 `LASA-MACOS-*` controls)

Six native zero-subprocess collectors cover all 20 macOS domains (264/264 catalog keys): platform & boot/SIP/Secure Boot, Gatekeeper/XProtect/MRT/Mach-O `LC_CODE_SIGNATURE`, local accounts & password policies, FileVault & storage, TCC-visible privacy posture, Application Firewall (`alf`) & sharing services, SSH, `LaunchAgents`/`LaunchDaemons`/login items, filesystem & extended ACLs, app sandboxes & entitlements, certificates, audit & logging, MDM profiles, browsers/workloads, and offline Apple GDMF v2 release matching. See [macOS security assessment](macos-security.md).

See the [Security Control Catalog](control-catalog.md) for the complete generated control list.
