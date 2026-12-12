# Security Assessment & Strict Verdicts

LASA separates **collector completion** from **host security posture**. A scan that finishes with zero collector errors does not mean the system is secure.

## Explicit control outcomes

Every built-in security control in LASA evaluates to one of six explicit outcomes:

| Outcome | Meaning |
| --- | --- |
| `PASS` | Required local evidence was collected and satisfied the expected secure state. |
| `FAIL` | Required local evidence was collected and violated the expected secure state. |
| `UNKNOWN` | Required evidence was missing, inaccessible (for example permission denied), or stale (for example an unavailable vulnerability database). Never treated as `PASS`. |
| `NOT_APPLICABLE` | Applicability evidence confirmed the control does not apply to this environment (for example SSH controls when OpenSSH is not installed, or GRUB controls inside a container or WSL). |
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

```bash
sudo lasa scan --profile deep --baseline server --enforce-baseline
```

## Assessed security domains

LASA assesses 16 security domains using bounded, read-only local collectors:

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

See the [Security Control Catalog](control-catalog.md) for the complete generated control list.
