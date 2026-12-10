# Troubleshooting and diagnostic reference

[Documentation home](../../README.md)

## Read the whole diagnostic

Start with the failing component, operation and target. The cause explains what LASA could observe, and the suggested action points to the next check. The terminal shows grouped diagnostics. Use `--verbose` for group details or JSON for every diagnostic and its fields.

```sh
lasa doctor --format json
lasa scan --format json --output investigation.report.json
```

A successful report write can contain incomplete collection. `--strict` exposes this as exit 3. Fix the specific cause and rerun; the existence of a previous report does not establish that new settings took effect.

## Common codes

| Code | Why it happens | What to do |
| --- | --- | --- |
| `HOST_UNSUPPORTED` | Incompatible platform or initialization requirement | Use supported Linux and inspect the underlying cause; deep requires explicitly authorized UID 0 |
| `PROC_UNAVAILABLE` / `PROC_RESTRICTED` | Required own-process or boot metadata is absent or denied | Mount supported procfs and authorize its required metadata visibility; reliable process identity needs boot ID |
| `CONFIG_INVALID` | Invalid profile, budget, local rule pack or policy | Correct the named field/path; use generated command help |
| `PERMISSION_DENIED` | Procfs, namespace, ACL or directory policy denied the operation | Check the specific target and namespace; do not grant broad capabilities as a generic fix |
| `PROCESS_VANISHED` | A short-lived process disappeared during its snapshot | Expected under churn; rerun if the process matters; old findings remain uncertain |
| `NETWORK_NAMESPACE_UNREADABLE` | No visible representative could expose a namespace table | Verify process visibility and namespace policy; the scanner cannot infer hidden sockets |
| `NOT_FOUND` | A configured metadata path is absent or not visible | Confirm whether the feature/resource exists in this view; absence is not a blanket secure result |
| `UNSAFE_PATH` | A configured path traverses a symlink or escapes its constrained root | Select the canonical path (for example the output of `realpath`); symlinks are never followed |
| `SYMLINK_NOT_FOLLOWED` | An entry inside a root is a symbolic link; its target is recorded but not inspected | No action unless the target matters; then add its canonical path to `--roots`. Does not make coverage partial |
| `NOT_PRESENT` | A configured root does not exist (for example `/run/docker.sock` without Docker) | No action unless the path should exist. Does not make coverage partial |
| `NOT_SUPPORTED_BY_KERNEL` | The running kernel does not provide this control (for example SELinux on an AppArmor host) | No action. Does not make coverage partial |
| `METADATA_ENCODING` | A path has non-UTF-8 bytes and its JSON label is lossy | Use the diagnostic's quoted byte target for exact filesystem identification |
| `RESOURCE_LIMIT` | A configured or fixed enumeration budget was reached, or file metadata was omitted to keep the report under 64 MiB | Narrow scope or deliberately raise the configurable budget; inspect remaining incomplete coverage |
| `COLLECTION_FAILED` | Metadata could not be safely read or parsed | Inspect operation, target and detailed cause, including truncation/format errors |
| `SCAN_CANCELLED` | Deadline or signal interrupted a collection phase | Increase a too-short deadline or rerun after intentional cancellation |
| `BTF_UNAVAILABLE` | Optional sensor cannot access usable kernel BTF | Use a BTF-enabled supported host; static scans remain available |
| `EBPF_PERMISSION_DENIED` | Kernel policy denied feature probing, loading or attachment | Validate authorized BPF/perf privileges in the relevant user namespace and host policy |
| `EBPF_VERIFIER_REJECTED` | The kernel verifier rejected the program | Preserve verifier output; report exact kernel/configuration to maintainers; never bypass it |
| `TRACEPOINT_UNAVAILABLE` | A required tracepoint or its visibility is missing | Inspect tracefs exposure and supported event sources; unavailable sources are not fabricated |
| `EBPF_LOAD_FAILED` | Object, CO-RE, memory or kernel loading failure | Read the precise cause; verify BTF, helpers, map support and memory limits |
| `EBPF_EVENTS_LOST` | Kernel buffer pressure or retained-event budget discarded events | Treat runtime coverage as incomplete; shorten windows or reduce workload/observation pressure |
| `REPORT_READ_FAILED` / `REPORT_INVALID` | Missing, unsafe, oversized or unsupported report input | Supply the original supported JSON report through a regular non-symlink path |
| `FINDING_NOT_FOUND` | No finding, unique prefix or rule ID matches in the selected report | Use the ID shown by `lasa report` for that scan; prefixes need at least 6 characters |
| `FINDING_AMBIGUOUS` | A prefix or rule ID matches several findings | Use one of the listed IDs or a longer prefix |
| `OUTPUT_WRITE_FAILED` | The destination directory is missing, shared with other users or owned by someone else | Write to a private directory you own; under sudo, your own private directory is accepted |
| `REPORT_INCOMPATIBLE` | Reports cannot be meaningfully compared | Verify host identity and schema/profile context |
| `OUTPUT_WRITE_FAILED` | Destination is unsafe, missing, unwritable or full | Create a private real parent directory; check filesystem capacity and ownership |
| `DAEMON_FAILED` | State lock, persistence, retention or scan failure | Inspect the nested cause and supervisor log; avoid competing daemons in one state directory |

## Permission diagnosis

Root is not a universal solution. Reading other users' procfs links is subject to ptrace policy, namespace ownership, procfs options and LSM policy. Container capability sets can exclude otherwise useful operations even for UID 0. Deep scans require an authorized host context; LASA does not recommend CAP_SYS_ADMIN as a universal workaround.

For eBPF, feature support, BTF and tracepoints are independent prerequisites. CAP_BPF and CAP_PERFMON are commonly relevant on suitable kernels, but host policy and older-kernel behavior still matter. Doctor's visibility checks alone do not establish load permission or event delivery.

## Why no findings appeared

A clean finding list can mean no supported rule matched the observed evidence, that the relevant condition was outside scope, or that needed facts were unknown. Check diagnostics and rule evaluations. The confirmed-exposure predicate is intentionally unknown in static scans; wildcard binding is not enough to satisfy it.

## Why an issue stayed unknown after a change

A missing or inaccessible subject is not a verified fix. Complete a compatible scan that can evaluate the prior subject and establish the relevant negative condition. Resource replacement, cgroup changes, machine-ID changes and rule-version changes can affect identity and continuity.

## Collecting a support bundle

Provide the scanner version, Linux distribution/kernel/architecture, profile, relevant budgets, exact diagnostic codes and a minimized redacted report excerpt. Do not send credentials, process environments, private keys or full infrastructure reports to a public issue. Reports can reveal paths, identities and service topology even without file contents. Use your organization's approved private support channel for sensitive evidence.

## Installation and update troubleshooting

Never work around verification or transport errors by disabling GPG/APK signature verification (`trusted=yes`, `--allow-unauthenticated`, `--nogpgcheck`, `--allow-untrusted`) or disabling TLS certificate validation (`curl -k`).

| Symptom | Likely cause | What to do |
| --- | --- | --- |
| Package not found (`Unable to locate package lasa`, `No match for argument: lasa`) | LASA repository not registered, stale package metadata, or unsupported architecture | Run the one-time repository setup in [installation](installation.md), refresh metadata (`sudo apt update`, `sudo dnf makecache`, `sudo zypper refresh lasa`, `sudo apk update`), and confirm `uname -m` is `x86_64` or `aarch64`. |
| Repository registration failed | Missing `ca-certificates`, `curl`/`wget`, `gnupg`, or insufficient privileges | Install `ca-certificates curl gnupg` from your distro base repo and re-run `bash install-lasa.sh` with a user that can run `sudo` (or as root). |
| Signing key mismatch | Downloaded key does not match the pinned primary fingerprint `93C97405D749DF2D46D803DD5A6DF1D212A34CA4` (network interception, stale mirror, or corrupted download) | Stop installation immediately. Do not trust the key. Re-download `install.sh` over HTTPS from `https://lasa.secureobs.com/install.sh` and compare the key fingerprint against the GitHub repository's `deploy/apt/primary-fingerprint`. |
| Expired signing key / `EXPKEYSIG` / `NO_PUBKEY` | The CI signing subkey rotated since your keyring was installed | Refresh the keyring by re-running `bash install-lasa.sh` (which verifies the pinned primary fingerprint and updates `/usr/share/keyrings/lasa-archive-keyring.gpg` or `/etc/pki/rpm-gpg/RPM-GPG-KEY-lasa`). |
| Repository signature failure (`BADSIG`, `GPG check FAILED`, `UNTRUSTED signature`) | Cached partial metadata during CDN propagation or tampered repository response | Clear local metadata cache (`sudo apt-get clean`, `sudo dnf clean metadata`, `sudo apk cache clean`) and retry. If the error persists, stop and verify the repository status rather than bypassing verification. |
| Unsupported distribution | Distribution lacks a validated native repository or has reached end of life | Review [compatibility](compatibility.md). On compatible Linux kernels (5.6+) without a native repository, explicitly run `bash install-lasa.sh --method standalone`. |
| Unsupported architecture | Host is 32-bit, big-endian, RISC-V, or ppc64le | LASA supports little-endian Linux AMD64 (`x86_64`) and ARM64 (`aarch64`) only. |
| Unsupported kernel (`openat2` ENOSYS/EPERM) | Enterprise Linux 8 (kernel 4.18), older kernel (< 5.6), or restrictive seccomp policy | Upgrade to a supported kernel (Linux 5.6+ or EL 9/10+) or permit `openat2` in the container seccomp profile. LASA has no unsafe path-following fallback. |
| Missing package manager | Minimal container or custom Linux image lacks `apt-get`, `dnf`, `zypper`, `pacman`, or `apk` | Use `bash install-lasa.sh --method standalone` (requires `gpg` and `curl`/`wget` for verification) or build a container image containing the verified release binary. |
| TLS failure (`certificate verify failed`, `SSL error`) | Missing CA bundle, corporate TLS-inspecting proxy, or skewed system clock | Check system time (`date -u`), install `ca-certificates`, or configure your organization's trusted root CA in the OS trust store. Never disable TLS verification. |
| Proxy or firewall restrictions | Outbound HTTPS to `lasa.secureobs.com` or `github.com` / `objects.githubusercontent.com` is blocked | Configure standard `HTTPS_PROXY` / `NO_PROXY` and package-manager proxy settings, or mirror verified release packages internally after verifying `SHA256SUMS` and GitHub attestations. |
| Permission denied | Running native package installation or root-owned standalone update without privileges | Re-run with `sudo` for system package managers or root-owned `/usr/local/bin/lasa`. For Homebrew, never run as root; run as the Homebrew owner instead. |
| Package-manager lock (`/var/lib/dpkg/lock`, `/var/lib/pacman/db.lck`) | Another package-manager process is running | Wait for the active package transaction to finish, then re-run `lasa update`. Do not delete lock files while a package manager is running. |
| Package held / pinned (`apt-mark hold`, `dnf versionlock`, `zypper locks`, `/etc/apk/world`) | Administrator policy pinned `lasa` to a specific version | `lasa update` respects holds and refuses to bypass them. Remove the hold explicitly if authorized (`sudo apt-mark unhold lasa`, `sudo dnf versionlock delete lasa`, `sudo zypper removelock lasa`, or edit `/etc/apk/world`). |
| Multiple LASA installations / wrong executable on PATH | Both a package-managed `/usr/bin/lasa` and a manual `/usr/local/bin/lasa` or `~/.local/bin/lasa` exist | Run `which -a lasa` and remove the duplicate installation you no longer want. `lasa update` warns when additional `lasa` binaries appear on `PATH`. |
| Existing standalone installation conflicts with package install | A manual binary exists in `/usr/local/bin/lasa` while installing `/usr/bin/lasa` | Remove the manual binary after verifying the native package works (`sudo rm /usr/local/bin/lasa`) so `PATH` resolves to `/usr/bin/lasa`. |
| Partial or interrupted installation | Power loss or killed package-manager transaction | Run your package manager's native recovery command (`sudo dpkg --configure -a`, `sudo dnf check`, `sudo apk fix`), then verify with `lasa version` and `lasa doctor`. |
| Failed or interrupted `lasa update` | Network interruption, checksum mismatch, or post-update verification error | For standalone installs, LASA stages on the same filesystem, verifies the new binary before swap, and restores the previous known-good binary if post-update verification fails. For native package managers, inspect the package manager's transaction log and retry once the cause is resolved. |
| Insufficient disk space | Destination filesystem lacks space for staging or package extraction | Free disk space on `/usr` (or `~/.local/bin` for user-local standalone installs) and retry `lasa update`. |
| Corrupted package or failed checksum verification | Truncated download or altered archive bytes | Delete cached downloads, re-download from the official HTTPS URL, and verify `SHA256SUMS` and `gh attestation verify`. |
| Package version mismatch after update | `PATH` still points to an older binary or a cached shell hash points to the old location | Run `hash -r` (bash/zsh), check `which -a lasa`, and confirm `lasa version`. |
| Daemon still running an older executable | `lasa daemon` was running in memory during the upgrade | Restart the service after updating (for example `sudo systemctl restart lasa`). Saved state, reports, and suppressions remain intact. |
