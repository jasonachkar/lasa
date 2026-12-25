# Compatibility, supported behavior and limits

[Documentation home](../../README.md)

## Platform targets

LASA provides native, read-only, zero-subprocess local host scanning across **Linux**, **macOS**, and **Windows**:

- **Linux (`amd64`, `arm64`)**: Static scans require `openat2` (introduced in Linux 5.6; also available in Enterprise Linux 9/10 kernels), procfs, and access to the relevant namespaces and metadata. Syscall filters and procfs restrictions can block collection even on recent kernels.
- **macOS (Apple Silicon `arm64`)**: 762 `LASA-MACOS-*` controls (380 v1–v3 + 382 zero-overlap v4 controls across 20 domains) and 8 read-only collectors, native XNU `csrctl` SIP and `pcblist_n` socket inspection, pure-Go Mach-O CodeDirectory/CodeResources offline verification, BSD/ACL/chflags authorization engine with live XNU oracle, Darwin trust graph, native `kqueue` FIM, and offline Apple GDMF v2 vulnerability matching. See [macOS security assessment](macos-security.md).
- **Windows (`amd64`, `arm64`)**: 1,058 `LASA-WIN-*` controls (380 v1–v3 + 678 zero-overlap v4 controls) and 12 read-only collectors, native Win32 offline `WinVerifyTrust`/`CryptCATAdmin`, bounded count-only `EvtQuery`, `NetLocalGroupGetMembers`/`LookupAccount`, read-only COM/WMI (`root\subscription` & `Win32_EncryptableVolume`), Win32 binary SD/SDDL authorization engine with Win32 oracle, per-resource + aggregate trust graph, `ReadDirectoryChangesW` FIM, and offline Microsoft MSRC CVRF v3.0 / CSAF v2 vulnerability matching. See [Windows security assessment](windows-security.md).
- **WSL2**: Supported through any compatible Linux distribution below where `openat2` and procfs are available; native Windows processes and listeners remain invisible from inside WSL2. See [WSL security assessment](wsl-security.md).

Run `lasa doctor` on any target system to inspect available visibility before scanning.

## Linux distribution support matrix

Container tests verify native repository trust, package installation, `lasa doctor`, scanning (JSON/HTML/SARIF), `lasa update`, and package removal. Host-level systemd services and privileged eBPF attachment still require target-host validation.

| Distribution | Versions | Format / Manager | Architectures | Support status |
| --- | --- | --- | --- | --- |
| Debian | 12 (Bookworm), 13 (Trixie) | DEB (`apt`) | AMD64, ARM64 | Fully tested (native repo + container matrix; host-tested on Debian 13 AMD64) |
| Ubuntu | 22.04 LTS, 24.04 LTS, 26.04 LTS | DEB (`apt`) | AMD64, ARM64 | Fully tested (22.04/24.04 container matrix; 26.04 uses identical DEB format) |
| Kali Linux | Rolling | DEB (`apt`) | AMD64, ARM64 | Fully tested (container matrix) |
| Linux Mint / Pop!_OS | 22 / 22.04+ (Ubuntu-based) | DEB (`apt`) | AMD64 | Awaiting desktop validation (uses Ubuntu APT repository) |
| Fedora | Current supported (42 / 44 / 45) | RPM (`dnf`) | AMD64, ARM64 | Fully tested (container matrix, AMD64 & ARM64) |
| Rocky Linux / AlmaLinux / CentOS Stream | 9, 10 | RPM (`dnf`) | AMD64, ARM64 | Fully tested (EL 9 container matrix) |
| RHEL | 9, 10 | RPM (`dnf`) | AMD64, ARM64 | Awaiting paid-subscription host validation (binary-compatible with Rocky/Alma 9) |
| Amazon Linux | 2023 | RPM (`dnf`) | AMD64, ARM64 | Fully tested (container matrix) |
| openSUSE | Leap 15.6 / 16.0, Tumbleweed | RPM (`zypper`) | AMD64, ARM64 | Fully tested (Leap 15.6 & Tumbleweed container matrix) |
| Arch Linux | Rolling | Pacman (`.pkg.tar.zst`) | AMD64 | Fully tested (container matrix, strict `SigLevel = Required DatabaseRequired`) |
| Manjaro | Rolling | Pacman (`.pkg.tar.zst`) | AMD64, ARM64 | Awaiting desktop validation (uses Arch pacman repository) |
| Alpine Linux | 3.21+ | APK (`.apk`) | AMD64, ARM64 | Fully tested (musl container matrix, RSA-SHA256 signed repo, no `--allow-untrusted`) |
| Linux Homebrew | Supported Linux distros | Homebrew formula | AMD64, ARM64 | Supported (verified release tar.gz + SHA-256) |
| Other compatible Linux (kernel 5.6+) | Current | Standalone verified archive | AMD64, ARM64 | Supported (GPG-signed release manifest + atomic updater) |
| RHEL / Rocky / Alma / CentOS 8, Amazon Linux 2 | EL 8 (kernel 4.18), AL2 | — | — | **Unsupported** (kernel lacks required `openat2` syscall) |

## macOS and Windows native support

| Platform | Install method | Architecture | Support status |
| --- | --- | --- | --- |
| macOS | Homebrew tap (`jasonachkar/lasa/lasa`), `install.sh`, or verified standalone archive | Apple Silicon (ARM64) | Native scanning supported (380 controls, 7 collectors covering 392/392 catalog keys, native XNU `csrctl` SIP & `pcblist_n` sockets, XNU authorization oracle, `kqueue` FIM, Apple GDMF v2 DB). Unprivileged Apple Silicon CI verified; root/FDA/MDM positive paths and notarized `.pkg` installers remain future work. See [macOS security assessment](macos-security.md). |
| macOS | — | Intel | **Unsupported** (out of Apple's own support window) |
| Windows | `install.ps1`, verified ZIP archive, or WinGet (`jasonachkar.LASA`, submitted to `microsoft/winget-pkgs`) | AMD64 | Native scanning supported (380 controls, 11 collectors covering 400/400 catalog keys, Win32 ACL oracle, per-resource trust graph, `ReadDirectoryChangesW` FIM, MSRC CVRF v3.0 / CSAF v2 DB). Eight checks requiring unbound Win32 APIs (`WinVerifyTrust`, `EvtQuery`, `NetLocalGroupGetMembers`, live BitLocker FVE, `IWbemServices`) report honest `UNKNOWN`. See [Windows security assessment](windows-security.md). |
| Windows | WSL2 (any supported Linux distribution above) | AMD64, ARM64 | Fully supported for the Linux guest; native Windows processes, services, and listeners remain invisible from inside WSL2 |

## Capability matrix

| Capability | Current behavior |
| --- | --- |
| Real process/identity/namespace metadata | Implemented, bounded, and permission-aware across visible namespaces |
| TCP/UDP IPv4/IPv6 and UNIX endpoints | Implemented for enumerated process network namespaces |
| Native Netlink nftables & legacy iptables inspection | Implemented with namespace isolation, IPv4/IPv6 symmetry, and config/runtime drift checks |
| Scoped file metadata, binary POSIX ACL xattrs, file capability xattrs | Implemented (`openat2`, `O_NOFOLLOW`, `fstatfs`, native binary `system.posix_acl_access`/`default` parsing) |
| Effective Linux authorization engine (`internal/authz`) | Implemented and kernel-oracle verified (UID/GID/fsuid/groups, POSIX ACLs + masks + default ACL inheritance, ancestor traversal, sticky bit, directory replacement vs content write, user/mount namespaces, idmapped mounts, mount flags, MAC conditional awareness) |
| Provenance-backed security trust graph | Implemented (`canRead`, `canWrite`, `canExecute`, `runsAs`, `confinedBy`, `dependsOn`, `listensOn`, `restrictedBy`, `ownedBy`, `loadedFrom`, `sharesNamespaceWith`, `protectedBy`, `verifiedAgainst`) with cycle-safe bounded traversal |
| 2,755 unique zero-overlap security controls across Linux (935), Windows (1,058), and macOS (762) + 15 builtin rules | Implemented with systematic false-PASS prevention, strict evidence-quality gates, 5-level evidence assurance, resource-specific outcomes, and composable OS baselines |
| 31 Linux application & workload adapters + Windows/macOS workload checks | Implemented across web servers, databases, caches, queues, CI runners, AD/ADCS, IIS, SQL Server, DNS/DHCP, Docker, Hyper-V, and macOS apps |
| Offline vulnerability intelligence & runtime prioritization | Implemented across Linux (`lasa db update`: OSV + vendor adapters with native dpkg/RPM/APK/Pacman comparators and Ed25519 manifest trust), Windows (`--platform windows`: MSRC CVRF v3.0 / CSAF v2 with KB supersedence), and macOS (`--platform macos`: Apple GDMF v2 PMV / structured JSON) |
| Counterfactual remediation & optional controlled execution | Counterfactual simulation clones snapshots and re-evaluates graph + controls; ordinary `lasa scan` is strictly read-only; explicit `lasa remediate apply --approve-digest` supports only allowlisted reversible low-risk descriptor-safe (`O_NOFOLLOW`/`fchmod`) operations on Linux with private rollback bundles |
| Opt-in File Integrity Monitoring (`lasa monitor fim`) | Implemented across all three OSes: Linux `inotify`, macOS `kqueue` (`EVFILT_VNODE`), and Windows `ReadDirectoryChangesW` with bounded caps, checkpoints, baseline reconciliation, and explicit gap reporting |
| Optional eBPF runtime sensor (`--profile sensor`) | Linux-only compiled CO-RE object, kernel/BTF/tracefs capability prober, and bounded ringbuf collector; privileged attachment requires authorized target host |
| Active external exposure validation / active EDR blocking | Not implemented; LASA never port-scans externally or blocks syscalls (`lasa.runtime-policy/v1` is strictly `observe_only`) |
| Standalone operation & SecureObs export | Fully standalone and offline-capable; optional privacy-safe `lasa.secureobs-host/v1` export (`--format secureobs`) |
| Portable offline report viewing & native cross-platform scanning | Offline report rendering, validation, diffing, policy checking, and simulation work cross-platform regardless of which OS collected the report; native scanning runs on Linux, macOS (Apple Silicon), and Windows (AMD64) |

## Namespace and container boundaries

Process IDs are scoped. Process identity includes boot identity, PID namespace and start time, so reuse of a numeric PID does not imply the same process. The scanner never treats a capability mask in an arbitrary user namespace as proof of host-level privilege.

A process can be visible while its descriptors, executable or namespace links are restricted. Network namespaces are inspected through visible process representatives; hidden processes and namespace objects with no visible representative may remain unobserved. Only the scanner namespace's interface API is queried; other namespaces' full interface topology is not inferred from their socket tables.

Container detection uses cgroup naming hints. Custom runtimes, altered cgroup layouts and ambiguous host-style mount names can defeat or confuse those hints. Reports qualify them. A container profile acknowledges limited visibility; it does not grant access or escape the container.

## Filesystem and service boundaries

The default scope omits arbitrary homes, deep directory trees, hidden service paths and symlink targets. Sensitive files are recognized by the location their consumer reads, not by name alone: sudoers configuration is `…/etc/sudoers` or a direct child of `…/etc/sudoers.d`, unit configuration lives under a systemd unit directory (`…/etc/systemd/system`, `…/lib/systemd/system`, `…/run/systemd/system`), and authorized keys are inside a `.ssh` directory. The `…` prefix also matches an explicitly scoped image or container root such as `/mnt/image/etc/sudoers.d`. Scoped metadata is not proof a service will load a file. Sudo/SSH acceptance policies, systemd activation, ACL interpretation, supplementary-group membership and mount/execution options can affect impact.

LASA does not read service unit contents, PATH environments, private keys or application configuration contents. Conventional search-directory and service filename checks therefore remain conditional. Kernel LSM presence is contextual evidence, not proof of a policy's effectiveness.

## Completeness, scoring and exploitability

No scan provides complete host security coverage or guaranteed detection. Scores are prioritization values, not exploit probabilities. A high-confidence observation of a risky combination does not prove a successful compromise. The supported static workflow can be useful while collection is partial; strict mode and downstream acceptance policy determine whether that coverage meets your operational needs.
