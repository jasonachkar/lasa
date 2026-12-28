# macOS Security Assessment

[Documentation home](../../README.md) · [Install LASA](installation.md) · [Compatibility and limits](compatibility.md)

LASA provides a native, read-only, zero-subprocess security assessment engine for macOS (Apple Silicon `darwin/arm64`). Ordinary scans read BSD/Darwin `sysctl` state, XML and binary (`bplist00`) property lists, Mach-O binaries and embedded code signatures, POSIX modes and extended ACLs, `launchd` plists, and offline Apple security-release databases without invoking shell commands.

## Install on macOS

Install via Homebrew or the verified universal installer:

<!-- lasa:platform macos -->
```bash
# Homebrew tap (recommended)
brew install jasonachkar/lasa/lasa
```

Or download, inspect, and run the universal installer (uses Homebrew if present, or verified standalone binary download):

<!-- lasa:platform macos -->
```bash
curl --proto '=https' --tlsv1.2 -fsSLo install-lasa.sh \
  https://lasa.secureobs.com/install.sh
bash install-lasa.sh
```

See [Install LASA](installation.md) for SHA-256 verification and standalone instructions.

## Run a macOS scan

```bash
# Optional: sync Apple's public macOS release feed (GDMF v2 PMV) for offline matching
lasa db update --platform macos

# Check host visibility and TCC/permission boundaries
lasa doctor

# Run a read-only local scan
lasa scan

# Evaluate against a macOS baseline (macos-personal, macos-developer, macos-enterprise, macos-high-security)
lasa scan --baseline macos-personal
```

LASA never prompts for or disables System Integrity Protection (SIP) or Transparency, Consent, and Control (TCC) protections. Any file, database, or directory blocked by TCC or missing Full Disk Access is explicitly reported as `UNKNOWN`.

## What LASA collects and evaluates on macOS

LASA includes 762 `LASA-MACOS-*` controls (380 v1–v3 + 382 zero-overlap v4 controls) and eight read-only native collectors (including native XNU `csrctl` SIP, `pcblist_n` TCP/UDP sockets, `proc_pidpath`, `vm.swapusage`, 100 AMFI/MACF/network sysctls, and pure-Go Mach-O CodeDirectory/CodeResources offline verification):

| Collector | Domains covered | Native read-only sources |
| --- | --- | --- |
| `darwin-platform-boot` | macOS product/build version, architecture, boot & SIP indicators, Gatekeeper, XProtect bundle/remediator/behavioral/MRT metadata, FileVault/Secure Boot observable metadata | `sysctl`, read-only system plists |
| `darwin-accounts-storage-privacy` | Local accounts, password/screen-lock indicators, FileVault observable state, TCC-visible privacy posture | Local directory metadata & readable plists |
| `darwin-network-sharing-ssh` | Application Firewall (`alf`), sharing services, SSH daemon configuration, listening sockets | `/Library/Preferences/com.apple.alf.plist`, `sshd_config`, Darwin socket inspection |
| `darwin-persistence-fs-apps` | `LaunchAgents`, `LaunchDaemons`, login items, writable privileged paths, extended ACLs, application bundles & Mach-O `LC_CODE_SIGNATURE` load commands | Launchd plists, POSIX/ACL metadata, Mach-O parser |
| `darwin-certs-logs-mdm-software` | Running process metadata, certificates, audit/logging configuration, MDM profile presence, software & Homebrew inventory | `sysctl` process table, readable profile/receipt/Homebrew metadata |
| `darwin-vulnerability` | macOS version/build/Rapid Security Response matching against offline Apple security-release databases (`LASA-MACOS-PKG-001`, `LASA-MACOS-PKG-002`) | `sysctl` product/build version, local Apple advisory DB |

LASA also includes a bounded native BSD `kqueue` (`EVFILT_VNODE` with `O_EVTONLY|O_NOFOLLOW|O_CLOEXEC`) file-integrity monitor (`lasa monitor fim`) and a macOS trust-graph adapter linking processes, files, `launchd` jobs, applications, and privilege boundaries.

## Explicit scope and current limits

- **No false assurance**: Missing, unreadable, or TCC-restricted evidence always produces `UNKNOWN`, never `PASS`. A confirmed absent kernel sysctl OID is `NOT_APPLICABLE`. A permission-denied sysctl stays `UNKNOWN`.
- **FileVault visibility**: Ordinary scans do not treat the APFS `protect` mount flag as FileVault state. On Apple silicon, volumes remain encrypted when FileVault is off, so FileVault controls stay `UNKNOWN` until a dedicated encryption-state source is available.
- **Notarization & bundle seal limits**: Local `LC_CODE_SIGNATURE` inspection detects unsigned and ad-hoc signed apps, while online Stapler notarization ticket verification and full cryptographic `CodeResources` seal hashing report `UNKNOWN` rather than claiming verified notarization offline.
- **Signing states stay separate**: LASA distinguishes signature presence, CodeDirectory content binding, CMS cryptographic validity, current certificate validity, code-signing usage, and Apple publisher identity from a verified chain to an Apple root. Certificate common names never establish Apple publisher status. Offline scans do not claim current revocation or notarization.
- **Architecture & privilege verification**: Native CI verifies unprivileged Apple Silicon (`darwin/arm64`) execution without Full Disk Access or MDM enrollment. Intel (`darwin/amd64`), root execution, Full Disk Access positive paths, and MDM-managed precedence have not yet been verified on dedicated hardware.
- **Offline vulnerability database**: Run `lasa db update --platform macos` to populate the local Apple advisory database from Apple's public GDMF v2 PMV release feed (or a structured Apple advisory JSON feed via `--source`). Ordinary `lasa scan` invocations remain strictly offline; a missing or stale database reports `UNKNOWN`.
- **Distribution signing**: macOS tarballs are SHA-256 verified via LASA's signed release manifest; Apple Developer ID notarized `.pkg` installers are not yet published.
- **No `--offline-root` on macOS**: Offline root-directory scanning currently applies to Linux hosts only.
