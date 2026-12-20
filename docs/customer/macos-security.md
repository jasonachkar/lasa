# macOS Security Assessment

[Documentation home](../../README.md) · [Install LASA](installation.md) · [Compatibility and limits](compatibility.md)

LASA provides a native, read-only, zero-subprocess security assessment engine for macOS (Apple Silicon `darwin/arm64`). Ordinary scans read BSD/Darwin `sysctl` state, XML and binary (`bplist00`) property lists, Mach-O binaries and embedded code signatures, POSIX modes and extended ACLs, `launchd` plists, and offline Apple security-release databases without invoking shell commands.

## Install on macOS

Install via Homebrew or the verified universal installer:

```bash
# Homebrew tap (recommended)
brew install jasonachkar/lasa/lasa
```

Or download, inspect, and run the universal installer (uses Homebrew if present, or verified standalone binary download):

```bash
curl --proto '=https' --tlsv1.2 -fsSLo install-lasa.sh \
  https://lasa.secureobs.com/install.sh
bash install-lasa.sh
```

See [Install LASA](installation.md) for SHA-256 verification and standalone instructions.

## Run a macOS scan

```bash
# Check host visibility and TCC/permission boundaries
lasa doctor

# Run a read-only local scan
lasa scan

# Evaluate against a macOS baseline
lasa scan --baseline macos-workstation
```

LASA never prompts for or disables System Integrity Protection (SIP) or Transparency, Consent, and Control (TCC) protections. Any file, database, or directory blocked by TCC or missing Full Disk Access is explicitly reported as `UNKNOWN`.

## What LASA collects and evaluates on macOS

LASA includes 252 `LASA-MACOS-*` controls across 20 security domains and six read-only native collectors:

| Collector | Domains covered | Native read-only sources |
| --- | --- | --- |
| `darwin-platform-boot` | macOS product/build version, architecture, boot & SIP indicators, FileVault/Secure Boot observable metadata | `sysctl`, read-only system plists |
| `darwin-accounts-storage-privacy` | Local accounts, password/screen-lock indicators, FileVault observable state, TCC-visible privacy posture | Local directory metadata & readable plists |
| `darwin-network-sharing-ssh` | Application Firewall (`alf`), sharing services, SSH daemon configuration, listening sockets | `/Library/Preferences/com.apple.alf.plist`, `sshd_config`, Darwin socket inspection |
| `darwin-persistence-fs-apps` | `LaunchAgents`, `LaunchDaemons`, login items, writable privileged paths, extended ACLs, application bundles & Mach-O code-signature load commands | Launchd plists, POSIX/ACL metadata, Mach-O parser |
| `darwin-certs-logs-mdm-software` | Running process metadata, certificates, audit/logging configuration, MDM profile presence, software & Homebrew inventory | `sysctl` process table, readable profile/receipt/Homebrew metadata |
| `darwin-vulnerability` | macOS version/build/Rapid Security Response matching against offline Apple security-release databases (`LASA-MACOS-PKG-001`, `LASA-MACOS-PKG-002`) | `sysctl` product/build version, local Apple advisory DB |

LASA also includes a bounded FSEvents-based file-integrity monitor (`lasa monitor fim`) and a macOS trust-graph adapter linking processes, files, `launchd` jobs, applications, and privilege boundaries.

## Explicit scope and current limits

- **No false assurance**: Missing, unreadable, or TCC-restricted evidence always produces `UNKNOWN`, never `PASS`.
- **Architecture & privilege verification**: Native CI verifies unprivileged Apple Silicon (`darwin/arm64`) execution without Full Disk Access or MDM enrollment. Intel (`darwin/amd64`), root execution, Full Disk Access positive paths, and MDM-managed precedence have not yet been verified on dedicated hardware.
- **Offline vulnerability database**: LASA matches macOS versions, builds, and Rapid Security Responses against local Apple advisory databases, but does not bundle pre-populated Apple security-release data in the binary. An empty or stale database reports `UNKNOWN`.
- **Distribution signing**: macOS tarballs are SHA-256 verified via LASA's signed release manifest; Apple Developer ID notarized `.pkg` installers are not yet published.
- **No `--offline-root` on macOS**: Offline root-directory scanning currently applies to Linux hosts only.
