# Cross-Platform Architecture and Branding Migration Plan

[Maintainer index](README.md)

## Current support boundary

- **Native host scanning**: Linux (`amd64`, `arm64`) **only**.
- **Portable offline report consumption**: Linux, macOS, and Windows (validating, rendering, diffing, policy checking, and simulating remediation over saved `lasa.report/v1` snapshots — explicitly NOT host assessment on Windows or macOS). Note: compiling pure-Go Linux packages such as `internal/authz` on macOS establishes Go build portability only, NOT cross-platform authorization semantics (Linux UID/GID/capabilities/POSIX ACLs remain Linux-specific).
- **SecureObs export scope**: `--format secureobs` is a local, offline JSON renderer (`lasa.secureobs-host/v1`); LASA does not include a live upload client and does not claim live SecureObs backend ingestion without a separate SecureObs-side endpoint.
- **Explicitly unimplemented**: Native Windows and native macOS host scanning, collectors, authorization engines, and runtime sensors. Do not advertise Windows or macOS scanning as supported until natively implemented and verified.

## Shared vs OS-specific component boundaries

| Layer | Shared across all future OSes | Linux-specific (isolated) |
|---|---|---|
| Domain contracts (`internal/domain`) | `Snapshot`, `Host.OS`, `ControlResult`, `ResourceOutcome`, `AssuranceLevel`, `ReasonCode`, `Finding`, `Evaluation`, `Graph`, `Coverage`, `Diagnostic`, `Vulnerability` | Linux-only fields (`Capabilities`, `Namespaces`, `Seccomp`, `UIDMap`/`GIDMap`, `WSL*`) kept optional (`omitempty`) |
| Platform boundary (`internal/platform`) | `platform.Descriptor`, `platform.Current()` | `internal/platform/linux` (`openat2`, procfs/sysfs), `internal/platform/rpmdb` |
| Authorization | Generic `Outcome` (`allow`/`deny`/`conditional`/`unknown`) and `Decision` structure | `internal/authz` (UID/GID/fsuid, POSIX.1e ACLs, Linux capabilities, user/mount namespaces, idmapped mounts) — Windows ACL/SID/token and macOS TCC/sandbox models must get their own dedicated OS packages |
| Trust graph (`internal/graph`) | `Index`, typed edge taxonomy, provenance checks, bounded `TracePathsContext`, cycle detection, deduplication | Linux process/file/namespace adapter in `graph.Build` |
| Assessment & policy (`internal/assessment`, `internal/policy`) | Control catalog structure, baseline overlays, assurance enforcement, `lasa.policy/v1`, `lasa.runtime-policy/v1`, `Verdict` logic | Linux-specific control specs (`LASA-*` applicable where `Host.OS == "linux"`) |
| Vulnerability intelligence (`internal/vuln`) | `AdvisoryDB`, `SourceAdapter`, `VerifySignedAdvisoryManifest`, runtime prioritization model | Linux distro comparators (dpkg/RPM/APK/Pacman) and vendor adapters (Debian/Ubuntu/RHEL/Alpine/Arch/SUSE) |
| Remediation (`internal/remediation`) | `Plan`, `Action`, `CounterfactualResult`, `ValidatePlan`, `Verify`, digest & host-ID binding | `executor_linux.go` (`O_NOFOLLOW`/`unix.Fchmod`); non-Linux stub in `executor_other.go` |
| Reporting & drift (`internal/report`, `internal/application/drift.go`) | JSON, Terminal, HTML, SARIF, CycloneDX, SecureObs `lasa.secureobs-host/v1`, `Diff`, `ControlDrift`, `ResourceDrift` | None — fully OS-portable |

## Recommended first implementation slices (future initiatives)

1. **Windows (first new native platform)**:
   - New package `internal/platform/windows` and `internal/authz/winacl` (SIDs, DACLs, token privileges, UAC integrity levels — never forced into Linux UID/GID).
   - Native read-only collectors using Windows APIs (registry security settings, Windows Defender/Firewall state, services, BitLocker/Secure Boot/TPM, local accounts/groups, listening sockets via IP Helper API, installed software/MSRC advisories).
   - New `LASA-WIN-*` controls scoped strictly to `Host.OS == "windows"`.
2. **macOS (second new native platform)**:
   - New package `internal/platform/darwin` and `internal/authz/darwin` (BSD + macOS ACLs, TCC, SIP, Gatekeeper, XProtect).
   - Native read-only collectors for FileVault, SIP, Gatekeeper, pf firewall, LaunchDaemons/LaunchAgents, SSH/sharing, Homebrew/App bundles, Apple security advisories.
   - New `LASA-MACOS-*` controls scoped strictly to `Host.OS == "darwin"`.

## Product branding migration plan

Future expanded name once Windows or macOS native scanning ships:

- **Previous expansion**: Linux Attack Surface Analyzer
- **Target expansion**: **Local Attack Surface Analyzer**
- **Positioning**: Cross-platform Host Security Intelligence and Host Security Posture Management
- **Preserved unchanged**: `LASA` brand name, `lasa` CLI binary, `jasonachkar/lasa` repository, logo, `https://lasa.secureobs.com`, package names, signing keys, and existing release history.
- **Timing rule**: Do not change customer-facing support claims to advertise Windows or macOS host scanning until those native engines are implemented and verified.
