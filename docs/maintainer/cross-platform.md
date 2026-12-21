# Cross-Platform Architecture and Branding Migration Plan

[Maintainer index](README.md)

## Current support boundary

**Updated 19 December 2026 (`3df5013`) — supersedes the "explicitly unimplemented"
line this replaced.** Native Windows and macOS collectors, authorization engines,
control catalogs (252 controls each), FIM, and vulnerability-matching logic now
exist and are implemented, not placeholders. They are **not yet qualified**: see
[windows-completion-ledger.md](windows-completion-ledger.md) and
[macos-completion-ledger.md](macos-completion-ledger.md) for exactly which evidence
tier each piece has reached. In short — macOS has run natively on one unprivileged
Apple Silicon machine; Windows has only been cross-compiled and vetted, never run on
an actual Windows host. **Do not advertise either as supported scanning** until a
real Windows/macOS CI runner and the native authorization-oracle tests in section 6/9
of the implementation brief close that gap.

- **Native host scanning**: Linux (`amd64`, `arm64`) is release-qualified. Windows and
  macOS engines exist in code (see ledgers above) but have not reached native
  qualification — treat as "implemented, unverified on the real OS" until the ledgers
  say otherwise.
- **Portable offline report consumption**: Linux, macOS, and Windows (validating, rendering, diffing, policy checking, and simulating remediation over saved `lasa.report/v1` snapshots). This was always separate from host assessment and remains so.
- **SecureObs export scope**: `--format secureobs` is a local, offline JSON renderer (`lasa.secureobs-host/v1`); LASA does not include a live upload client and does not claim live SecureObs backend ingestion without a separate SecureObs-side endpoint.
- **Not yet done regardless of platform**: CI runners for `windows-latest`/`macos-latest`, native authorization-oracle tests, populated vulnerability databases, packaging (MSI/WinGet/Homebrew), public documentation, fuzzing, and performance benchmarks. See the ledgers for the complete, itemized list.

## Shared vs OS-specific component boundaries

| Layer | Shared across all future OSes | Linux-specific (isolated) |
|---|---|---|
| Domain contracts (`internal/domain`) | `Snapshot`, `Host.OS`, `Principal` (portable SID/UUID/privileges/integrity), `ControlResult`, `ResourceOutcome`, `AssuranceLevel`, `ReasonCode`, `Finding`, `Evaluation`, `Graph`, `Coverage`, `Diagnostic`, `Vulnerability` | Linux-only fields (`Capabilities`, `Namespaces`, `Seccomp`, `UIDMap`/`GIDMap`, `WSL*`) kept optional (`omitempty`) |
| Evidence cryptography (`internal/evidence`) | `Envelope`, `CanonicalJSON`, `SignPayload`, `VerifyEnvelope`, `KeyPair`, `TrustStore`, `PublicKeyRecord`, `LookupTrustedKey` (`keys_common.go`) | Descriptor-pinned Linux key/trust-store storage (`keys_linux.go`); explicit `HOST_UNSUPPORTED` stubs on non-Linux (`keys_other.go`) |
| Platform boundary (`internal/platform`) | `platform.Descriptor`, `platform.Current()` | `internal/platform/linux` (`openat2`, procfs/sysfs), `internal/platform/rpmdb` |
| Authorization | Generic `Outcome` (`allow`/`deny`/`conditional`/`unknown`) and `Decision` structure | `internal/authz` (UID/GID/fsuid, POSIX.1e ACLs, Linux capabilities, user/mount namespaces, idmapped mounts) — Windows ACL/SID/token and macOS TCC/sandbox models must get their own dedicated OS packages |
| Trust graph (`internal/graph`) | `Index`, typed edge taxonomy, provenance checks, bounded `TracePathsContext`, cycle detection, deduplication | Linux process/file/namespace adapter in `graph.Build` |
| Assessment & policy (`internal/assessment`, `internal/policy`) | Control catalog structure, `ControlSpec.SupportedOS` OS-scoping (defaulting to `["linux"]`), baseline overlays, assurance enforcement, `lasa.policy/v1`, `lasa.runtime-policy/v1`, `Verdict` logic | Linux-specific control specs (`LASA-*` automatically `NOT_APPLICABLE` on non-Linux `Host.OS`) |
| Vulnerability intelligence (`internal/vuln`) | `AdvisoryDB`, `SourceAdapter`, `VerifySignedAdvisoryManifest`, runtime prioritization model | Linux distro comparators (dpkg/RPM/APK/Pacman) and vendor adapters (Debian/Ubuntu/RHEL/Alpine/Arch/SUSE) |
| Remediation (`internal/remediation`) | `Plan`, `Action`, `CounterfactualResult`, `ValidatePlan`, `Verify`, digest & host-ID binding | `executor_linux.go` (`O_NOFOLLOW`/`unix.Fchmod`); aligned non-Linux stubs (`ApplyPlan`, `Rollback`, `RollbackWithOptions`) in `executor_other.go` |
| Reporting & drift (`internal/report`, `internal/application/drift.go`, `fit.go`) | JSON, Terminal, HTML, SARIF, CycloneDX, SecureObs `lasa.secureobs-host/v1`, OS-aware `Diff` (`Principal`-aware privilege drift), `ControlDrift`, `ResourceDrift`, Windows-safe path traversal in `fit.go` | None — fully OS-portable |

## Architecture freeze verification (`87355d78001e73f0cca0b18e95c1cce33eb58cd8`)

- All 14 shared packages (`domain`, `config`, `evidence`, `assessment`, `authz`, `graph`, `policy`, `rules`, `correlation`, `scoring`, `vuln`, `report`, `diagnostics`, `elfsec`) pass `GOOS=windows GOARCH=amd64 go vet` and `GOOS=darwin GOARCH=arm64 go vet` with zero errors.
- First Windows/macOS feature PR must split `internal/storage`, `internal/application/linux.go`, and Linux-only CLI subcommands behind OS build tags before wiring OS-native collectors. See [Final Linux Release Qualification Report](linux-release-qualification.md).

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
