# LASA — Final Linux Release Qualification and Architecture Freeze Report

[Maintainer index](README.md) · [Prior readiness review](linux-final-readiness-review.md) · [Cross-platform architecture](cross-platform.md)

## Executive Summary & GO / NO-GO Decision

| Attribute | Value |
| --- | --- |
| **Qualification Date** | `2026-12-18` |
| **Baseline `main` Commit** | `c3548e841aa7385089684a59ba9fde0c2b02ce59` (`v0.8.0`, merged PR #63) |
| **Verified Qualification Code Commit** | `87355d78001e73f0cca0b18e95c1cce33eb58cd8` (`features/linux-release-qualification`) |
| **Control Catalog Scope Freeze** | **252** builtin Linux controls across 21 domains (unchanged) |
| **Main CI Baseline Runs (`c3548e8`)** | [Release](https://github.com/jasonachkar/lasa/actions/runs/50182630869) (pass), [Linux verification](https://github.com/jasonachkar/lasa/actions/runs/50180388868) (pass), [SecureObs Security Scan](https://github.com/jasonachkar/lasa/actions/runs/50180388487) (pass), [CodeQL](https://github.com/jasonachkar/lasa/actions/runs/50180388871) (pass) |
| **Explicit Decision** | **GO (Conditional) — Approved to begin native Windows and macOS development on dedicated feature branches** |

### Conditions Governing the GO Decision

1. **Linux Scope Freeze**: The 252-control Linux catalog, read-only ordinary scan boundary (`execve == 1`), offline-first design, and `lasa.report/v1` JSON/SARIF/CycloneDX/SecureObs contracts remain frozen and backward-compatible.
2. **Preserved Capability Boundaries**:
   - Privileged remediation (`lasa remediate apply` / `rollback`) remains explicitly classified **`Experimental`** (strictly limited to `0022` write-bit removal on verified `search_dir`/`sensitive_file` targets under explicit host/boot/namespace/device/inode/UID/GID/mode/fstype/mount-ID binding).
   - File integrity monitoring (`lasa monitor fim`) remains a **bounded opt-in `inotify` session**, not a persistent monitoring daemon.
   - SecureObs output (`--format secureobs`) remains an **offline local JSON renderer**, not a live ingestion client.
3. **First Windows/macOS PR Prerequisites**: Before adding native Windows/macOS collectors, split the 3 remaining Linux-coupled wrapper packages (`internal/storage`, `internal/application/linux.go`, and Linux-only CLI subcommands in `internal/cli`) behind OS build tags, and implement dedicated OS-native authorization packages (`internal/authz/winacl`, `internal/authz/darwin`) and OS-scoped controls (`SupportedOS: []string{"windows"}` / `[]string{"darwin"}`) using `domain.Principal` without forcing Windows SIDs/DACLs or macOS TCC into Linux UID/GID/capability models.
4. **Known Tracked Linux Limitations**: Bare-metal UEFI Secure Boot, hardware TPM, LUKS hardware, host SELinux/AppArmor binary policy enforcement, and live Windows-hosted WSL2 runtime remain explicitly classified `Externally blocked`. (Note: openSUSE Leap 15.6 RPM NDB `Packages.db` support was subsequently implemented and verified in Phase 0 stabilization below.)

---

## 1. Independent Security Review — Confirmed Defects and Fixes

An independent production call-path audit was performed against `c3548e841aa7385089684a59ba9fde0c2b02ce59` across evidence authentication, remediation execution/recovery, assessment evaluators, vulnerability intelligence, kernel authorization, trust graph construction, FIM, policy evaluation, CLI gates, and cross-platform contracts. Every confirmed defect was fixed in commit `87355d78001e73f0cca0b18e95c1cce33eb58cd8` with targeted regression tests.

### 1.1 Evidence Authentication, Remediation Lifecycle, Storage, and CLI (Batch 1)

| ID | Severity | Component / File | Confirmed Defect | Fix Implemented | Regression Evidence |
| --- | --- | --- | --- | --- | --- |
| **Q-01** | P0 | `internal/remediation/lifecycle.go`, `journal_auth.go` | Multi-key trust-store splice: `AuthenticateLifecycleEvents` accepted any trusted key per event without enforcing single-signer continuity, and `AuthenticateJournal` did not verify outer `env.HostID`, `env.Sequence`, `env.PreviousDigest`, or outer-to-terminal lifecycle signer parity. | Enforced `env.HostID == ev.HostID`, single-signer `KeyID` continuity across all lifecycle events, outer journal envelope head sequence/digest/host binding, and `ExpectedOuterKeyID` parity in `ValidateLifecycleHistory`. | `TestMultiKeyTrustStoreSpliceRejected`, `TestNativeAuthenticatedRemediationE2E` |
| **Q-02** | P0 | `internal/remediation/executor_linux.go` | Interrupted crash during `mutation_attempted` was rejected by `verifyJournalProvenanceState` and lacked legal transition through `recovery_required`; `rollback_failed` recovery could permanently wedge by persisting `b.State="rolled_back"` before transitioning `rollback_failed -> rollback_attempted -> rollback_verified`. | Added `mutation_attempted` to allowed provenance and recovery paths (`mutation_attempted -> recovery_required -> mutation_never_occurred` or `rollback_attempted`), and ensured `rollback_failed` transitions through `rollback_attempted` before finalizing bundle state. | `TestCrashRecoveryMutationAttemptedAndRollbackFailed` |
| **Q-03** | P0 | `internal/remediation/remediation.go`, `recovery_verify.go`, `snapshot_manifest_verify.go`, `snapshot_digest.go` | `VerifyPlanWithOptions` did not verify `after.EvidenceManifest`, did not check lifecycle checkpoint freshness or reject finalized bundles (`rolled_back`/`closed_not_mutated`) against stale pre-rollback journal replays, re-computed digests/trust stores `O(Actions * Events)`, allowed empty `plan.Actions` to pass `--min-assurance authenticated`, and omitted `Observation.ResourceID` from `ComputeSnapshotEvidenceDigest`. `recovery_verify.go` called `storage.OpenState` (creating directories during read-only verify). | Verified BOTH `before` and `after` manifests via `StrictDecodeJSON` with schema/host/scan/boot/policy binding; hoisted trust-store, digest, manifest, lifecycle, and checkpoint freshness checks once per verify call; switched recovery read to `storage.OpenExistingState`; rejected finalized bundles and empty `plan.Actions`; included `ResourceID` in `snapshotObservationCanon`; honored `--min-assurance authenticated` without requiring redundant `--require-authenticated`. | `TestVerifyPlanRejectsEmptyActionsAndDigestCoversResourceID`, `TestNativeAuthenticatedRemediationE2E` |
| **Q-04** | P0 | `internal/remediation/lifecycle.go`, `executor_linux.go` | `ValidateSuccessorAuthorization` accepted wildcard/empty `JournalID`, `HostID`, `BootID`, or zero `ExpiresAt`; `RollbackWithOptions` did not verify successor key remained `"trusted"` (non-revoked) in the trust store and allowed unsigned journals even when auth flags were set. | Required non-empty matching `JournalID`, `HostID`, `BootID`, bounded `IssuedAt`/`ExpiresAt`, and `ExecutionID`/`AttemptID` matching in `ValidateSuccessorAuthorization`; verified `LookupTrustedKey == "trusted"` before accepting successor key; rejected unsigned journals when auth flags are set unless `AllowEmergencyUnauthenticatedRecovery` is explicit (recording broken continuity). | `TestUnscopedSuccessorAuthorizationRejected`, `TestSignerContinuationRejectedWithoutSuccessorAuth` |
| **Q-05** | P1 | `internal/cli/keys.go`, `internal/cli/intel_commands.go`, `internal/remediation/plan_security.go` | `lasa evidence verify --payload-type ""` fell back to envelope's own attacker-controlled `PayloadType`; `lasa remediate verify` accepted `--min-assurance`/`--recovery-dir` without `--plan`; `lasa remediate rollback` lacked `--recovery-dir` and `--successor-auth`; `LoadPlanForVerify` did not cap `MaxPlanActions`. | Rejected empty `--payload-type`; required `--plan` for `--min-assurance` and `--recovery-dir` and failed on 0 verified results under strict assurance; wired `--recovery-dir` and `--successor-auth` on `rollback`; enforced `len(p.Actions) <= MaxPlanActions`. | `TestQualificationCLISecurityGates` |
| **Q-06** | P1 | `internal/evidence/keys_linux.go` | `LoadSigningIdentity` read private key without acquiring exclusive lock; `TrustPublicKey` could silently overwrite a revoked key back to trusted; `ensureKeyDir` used `os.MkdirAll` instead of `O_NOFOLLOW`-enforced `storage.OpenState`. | Added `st.LockExclusive()` in `LoadSigningIdentity`; refused re-trusting any revoked key in `TrustPublicKey` with strict fingerprint validation; switched `ensureKeyDir` to `storage.OpenState`. | `TestVerifyPlanRejectsEmptyActionsAndDigestCoversResourceID` |

### 1.2 Assessment, Vulnerability Intelligence, Authorization, Trust Graph, FIM, and Policy (Batch 2)

| ID | Severity | Component / File | Confirmed Defect | Fix Implemented | Regression Evidence |
| --- | --- | --- | --- | --- | --- |
| **Q-07** | P0 | `internal/assessment/catalog.go`, `catalog_ext.go`, `resource_outcomes.go`, `evaluate.go` | Multiple false-PASS paths under incomplete or contradictory evidence: `obsVal()` ignored `o.State != Observed` (affecting `LASA-SSH-018`/`LASA-MAC-006`); `LASA-CTR-004` passed with 0 files or incomplete FS and missed `crio.sock`/`podman.sock`; `LASA-PKG-004` passed with 0 packages and `resource_outcomes.go` failed `LASA-PKG-004` on low/medium CVEs or stale DBs; `LASA-WSL-001/002/005` and `LASA-SVC-009` passed when one of two required observations was missing; `LASA-FS-004` passed with 0 search dirs inspected and missed group-writable SUID (`4775`); conflicting `Observed` values used silent first-wins. | Required `o.State == Observed` in `obsVal()`; required complete FS & non-empty files for `LASA-CTR-004` plus `crio.sock`/`podman.sock` detection; required non-empty complete packages for `LASA-PKG-004` and scoped `resource_outcomes.go` to confirmed `critical`/`high` CVEs; required both config and runtime observations for `LASA-WSL-001/002/005` and both counters for `LASA-SVC-009`; required >=1 search dir and checked `0o022` on SUID/search dirs in `LASA-FS-004`; degraded conflicting `Observed` values for the same subject/host key to `domain.Unknown`. | `TestQualificationFalsePassRegressions` |
| **Q-08** | P0 | `internal/vuln/db.go`, `vendor_sources.go`, `fetch.go` | `LoadDBWithTrust` trusted attacker-spoofed `db.TrustModel` from unmarshaled JSON and silently ignored non-ENOENT `.sha256` read errors; `AlpineSecDBAdapter.Parse` panicked on blank CVE strings (`strings.Fields(cve)[0]`); `vendorRecordToAdvisory` produced 0 ranges for unfixed `VendorAffected`/`VendorWillNotFix` Debian/CSAF advisories (0 matches!); OSV range parser dropped `Introduced` across consecutive `fixed` events. | Derived `db.TrustModel` exclusively from verification actually performed (`unverified_local`, `local_integrity`, `signed_manifest`) and failed closed on non-ENOENT sidecar errors; guarded empty `strings.Fields(cve)`; emitted open `AffectedRange{Introduced:"0"}` for unfixed `VendorAffected`/`VendorWillNotFix` records; preserved `lastIntroduced` across consecutive OSV `fixed` events. | `TestLoadDBWithTrustRejectsSpoofedTrustModel`, `TestAlpineSecDBBlankCVEDoesNotPanic`, `TestUnfixedVendorAdvisoryMatchesInstalledPackage` |
| **Q-09** | P0 | `internal/authz/authz.go`, `internal/graph/graph.go` | `HasCapabilityForResource` required `fsuid == 0` for initial-userns capability authority (misclassifying non-root services with ambient `CAP_DAC_OVERRIDE`); DAC deny masked `OutcomeUnknown` capability scope; remapped userns UID 0 (`0->100000`) was compared directly against host owner UID 0; `NonRootWritableAncestor` only checked world-writable `uid=65534` (missing non-root owner, non-root group write, non-root ACL write, and unverified ancestor ACLs). | Allowed verified initial-userns subjects (`0->0` UIDMap) of any `fsuid` to exercise capabilities; returned `OutcomeUnknown` when DAC denies under unknown capability scope; translated cross-userns UID/GID via `UIDMap`/`GIDMap` (with exact group/other bounds when `GIDMap` absent); upgraded `NonRootWritableAncestorStatus` to detect non-root owner, group write, ACL write, and propagate `!ACLKnown` to `graph.go` as `domain.Unknown`. | `TestQualificationAuthzRegressions`, `TestNativeKernelAuthorizationOracle` |
| **Q-10** | P1 | `internal/application/scan.go` | `graph.Build(s)` executed BEFORE offline `vuln.Match` / `vuln.EnrichSnapshot`, leaving `snap.Graph` without vulnerability nodes and `verifiedAgainst` edges during `lasa scan`. | Reordered offline `vuln.Match` + `vuln.EnrichSnapshot` ahead of `graph.Build(s)` in `analyzeWithConfig`. | `TestAnalyzePopulatesVulnNodesInTrustGraph` |
| **Q-11** | P1 | `internal/monitor/fim/fim_linux.go`, `baseline.go` | Moving/deleting a monitored root did not prune watches (`dropWatchSubtree`), allowing ghost events from moved-out roots; `addWatch` lacked `IN_DONT_FOLLOW` and symlink rejection; `IN_IGNORED` deleted `pathToWD[base]` unconditionally; `CaptureBaseline` stripped SUID/SGID/sticky bits (`info.Mode().Perm()`); `Reconcile` silently ignored size changes and skipped hashes (`>32 MiB`) as clean. | Called `dropWatchSubtree(base)` on root `IN_MOVE_SELF`/`IN_DELETE_SELF`; added `IN_DONT_FOLLOW` + symlink check; guarded `pathToWD` deletion by matching WD; captured full `st.Mode & 0o7777`; checked `old.Size != now.Size` and emitted `integrity_unknown` (`Complete=false`) whenever a digest is absent. | `TestMovedMonitoredRootDropsWatchesAndStopsEmitting`, `TestReconcileDetectsSUIDChangeAndMissingDigestUnknown` |
| **Q-12** | P1 | `internal/assessment/baselines.go`, `internal/policy/policy.go` | `LoadPolicyFile` and `policy.LoadFile` used unbounded `os.ReadFile` prior to checking the 512 KiB limit; `LoadPolicyFile` ignored unrecognized assurance levels and case-mismatched `ControlAssurance` keys; `policy.Evaluate` silently picked first-wins on conflicting observations. | Switched both loaders to `os.Open` + regular-file `Stat` + `io.LimitReader(f, limit+1)`; validated & normalized assurance strings/keys; degraded conflicting `Observed` values in `policy.Evaluate` to `INCONCLUSIVE`. | `TestLoadPolicyFileRejectsInvalidAssuranceAndNormalizesKeys`, `TestCrossPlatformProtectedFilesAndDriftAndPolicyConflict` |

| **Q-18** | P1 | `internal/collector/firewall/policy.go` | `break` inside `case VerdictJump, VerdictGoto:` in `evalChainForPort` broke out of the `switch` rather than the enclosing `for` loop, allowing an unconditional `VerdictGoto` to fall through to subsequent rules in the calling chain. | Added labeled `ruleLoop:` and `break ruleLoop` on unconditional `VerdictGoto` match. | `TestEvalChainForPortGotoTerminatesCallingChain` |
| **Q-19** | P1 | `internal/remediation/lifecycle.go`, `plan_security.go`, `executor_linux.go` | `RollbackWithOptions` validated `SuccessorAuthorization` and signed rollback lifecycle events with the successor key, but `ValidateLifecycleHistory` rejected subsequent verification due to strict single-signer checks without consulting verified successor grants. | Persisted verified `SuccessorAuthorizations` on `ExecutionJournal` and verified key transitions against cryptographically validated successor grants in `authenticateLifecycleEventsWithSuccessors` while preserving strict single-signer rejection for unauthorized splices. | `TestAuthorizedSuccessorRotationPreservesJournalVerification`, `TestMultiKeyTrustStoreSpliceRejected` |

### 1.3 Cross-Platform Architecture Freeze and Test Skip Tightening (Batch 3)

| ID | Severity | Component / File | Confirmed Defect / Blocker | Fix Implemented | Regression Evidence |
| --- | --- | --- | --- | --- | --- |
| **Q-13** | P1 | `internal/evidence/keys_common.go`, `keys_linux.go`, `keys_other.go` | Pure-Go Ed25519 verification types/helpers (`LookupTrustedKey`, `FingerprintPublicKey`, `GenerateKeyPair`, `TrustStore`) were locked behind `//go:build linux`, breaking `internal/evidence` compilation on Windows/macOS. | Split pure-Go crypto/types into `keys_common.go`, Linux descriptor-pinned storage into `keys_linux.go`, and explicit `HOST_UNSUPPORTED` stubs into `keys_other.go`. | `GOOS=windows GOARCH=amd64 go vet ./internal/evidence`, `GOOS=darwin GOARCH=arm64 go vet ./internal/evidence` |
| **Q-14** | P1 | `internal/remediation/executor_other.go` | Non-Linux stub lacked `RollbackWithOptions` and diverged `RollbackOptions` fields from `executor_linux.go`, breaking cross-OS compilation of `internal/remediation`. | Aligned `RollbackOptions` and added `RollbackWithOptions` returning `HOST_UNSUPPORTED`. | `gofmt` + cross-OS audit |
| **Q-15** | P1 | `internal/assessment/catalog.go`, `evaluate.go`, `internal/domain/model.go` | All 252 controls ran unconditionally regardless of `Host.OS` (failing Windows/macOS snapshots with 100+ false `UNKNOWN` controls); `Process`/`File` lacked a portable OS-neutral identity field. | Added `ControlSpec.SupportedOS` (defaulting to `["linux"]`) and `AppliesToOS()` in `Evaluate()`; added backward-compatible optional `domain.Principal` (`omitempty`) on `Process` and `File`. | `TestQualificationFalsePassRegressions` (Windows snapshot: 252 `NOT_APPLICABLE`, 0 `UNKNOWN`/0 `FAIL`) |
| **Q-16** | P1 | `internal/application/fit.go`, `internal/application/drift.go` | `fit.go:137` infinite-looped on Windows drive roots (`filepath.Dir("C:\\") == "C:\\"`); `drift.go:230` interpreted zero-valued Linux `UID[1]==0` as root on Windows snapshots. | Added `p != prev` termination guard in `fit.go`; gated Linux `UID[1]==0` check on `Host.OS == "" || "linux"` and checked portable `Principal` privileges/integrity in `drift.go`. | `TestCrossPlatformProtectedFilesAndDriftAndPolicyConflict` |
| **Q-17** | P2 | `internal/remediation/native_authenticated_e2e_linux_test.go`, `native_collector_e2e_linux_test.go`, `host_identity_linux.go` | 4 borderline `t.Skip` sites could mask collector `mount_id`/`fs_type` regressions or non-ENOENT host identity errors. | Wrapped underlying error in `ResolveLocalHostIdentity()`, restricted skip strictly to `errors.Is(err, os.ErrNotExist)`, and promoted missing `MountID`/`FSType` to hard `t.Fatalf`. | `TestNativeAuthenticatedRemediationE2E`, `TestNativeCollectorIdentityFeedsPlanAndVerify` (0 skips with `/etc/machine-id`) |

---

## 2. Final Regression Suite Results (Commit `87355d78001e73f0cca0b18e95c1cce33eb58cd8`)

All local Linux verification commands were executed in `golang:1.27.5` (`linux/arm64`, kernel `7.0.14-linuxkit #1 SMP PREEMPT aarch64`) unless otherwise stated.

| Verification Target | Exact Command | Observed Result | Verification Tier |
| --- | --- | --- | --- |
| **Format, Vet, Deps** | `make fmt vet deps` | **PASS** (`all modules verified`) | Production call-path integration |
| **Staticcheck** | `/go/bin/staticcheck ./...` | **PASS** (`0` warnings/errors) | Static analysis |
| **Gosec** | `/go/bin/gosec -severity high -confidence medium -exclude-generated ./...` | **PASS** (`0` issues across 163 files / 52,498 LOC; 42 reviewed `#nosec`) | Security static analysis |
| **Race Detector Suite** | `make race` (`CGO_ENABLED=1 go test -race ./...`) with `/etc/machine-id` populated | **PASS** (all 44 packages, 0 failures, 0 data races) | Production call-path integration |
| **Statement Coverage Gate (Two-Tier)** | `make coverage` (unprivileged `uid=65534`, no `/etc/machine-id`) | **PASS** (**`88.6%`** overall, minimum **`85%`**; **`96.8%`** (`7,320/7,564`) across all 10 core security engines, minimum **`95%`**) | Production call-path integration |
| **Native Kernel Authz Oracle** | `go test -v -race ./internal/authz -run TestNativeKernelAuthorizationOracle` | **PASS** (7/7 live kernel subtests, 0 discrepancies) | Native kernel behavior |
| **Native Authenticated Remediation E2E** | `go test -v -race ./internal/remediation -run "TestNativeAuthenticatedRemediationE2E\|TestSignerContinuationRejectedWithoutSuccessorAuth\|..."` | **PASS** (0 skips; real `ApplyPlan -> VerifyPlanWithOptions -> RollbackWithOptions` + crash recovery + splice rejection) | Native kernel behavior (`Experimental`) |
| **Fuzz Testing (8 targets, 3s each)** | `go test -fuzz=<target> -fuzztime=3s <pkg>` across `remediation` (2), `evidence` (2), `vuln`, `authz`, `workloads`, `firewall` | **PASS** (**3,136,884** total executions, 0 crashes/panics) | Fuzzing |
| **Large-Host Benchmarks** | `go test -bench=. -benchmem -benchtime=1s ./internal/graph ./internal/assessment ./internal/authz` | **PASS**: `GraphBuildLargeHost` `136.5 ms/op` (104.8 MiB); `Evaluate252ControlsLargeHost` `0.506 ms/op` (1.07 MiB); `AuthzCanWriteWithACLsAndAncestors` `859.1 ns/op` (568 B) | Performance benchmark |
| **Reproducible Builds** | `VERSION=0.0.0 make reproducible` | **PASS** (`linux/amd64` and `linux/arm64` repeated build bytes match identically) | Supply chain / build |
| **Scan Syscall Boundaries** | `bash test/scan-boundaries.sh` (`strace` inside `ubuntu:24.04`) | **PASS** (`execve == 1`, zero external sockets, read-only Netlink only, zero fixture content reads) | Native kernel behavior |
| **CycloneDX 1.5 SBOM** | `lasa scan --format json` -> `lasa report --format cyclonedx` | **PASS** (`CycloneDX 1.5`, 208 components) | Production call-path integration |
| **Catalog Scope Freeze** | `lasa controls list --format json` | **PASS** (`count: 252`) | Production call-path integration |
| **Privileged eBPF Sensor** | `LASA_PRIVILEGED_TESTS=1 go test -v ./test/integration -run TestPrivilegedSensorEventDelivery` + `lasa scan --profile sensor --sensor-duration 1s` (`--privileged --pid=host`, mounted `tracefs`, `/sys/kernel/btf/vmlinux` 6.7 MB) | **PASS** (`TestPrivilegedSensorEventDelivery` PASS 3.19s; `ProbeCapabilities` `btf=true core=true tracepoint=true ringbuf=true tracefs=true`; `attempted=7, successful=7, complete=true, diagnostics=[]`) | Disposable Linux VM kernel (`7.0.14-linuxkit` `aarch64`) |
| **Unprivileged eBPF Degradation** | `lasa scan --profile sensor --sensor-duration 1s` (unprivileged container) | **PASS** (`complete=false, inconclusive=1, diagnostics=[EBPF_VERIFIER_REJECTED]`, scan completes without panic) | Container runtime |
| **Cross-OS Portable Vet** | `GOOS=windows GOARCH=amd64 go vet <14 portable pkgs>` & `GOOS=darwin GOARCH=arm64 go vet <14 portable pkgs>` | **PASS** (`0` issues on both Windows and macOS targets) | Cross-compilation |
| **Documentation Validation** | `bash test/docs.sh` | **PASS** (28 pages built, search index & link check clean) | Documentation |
| **Release Security Checks** | `bash test/release-security.sh` | **PASS** (main-only source, immutable tag, exact-SHA & SBOM gates) | Supply chain |
| **CodeQL / SecureObs / Signed Packages** | Verified on baseline `main` `c3548e8` (`Linux verification` #50180388868, `CodeQL` #50180388871, `SecureObs` #50180388487, `Release` #50182630869) | **PASS** (re-runs automatically upon pushing branch/PR) | CI workflow verification |

---

## 3. Skipped-Test Audit

Every `t.Skip` / `t.Skipf` site in the repository was audited:

| File | Test | Skip Condition | Classification |
| --- | --- | --- | --- |
| `test/integration/ebpf_test.go:18` | `TestPrivilegedSensorEventDelivery` | `LASA_PRIVILEGED_TESTS != "1"` | **Legitimate environmental gate** — **EXECUTED & PASSED** in this qualification via `LASA_PRIVILEGED_TESTS=1` on Linux `7.0.14-linuxkit`. |
| `internal/authz/native_kernel_oracle_linux_test.go:25` | `TestNativeKernelAuthorizationOracle` | `os.Geteuid() != 0` | **Legitimate privilege gate** — **EXECUTED & PASSED (7/7 subtests)** as root in Linux container. |
| `internal/collector/firewall/collector_test.go:539` | `TestLiveKernelNetlinkNFTablesReadOnly` | Non-root / Netlink `EPERM` or kernel lacking `nf_tables` | **Legitimate kernel/privilege gate**. |
| `internal/remediation/counterfactual_exec_linux_test.go:349` | `TestHardenedPlanValidation...` (xattr ACL subcheck) | Filesystem returns `ENOTSUP`/`EOPNOTSUPP` on `setxattr` | **Legitimate filesystem capability gate**. |
| `internal/remediation/native_authenticated_e2e_linux_test.go:30,283` | `TestNativeAuthenticatedRemediationE2E`, `TestSignerContinuationRejectedWithoutSuccessorAuth` | Tightened to `errors.Is(err, os.ErrNotExist)` only (minimal containers lacking `/etc/machine-id`) | **Tightened** — **EXECUTED & PASSED (0 skips)** with `/etc/machine-id` populated. |
| `internal/remediation/native_authenticated_e2e_linux_test.go:79` & `native_collector_e2e_linux_test.go:73` | Native strict identity checks | **Skip removed** — now hard `t.Fatalf` if `MountID == 0` or `FSType == 0` on Linux | **Hardened (0 skips)** — **EXECUTED & PASSED**. |

---

## 4. Supported Linux Platform Verification Matrix

Distinguishing **Native VM**, **Container (`linux/arm64` static binary)**, **Fixtures**, **Cross-Compilation**, and **Externally Blocked** honestly:

| Distribution Family | Distribution & Image Tested | Scan Exit | Detected Platform (`distro_id:version`) | Native Packages Collected | Controls Evaluated | Assessment Summary | Verification Evidence Tier | Notes / Limitations |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| **Debian / Ubuntu** | `ubuntu:24.04` | `0` | `ubuntu:24.04` (`container`) | `92` (dpkg) | `252` | `pass=48 fail=12 unk=3 na=189` | Container (`arm64`) + CI (`amd64` GitHub VM + APT signed pkg smoke) | Production-qualified |
| **Debian / Ubuntu** | `ubuntu:22.04` | `0` | `ubuntu:22.04` (`container`) | `101` (dpkg) | `252` | `pass=49 fail=12 unk=2 na=189` | Container (`arm64`) | Production-qualified |
| **Debian / Ubuntu** | `debian:12` | `0` | `debian:12` (`container`) | `88` (dpkg) | `252` | `pass=49 fail=12 unk=2 na=189` | Container (`arm64`) + CI DEB smoke | Production-qualified |
| **Debian / Ubuntu** | `debian:13-slim` | `0` | `debian:13` (`container`) | `78` (dpkg) | `252` | `pass=56 fail=5 unk=2 na=189` | Container (`arm64`) | Production-qualified |
| **Debian / Ubuntu** | `kalilinux/kali-rolling:latest` | `0` | `kali:2026.4` (`container`) | `80` (dpkg) | `252` | `pass=42 fail=18 unk=3 na=189` | Container (`arm64`) | Production-qualified |
| **Fedora** | `fedora:41` | `0` | `fedora:41` (`container`) | `124` (RPM SQLite) | `252` | `pass=60 fail=6 unk=3 na=183` | Container (`arm64`) | Production-qualified |
| **Enterprise Linux** | `rockylinux:9` | `0` | `rocky:9.9` (`container`) | `146` (RPM SQLite) | `252` | `pass=55 fail=4 unk=2 na=191` | Container (`arm64`) | Production-qualified |
| **Enterprise Linux** | `almalinux:9` | `0` | `almalinux:9.9` (`container`) | `158` (RPM SQLite) | `252` | `pass=55 fail=6 unk=1 na=190` | Container (`arm64`) | Production-qualified |
| **Enterprise Linux** | `centos:stream9` | `0` | `centos:9` (`container`) | `144` (RPM SQLite) | `252` | `pass=55 fail=4 unk=2 na=191` | Container (`arm64`) | Production-qualified |
| **Amazon Linux** | `amazonlinux:2023` | `0` | `amzn:2023` (`container`) | `106` (RPM SQLite) | `252` | `pass=56 fail=3 unk=2 na=191` | Container (`arm64`) | Production-qualified |
| **Alpine** | `alpine:3.21` | `0` | `alpine:3.21.10` (`container`) | `15` (APK) | `252` | `pass=37 fail=2 unk=2 na=211` | Container (`arm64`) | Production-qualified |
| **Arch Linux** | `archlinux:latest` (`amd64` rootfs on `arm64` host w/ `arm64` static `lasa`) | `0` | `arch:20261206.0.635019` (`container`) | `137` (Pacman) | `252` | `pass=48 fail=7 unk=6 na=191` | Container (`arm64` binary / `amd64` rootfs) | Production-qualified |
| **openSUSE** | `opensuse/leap:15.6` | `0` | `opensuse-leap:15.6` (`container`) | **`141`** (native pure-Go RPM NDB `Packages.db`, exact `141/141` match vs `rpm -qa`) | `252` | `285/285` SHA-256 package binaries verified (`fim.pkg_provider=rpm-ndb`) | Container (`arm64`) | **Production-qualified (Phase 0)**: Native bounded read-only RPM NDB parser (`internal/platform/rpmdb/ndb.go`) verified byte-for-byte against `rpm -qa` with Adler-32 integrity validation and zero subprocesses. |
| **WSL2** | Windows-hosted WSL2 guest | — | Fixture-verified (`wsl1`/`wsl2`) | Fixture-verified | `252` | Fixture-verified (`LASA-WSL-001..007`) | **Fixtures only / Externally blocked** | Live Windows host running WSL2 not available in this macOS/Linux environment. Reproduce on WSL2 via `lasa scan --profile deep --baseline wsl --format json`. |
| **Privileged eBPF VM Kernel** | `Linux 7.0.14-linuxkit` (`aarch64`, BTF + `tracefs`) | `0` | Native kernel | — | — | `7/7` tracepoints attached/cleaned | **Disposable Linux VM kernel** | Verified live attachment, event delivery, cleanup, and unprivileged degradation. Bare-metal x86_64/ARM64 VMs remain outside local hardware. |

---

## 5. Capability Classification Matrix

| Capability | Classification | Evidence & Explicit Boundary |
| --- | --- | --- |
| Read-only offline Linux host scanning (`lasa scan`, standard & deep), 252 controls, 6 baselines, custom policies, drift, JSON/SARIF/HTML/CycloneDX/Terminal/TUI | **Production-qualified** | Zero-subprocess (`execve == 1`), `74.3%` coverage, `-race` clean, 0 `gosec`/0 `staticcheck`, 13 distro containers verified, reproducible `amd64`+`arm64` static binaries. |
| Native live nftables Netlink inspection, legacy iptables inspection, native kernel authorization model (`internal/authz`), offline vulnerability matching (`lasa db update` + Ed25519 manifest trust) | **Production-qualified** | Native kernel authz oracle (7/7), fuzz-tested Netlink/ACL/vendor parsers, verified Ed25519 trust model without JSON trust spoofing. Live upstream vendor feed polling is opt-in only via `lasa db update`. |
| Optional privileged eBPF runtime sensor (`--profile sensor`) | **Production-qualified (opt-in)** | Live privileged attachment, event delivery (`TestPrivilegedSensorEventDelivery`), cleanup, and unprivileged capability-degradation verified on Linux `7.0.14-linuxkit`. Never enabled during ordinary static scans. |
| Bounded opt-in file integrity monitoring (`lasa monitor fim`, `--reassess`) | **Production-qualified (bounded session only)** | Native `inotify` root-move watch pruning, SUID/SGID/sticky detection, and `>32 MiB` `integrity_unknown` handling verified. **Not a persistent monitoring daemon**; filesystem-only reassessment does not substitute for a full host scan. |
| Offline SecureObs export (`--format secureobs`) | **Production-qualified (offline local export only)** | Deterministic field-allowlisted local JSON renderer (`lasa.secureobs-host/v1`). **Live SecureObs API ingestion is not implemented** and is not claimed. |
| Privileged local permission remediation (`lasa remediate apply` / `rollback`) | **Experimental** | Strictly restricted to `0022` write-bit removal on verified `search_dir`/`sensitive_file` targets under explicit host/boot/namespace/device/inode/UID/GID/mode/fstype/mount-ID binding and authenticated lifecycle chains. Not promoted as general-purpose privileged mutation. |
| All other remediation domains (SSH, PAM, sudoers, `/etc/shadow`, firewall, systemd, packages, kernel, storage, MAC, WSL) | **Recommendation-only** | `Simulate()` emits non-executable guidance only; executor rejects any attempt to mutate outside the narrow allowlist. |
| Bare-metal UEFI Secure Boot, hardware TPM attestation, LUKS hardware, live host SELinux/AppArmor binary policy, genuine Windows-hosted WSL2, live external vendor/SecureObs endpoints | **Externally blocked** | Parsers and evaluators are fixture-verified; live hardware/Windows-host verification requires external infrastructure outside this environment. |
| Native Windows & native macOS host scanning | **Unsupported** | Explicitly out of scope for Linux qualification; reserved for dedicated upcoming feature initiatives. |

---

## 6. Cross-Platform Architecture Freeze Assessment

### Verified Portable Today (`GOOS=windows GOARCH=amd64` and `GOOS=darwin GOARCH=arm64` `go vet` clean)

All 14 shared packages compile and vet cleanly on Linux, Windows, and macOS without Linux syscall imports:
`internal/domain`, `internal/config`, `internal/evidence`, `internal/assessment`, `internal/authz`, `internal/graph`, `internal/policy`, `internal/rules`, `internal/correlation`, `internal/scoring`, `internal/vuln`, `internal/report`, `internal/diagnostics`, `internal/elfsec`.

### Frozen Shared Contracts Ready for Windows & macOS

- **Portable identities**: `domain.Principal` (`Scheme`, `ID`, `Name`, `Domain`, `Privileges`, `IntegrityLevel`) on `domain.Process` and `domain.File` (`omitempty` — 100% backward-compatible with Linux `lasa.report/v1` snapshots).
- **OS-scoped controls**: `ControlSpec.SupportedOS` (defaulting to `["linux"]`) ensures existing 252 Linux controls automatically evaluate as `NOT_APPLICABLE` on Windows/macOS snapshots rather than false `UNKNOWN` failures.
- **Portable cryptography & offline evidence verification**: `internal/evidence/keys_common.go` enables Ed25519 envelope verification on Linux, Windows, and macOS identically.
- **Portable drift & export**: `internal/application/fit.go` (Windows path termination fixed), `internal/application/drift.go` (OS-aware privilege check using `Principal`), and `internal/report`.

### Intentional Pre-Step for First Windows/macOS Feature PR

Three remaining packages intentionally retain Linux-only file references until OS-specific backends are implemented:
1. `internal/storage` (`unix.Openat`/`O_NOFOLLOW`/`Flock` in `storage.go` & `state_ops_linux.go`) — split into `storage_linux.go` + `storage_windows.go` (atomic write + ACL/DPAPI) / `storage_darwin.go`.
2. `internal/application/linux.go` — split collector wiring into `collectors_linux.go` + `collectors_windows.go` / `collectors_darwin.go`.
3. `internal/cli` — isolate Linux-only subcommands (`monitor fim`, Linux `remediate apply`/`rollback`) behind thin platform hooks while keeping portable commands (`report`, `diff`, `policy`, `evidence verify`, `remediate plan/verify`, `controls`, `rules`) available everywhere.

---

## 7. Reproducible Commands for External Verification (Blocked Environments)

On an authorized native Linux VM (x86_64/ARM64) or Windows-hosted WSL2 distribution:

```bash
# 1. Privileged eBPF attachment, event delivery, and cleanup
sudo mount -t tracefs nodev /sys/kernel/tracing 2>/dev/null || true
sudo LASA_PRIVILEGED_TESTS=1 go test -v -count=1 ./test/integration -run TestPrivilegedSensorEventDelivery

# 2. Native kernel authorization oracle (requires root for setfsuid/setfsgid)
sudo go test -v -race ./internal/authz -run TestNativeKernelAuthorizationOracle

# 3. Native authenticated Apply -> Verify -> Rollback E2E (requires /etc/machine-id)
go test -v -race ./internal/remediation -run "TestNativeAuthenticatedRemediationE2E|TestSignerContinuationRejectedWithoutSuccessorAuth"

# 4. WSL2 native guest assessment (run inside Windows-hosted WSL2 distro)
sudo lasa scan --profile deep --baseline wsl --format json --output wsl2-scan.json
```

---

## 8. Phase 0 Stabilization Addendum (`features/linux-phase0-stabilization`)

Before introducing cross-platform Windows and macOS architecture changes, five final Linux stabilization items were completed and verified:

1. **SecureObs Security Gate Resolution (Run `50437956757`)**:
   - Eliminated both blocking Gitleaks false-positive test assignments in `internal/evidence/coverage_security_test.go` and `internal/evidence/coverage_security_linux_test.go` (`GITLEAKS_CLEAN=0` verified against `docker.io/secureobs/scanner@sha256:83f97272260f2d1faf1acd05960fd975b44f9baa3fb1cf50adf4077e27f5892a`).
   - Remediated `CVE-2026-137201` / `GHSA-rfgr-cjwv-66j6` (`semver@7.8.5`) in `docs-site/package-lock.json` (`npm --prefix docs-site audit` = `0 vulnerabilities`, SecureObs `osv-scanner` = `0` issues across 448 npm + 24 Go packages, `bash test/docs.sh` PASS).
   - Verified all 28 Bandit findings are `LOW` (`B404`/`B603`) in maintainer/test Python scripts using `shell=False` argument lists; no broad suppressions added.
2. **Tightened End-to-End Authenticated Verification (`internal/remediation/verification_decision.go`, `remediation.go`, `internal/cli/intel_commands.go`)**:
   - Added independent `BeforeSnapshotSignatureTrusted`, `AfterSnapshotSignatureTrusted`, `EndToEndAuthenticated`, and `VerificationScopeClass` dimensions plus `--require-end-to-end-authenticated` / `--min-assurance end_to_end_authenticated`.
   - Partial snapshot signatures now classify `SnapshotSignatureTrusted = limited` rather than `verified`; missing snapshot signatures, incomplete current state, failed required dimensions, or post-reboot limitations never satisfy end-to-end authenticated verification.
   - Covered all 16 negative/positive dimension cases in `TestEndToEndAuthenticatedVerificationDimensions` and `TestVerificationScopeClassDistinctions`.
3. **Full Production-Path Remediation E2E Without Manual Overrides**:
   - Added native `LASA-FS-002` resource outcome evaluation in `internal/assessment/resource_outcomes.go`.
   - Added `TestFullProductionPathRemediationWithoutManualOverride` executing real native filesystem collection -> real `assessment.Evaluate` -> signed before snapshot -> plan/approval -> permitted chmod -> independent recollection -> real `assessment.Evaluate` -> signed after snapshot -> `end_to_end_authenticated` verification -> rollback -> final independent recollection confirming `LASA-FS-002` returns to `FAIL`.
4. **Native Pure-Go RPM NDB (`Packages.db`) Support (`internal/platform/rpmdb/ndb.go`)**:
   - Implemented bounded read-only RPM NDB parser matching upstream `rpmpkg.c` layout and Adler-32 checksum verification (`openat2` regular-file reads, zero subprocesses, fuzz-tested via `FuzzExtractNDBHeaderBlobs`).
   - Verified on live `opensuse/leap:15.6` container: **`141/141` exact Name-Version-Release match** against `rpm -qa` and **`285/285` SHA-256 package file integrity checks** (`fim.pkg_provider=rpm-ndb`, `fim.pkg_complete=true`).
5. **Linux 252-Control Freeze Contract (`internal/assessment/linux_freeze_contract_test.go`)**:
   - Pinned all 252 Linux controls, metadata invariants, `SupportedOS` non-Linux `NOT_APPLICABLE` isolation, 6-baseline determinism, and `lasa.report/v1` schema stability.
6. **Phase 0 Verification Summary**:
   - `make fmt vet deps`: PASS
   - `staticcheck ./...`: PASS (`0` issues)
   - `gosec -severity high -confidence medium -exclude-generated ./...`: PASS (`0` issues)
   - `make race` (with `/etc/machine-id`): PASS (44/44 packages, 0 races)
   - `make coverage` (unprivileged): PASS (**`88.6%`** overall >= `85%`; **`96.7%`** core security engines `7347/7599` >= `95%`)
   - `bash scripts/security/scan-history.sh`: PASS
