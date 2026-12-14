# Verification ledger — resource-state verification & authenticated provenance

Branch: `features/linux-production-readiness` ([PR #63](https://github.com/jasonachkar/lasa/pull/63))  
Independently reviewed baseline (rejected incomplete): `c02d79b64537a7d0df4b55191803b4e0d7bd7d95`

Trust-model boundary: Ed25519 local evidence establishes signer identity against an independently configured trust store. It does **not** prove the host kernel was uncompromised. Offline signatures alone do not prevent replay without independent freshness/state in trusted recovery storage. Privileged remediation remains experimental. Control catalog size remains 252.

## P0 corrections after `c02d79b` (this change set)

| # | Requirement | Implementation | Tests |
| --- | --- | --- | --- |
| 1 | No synthesized lifecycle transitions | `appendSignedLifecycleEvent` appends exactly one validated transition; `scrubEventForState` omits later after-state; Apply/Rollback persist each actual stage via `persistStage` | `TestDirectJumpToMutationVerifiedRejected`, `TestLifecycleEventChainPreviousDigest` |
| 2 | Authoritative lifecycle history | `ValidateLifecycleHistory(opts)` with identities, head equality, envelope seq/prev, signer auth, record equality vs event-derived fields | `TestAuthenticatedLifecycleJournalRoundTrip`, auth journal path |
| 3 | Real native Apply/Verify/Rollback e2e | `TestNativeAuthenticatedRemediationE2E`; fixture test renamed `TestNativeCollectorBackedFixtureAuthenticatedVerification` | Docker `golang:1.27-bookworm` + seeded `/etc/machine-id` |
| 4 | Actual recovery artifact verification | `verifyRecoveryArtifactStrict` via trusted `RecoveryDir` + v2 bundle bindings; nonempty digest alone is not verified | `TestVerifyRecoveryArtifactStrictFailures` |
| 5 | Mutation chronology | `observationAfterExecution(..., MutationVerifiedAt)`; `nowFnSafe` uses live `Now` | `mutation_verified_after_observation_rejected` |
| 6 | Local lifecycle freshness | Independent `LifecycleCheckpoint` + `ClassifyLifecycleFreshness` (historical / current / superseded / stale / unavailable) | Native e2e freshness after rollback |
| 7 | Signer continuation | Same `key_id` required; else explicit `ValidateSuccessorAuthorization` | `TestSignerContinuationRejectedWithoutSuccessorAuth` |
| 8 | Atomic key rotation | Stage then activate under lock; no unlink-before-replace; reject inconsistent metadata | `TestAtomicKeyRotationPreservesUsableIdentity`, `TestLoadSigningIdentityRejectsInconsistentPublicKey` |
| 9 | Integer-preserving signing | Typed `signJournalEnvelope` / `CanonicalDigest` (UseNumber); no `json.Unmarshal` into `any` before sign | `TestJournalSignPreservesLargeIntegers` |
| 10 | Snapshot evidence digest v2 | ACL entries, started, platform, duplicate rejection; `CanonicalDigest` | digest consumers via plan verify |
| 11 | Opt-in signed snapshot manifests | `evidence.SignSnapshotManifest`; `scan --signing-key-dir`; independent `SnapshotSignatureTrusted` | unit + CLI path wired |
| 12 | Strict decision enforcement | Authenticated path requires `DimVerified` for scope/identity/lifecycle/recovery/chronology; N/A insufficient | `TestFinalizeVerificationRequiresEachAuthenticatedDimension` |

## Requirement → implementation → verification

| Requirement | Location | Test | Result |
| --- | --- | --- | --- |
| One actual lifecycle transition | `internal/remediation/lifecycle.go` | `TestDirectJumpToMutationVerifiedRejected` | PASS |
| Stage-by-stage Apply persist | `internal/remediation/executor_linux.go` `persistStage` / `applyOpenat2Chmod` | `TestNativeAuthenticatedRemediationE2E` | PASS |
| Authoritative lifecycle history | `ValidateLifecycleHistory` | auth journal / native e2e | PASS |
| Recovery binding verification | `recovery_verify.go`, `remediation.go` | `TestVerifyRecoveryArtifactStrictFailures` | PASS |
| MutationVerifiedAt chronology | `journal_correlate.go` | `mutation_verified_after_observation_rejected` | PASS |
| Independent freshness checkpoint | `persistLifecycleCheckpoint`, `ClassifyLifecycleFreshness` | Native e2e | PASS |
| Original-signer continuation | `RollbackWithOptions` | `TestSignerContinuationRejectedWithoutSuccessorAuth` | PASS |
| Atomic key rotation | `internal/evidence/keys_linux.go` | `TestAtomicKeyRotationPreservesUsableIdentity`, `TestLoadSigningIdentityRejectsInconsistentPublicKey` | PASS |
| Integer precision | `journal_sign.go`, `ComputeBundleDigest` | `TestJournalSignPreservesLargeIntegers` | PASS |
| Snapshot digest v2 | `snapshot_digest.go` | plan verify matrices | PASS |
| Signed snapshot opt-in | `cli.go` `attachSignedSnapshotManifest`, `snapshot_manifest.go` | CLI package tests | PASS |
| Strict authenticated dimensions | `verification_decision.go` | `TestFinalizeVerificationRequiresEachAuthenticatedDimension` | PASS |
| Native authenticated e2e | `native_authenticated_e2e_linux_test.go` | Apply→Verify→Rollback | PASS (Docker + machine-id) |

## Remaining honest trust-model limitations

| Area | Status |
| --- | --- |
| Compromised kernel / forged local evidence | Out of scope; documented |
| Independent timestamp authority | Not claimed |
| Hardware-backed attestation | Externally blocked |
| Offline global freshness / anti-replay | Local checkpoint only; not global |
| Privileged mutation | Experimental |
| Native e2e without `/etc/machine-id` | Skipped; reproducible Docker harness documents blocker |

## Executed verification

Harness: Docker `golang:1.27-bookworm` (linux/arm64), seeded `/etc/machine-id`, `--tmpfs /tmp:size=2g`, `GOTOOLCHAIN=local`, Go 1.27.5.

| Command | Result |
| --- | --- |
| `gofmt` clean (`make fmt`) | PASS |
| `go vet ./...` | PASS |
| `sh scripts/check-dependencies.sh` (`make deps`) | PASS |
| `make build` | PASS |
| `go test -count=1 ./...` | PASS |
| `CGO_ENABLED=1 go test -race -count=1 ./...` | PASS |
| `make coverage` (atomic, min 73%) | PASS — **74.2%** |
| `staticcheck ./...` (v0.8.2) | PASS — 0 warnings |
| `gosec -severity high -confidence medium -exclude-generated ./...` (v2.30.0 prebuilt) | PASS — 0 high issues |
| `govulncheck ./...` (v1.9.0) | PASS — no vulnerabilities found |
| `VERSION=0.1.0-dev sh scripts/reproducible-build.sh` | PASS — linux/amd64 and linux/arm64 repeated build bytes match |
| `make fuzz FUZZTIME=3s` (all Makefile fuzz targets) | PASS |
| Remediation fuzz `FuzzStrictDecodePlanAndBundle`, `FuzzLifecycleTransition` | PASS |
| `bash test/scan-boundaries.sh` | PASS — no external connections, subprocess calls, or fixture reads |
| Focused: `TestNativeAuthenticatedRemediationE2E`, recovery/decision/sign/keys/signer tests | PASS |

`make check` composition (`build fmt vet test race lint deps vuln`) was executed as the equivalent discrete commands above (all PASS). Host macOS `go vet ./...` without Docker fails on linux-only `unix.Openat2` / `O_PATH` symbols; Linux Docker results are authoritative for this branch.

Notes:

- First full `go test ./...` without sized tmpfs failed `TestStandaloneEndToEndUpdateAndRollback` (0 bytes available in `/tmp`). Re-run with `--tmpfs /tmp:size=2g` PASS.
- Building `gosec` from source OOM-killed compiling optional LLM SDK deps; used official `gosec_2.30.0_linux_arm64` release binary (same v2.30.0 as CI).
