# Verification ledger — resource-state verification & authenticated provenance

Branch: `features/linux-production-readiness` ([PR #63](https://github.com/jasonachkar/lasa/pull/63))  
Independently reviewed baseline: `6014ab8975d0762c3ec33743961dd4affc7d10c5`  
Prior implementation commits: `c714af4`, `29ed918`  
This change set completes authenticated lifecycle history, descriptor-pinned key I/O, ACL/capability observation binding, and native collector e2e.

Trust-model boundary: Ed25519 local evidence establishes signer identity against an independently configured trust store. It does **not** prove the host kernel was uncompromised. Offline signatures alone do not prevent replay without independent freshness/state in the trusted recovery document.

## Critical defect corrections (this change set)

| Defect | Correction | Location | Regression |
| --- | --- | --- | --- |
| Mutable journal re-signing without transition history | Append-only `ExecutionLifecycleEvent` chain with `PreviousEventDigest` + journal envelope `PreviousDigest` head binding | `lifecycle.go`, `executor_linux.go` | `TestLifecycleEventChainPreviousDigest` |
| Rollback loaded signing key without authenticating prior journal | `AuthenticateJournal` + trust store / same-key authorization before mutation | `executor_linux.go` | rollback auth path |
| Pathname Lstat/ReadFile private key I/O | Descriptor-pinned `storage.State` (`OpenExistingState`, `ReadPrivateFile`, `CreateExclusiveFile`) | `keys_linux.go`, `state_ops_linux.go` | evidence key lifecycle tests |
| Normalized ACL/cap fields without observation binding | Require `file.acl_present` / `file.capability` filesystem facts | `resource_identity.go` | native collector e2e + matrices |
| Fixture-only verification | Native filesystem collector inventory e2e | `native_collector_e2e_linux_test.go` | `TestNativeCollectorAuthenticatedVerificationE2E` |

## Requirement → implementation → verification

| Requirement | Implementation | Call path | Test | Classification |
| --- | --- | --- | --- | --- |
| Authoritative journal authentication | `AuthenticateJournal`, `CanonicalJournalBody` | verify `--journal` / `--require-authenticated` | `TestJournalCorrelationMatrix` | Implemented and fixture-verified |
| Authenticated lifecycle history | `appendSignedLifecycleEvent`, transition table, head checkpoint fields | apply / rollback flush | `TestLifecycleTransitionMatrix`, chain + round-trip | Implemented and fixture-verified |
| Independent verification dimensions | `VerificationDecision`, `finalizeVerification` | `VerifyPlanWithOptions` | override + auth tests | Implemented and fixture-verified |
| Exact resource postcondition | `VerifyPlannedResourceState` | plan verify | `TestResourceStateVerificationMatrix` | Implemented and fixture-verified |
| Descriptor-pinned key storage | `storage.OpenExistingState` + private-file policy | `lasa keys` / signing | `TestKeyLifecyclePermissionsAndOverwrite` | Implemented and fixture-verified |
| Native collector-driven e2e | filesystem collector → verify + auth journal | remediation e2e | `TestNativeCollectorAuthenticatedVerificationE2E` | Verified against native collector behavior |
| CLI assurance exit status | verify command post-write checks | `lasa remediate verify` | CLI tests | Implemented and fixture-verified |

## Remaining honest limitations

| Area | Status |
| --- | --- |
| Authenticated local evidence ≠ kernel trustworthiness | Documented trust boundary |
| Post-reboot continuity | Reassessment-only |
| Privileged mutation | Experimental |
| Signed snapshot manifests in scan orchestration | Opt-in design preserved; not fully wired |
| Full-repo gosec in constrained container | May OOM on install; scoped staticcheck used |

## Executed verification

```text
go test -count=1 -race ./internal/evidence/ ./internal/storage/ ./internal/remediation/ ./internal/cli/
```

Results: **PASS** on `golang:1.27-bookworm`.
