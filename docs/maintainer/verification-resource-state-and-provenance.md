# Verification ledger — resource-state verification & authenticated provenance

Branch: `features/linux-production-readiness` ([PR #63](https://github.com/jasonachkar/lasa/pull/63))  
Independently reviewed baseline: `6014ab8975d0762c3ec33743961dd4affc7d10c5`  
Implementation commit: `29ed918a7ec5bd7c0a8a542cc85af1fc1186184b`  
Prior implementation commit: `c714af4d1280f6b2b24b625aadc04b64605b1a7f`  

Trust-model boundary: Ed25519 local evidence establishes signer identity against an independently configured trust store. It does **not** prove the host kernel was uncompromised. Offline signatures alone do not prevent replay without independent freshness/state.

## Critical defect corrections (this change set)

| Defect | Correction | Location | Regression |
| --- | --- | --- | --- |
| Signed envelope verified while correlation used outer unsigned journal | `AuthenticateJournal` verifies envelope, decodes signed payload, requires canonical outer/signed body equality; correlation uses authenticated body only | `journal_auth.go`, `VerifyPlanWithOptions` | `outer_journal_tamper_rejected` |
| Trusted signature overwrote failed security outcomes to `VerifyAuthenticated` | Independent `VerificationDecision` dimensions + `finalizeVerification`; auth never erases prior failures | `verification_decision.go` | `auth_success_does_not_override_resource_failure` |
| Optional snapshot digest binding | Modern strict path requires nonempty plan+journal snapshot digests | `remediation.go`, `journal_correlate.go` | journal matrix |
| Status-only / Kind-only resource typing | POSIX `S_IFMT` type bits; Kind cannot override kernel type | `resource_identity.go` | resource matrix |
| Empty/`counterfactual-sim` collectors accepted | `requireObservedFilesystemFact` requires nonempty `filesystem` collector | `resource_identity.go` | metadata tests |
| Unknown ACL treated as acceptable | Unknown ACL rejected; Observed ACL blocks chmod verification | `validateBeforeState` | before-state paths |
| `SigUnknownKey` implied mathematical validity | Renamed semantics to `unknown_key_signature_unverified` (math not run) | `evidence/envelope.go` | evidence unit tests |
| Generic evidence CLI unmarshaled journals into empty Envelope | Schema dispatch + `AuthenticateJournal` for journals; bounded reads | `cli/keys.go` | CLI path |
| Strict CLI always exited 0 after writing JSON | Nonzero exit on `--require-authenticated` / failed `--min-assurance` after writing results | `intel_commands.go` | CLI verify |

## Requirement → implementation → verification

| Requirement | Implementation | Call path | Test | Classification |
| --- | --- | --- | --- | --- |
| Authoritative journal authentication | `AuthenticateJournal`, `CanonicalJournalBody` | verify `--journal` / `--require-authenticated` | `TestJournalCorrelationMatrix` | Implemented and fixture-verified |
| Independent verification dimensions | `VerificationDecision`, `finalizeVerification` | `VerifyPlanWithOptions` | override + auth tests | Implemented and fixture-verified |
| Exact resource postcondition | `VerifyPlannedResourceState` | plan verify | `TestResourceStateVerificationMatrix` | Implemented and fixture-verified |
| Mandatory journal digests / FSMagic / attempt / mutation times | `correlateExecutionJournalStrict` | journal verify | journal matrix | Implemented and fixture-verified |
| CLI assurance exit status | verify command post-write checks | `lasa remediate verify` | option validation + failure exit | Implemented and fixture-verified |

## Remaining / partial (honest)

| Area | Status |
| --- | --- |
| Full authenticated lifecycle event chain (`PreviousDigest` per transition) | Partial — journals still re-sign mutable summaries; sequence is persistence counter |
| Descriptor-pinned private-key I/O via `storage.State` | Not yet migrated from pathname Lstat/ReadFile |
| Native collector-driven e2e harness (no fixture observations) | Not yet executed in this change set |
| Positive `file.acl_present` / `file.capability` observation binding in every path | Partial — ACL Unknown rejected; explicit observation require helpers exist for metadata |
| Signed snapshot manifests | Opt-in design preserved; not fully wired into scan orchestration |
| Full-repo gosec in constrained container | May OOM on install; staticcheck scoped runs used |

## Executed verification

```text
go test -count=1 -race ./internal/evidence/ ./internal/remediation/ ./internal/cli/ ./internal/assessment/
```

Results: **PASS** (all four packages) on `golang:1.27-bookworm`.
