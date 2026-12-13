# Verification ledger — resource-state verification & authenticated provenance

Branch: `features/linux-production-readiness` ([PR #63](https://github.com/jasonachkar/lasa/pull/63))  
Independently reviewed baseline: `29d671894d27d226641541e78b13984b0286718f`  
Implementation commit: `c714af4d1280f6b2b24b625aadc04b64605b1a7f`  
This ledger covers the follow-on implementation that closes Gap A (status-only `VerifyFixed` without filesystem records) and Gap B (permissive journal correlation / unauthenticated journals).

Trust-model boundary (applies to all authenticated rows below): Ed25519 local evidence establishes signer identity against an independently configured trust store within a documented local trust boundary. It does **not** prove the host kernel was uncompromised. Offline signatures alone do not prevent replay of historical artifacts without independent freshness/state.

## Requirement → implementation → verification

| Requirement | Implementation | Production call path | Regression test | Classification |
| --- | --- | --- | --- | --- |
| Exact resource-state verification (before/after FS records, identity, postcondition) | `internal/remediation/resource_identity.go` (`ResolveTargetResource`, `VerifyPlannedResourceState`) | `VerifyPlanWithOptions` → mandatory FS resolve before success | `TestResourceStateVerificationMatrix`, `TestVerifyPlanIdentityChronologyScopeAndProvenance` | Implemented and fixture-verified |
| Exact planned postcondition vs improved-different posture | Postcondition status enums + `VerifyExactPostcondition` / `VerifyPostureImproved` | Same | expected `0755` observed `0700` cases | Implemented and fixture-verified |
| Snapshot evidence digest binding | `internal/remediation/snapshot_digest.go` | Plan generation + `VerifyPlanWithOptions` digest check | `TestVerifyPlanIdentityChronologyScopeAndProvenance` | Implemented and fixture-verified |
| Strict journal correlation (mandatory fields, attempt selection, duplicates) | `internal/remediation/journal_correlate.go` | `VerifyPlanWithOptions` + `--journal` | `TestJournalCorrelationMatrix` | Implemented and fixture-verified |
| Authenticated local provenance (Ed25519 envelopes, trust store) | `internal/evidence/` (`canonical.go`, `envelope.go`, `keys_linux.go`) | Apply `--signing-key-dir`, verify `--require-authenticated` / `--trusted-key`, `lasa keys`, `lasa evidence verify` | `TestSignAndVerifyTrustedUnknownRevoked`, `TestKeyLifecyclePermissionsAndOverwrite`, authenticated journal subtest | Implemented and fixture-verified |
| Compact JSON persistence for signed journals | `executor_linux.go` `flushJournal` / rollback persist | Apply/rollback durable journal writes | `TestEnvelopeJSONRoundTripPreservesPayload` | Implemented and fixture-verified |
| CLI assurance flags | `internal/cli/intel_commands.go`, `keys.go` | `lasa remediate verify`, `lasa keys *`, `lasa evidence verify` | `TestRemediateVerifyPlanCLIAndApplyOutputErrors` | Implemented and fixture-verified |
| Legacy / post-reboot distinct modes | `VerifyPlanWithOptions` mode assignment | Verify path | legacy + reboot cases in `TestVerifyPlanIdentity…` | Implemented and fixture-verified |
| Ordinary scan remains unsigned/read-only | No auto key init in collectors | `lasa scan` | existing scan-boundary suite (unchanged contract) | Intentionally unsupported outside opt-in signing |
| Post-reboot continuity proof | Explicit limitation; reassessment mode only | Verify path | reboot subtests | Intentionally unsupported outside the defined trust model |

## Executed verification commands (this change set)

Commands run in `golang:1.27-bookworm` with `/tmp` tmpfs:

```text
go test -count=1 -race ./internal/evidence/ ./internal/remediation/ ./internal/cli/
go test -count=1 ./internal/evidence/ -fuzz=FuzzCanonicalJSON -fuzztime=5s
go test -count=1 ./internal/evidence/ -fuzz=FuzzVerifyEnvelopeMalformed -fuzztime=5s
go test -count=1 -coverprofile=cov.out ./internal/evidence/ ./internal/remediation/
```

Results captured during implementation:

- `./internal/evidence/` race + unit: **PASS** (statement coverage ≈ **74.9%** package-level on the focused run)
- `./internal/remediation/` race + unit: **PASS** (statement coverage ≈ **65.1%** package-level on the focused run; includes large pre-existing executor surface)
- `./internal/cli/` race + unit: **PASS**
- Fuzz targets: **PASS** (no crashers in 5s windows)
- `make coverage` (full repo, `golang:1.27-bookworm`): **PASS** — **74.8%** overall (minimum 73%)
- `staticcheck` on `./internal/evidence/ ./internal/remediation/ ./internal/cli/`: **PASS**

## Remaining limitations

- Authenticated evidence does not prove OS integrity.
- Device/inode equality after reboot does not prove uninterrupted resource lifetime; post-reboot mode is reassessment-only.
- Privileged mutation remains **experimental**.
- Full repository `make coverage` / `make race` / staticcheck / gosec / reproducible / scan-boundaries should be re-run on the final commit SHA before merge consideration (this assignment does not merge PR #63).
