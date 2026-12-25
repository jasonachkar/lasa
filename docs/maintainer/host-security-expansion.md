# Host security expansion and verification record

This checklist tracks work on LASA after v0.10.0. A checked item records a completed task. The verification matrix below distinguishes controlled fixtures, execution on a real operating system, and checks that still need an external environment.

## Implementation checklist

- [x] Review the changes in #68, #69, #71, #72 and #73, repository guidance, threat model and platform ledgers. Record the initial native and container measurements.
- [ ] Audit collector registration, duplicates, shared evidence and catalog metadata. Preserve old policy IDs.
- [ ] Correct observation identity, applicability, evidence quality, reason codes, strict verdicts and coverage.
- [ ] Add independent Linux configuration checks and verify parser scope.
- [ ] Add Windows native evidence and policies. Document gaps in API and environment coverage.
- [ ] Add Apple Silicon evidence and policies. Distinguish local checks from trust and online services.
- [ ] Assess effective permissions, graph provenance, comparable drift and remediation.
- [ ] Review offline inventory, database integrity, package matching and structured exports.
- [ ] Review opt-in monitoring, bounded event handling, scheduling and checkpoint safety.
- [ ] Improve terminal, TUI, offline HTML, preflight and structured output. Exercise hostile data and responsive layouts.
- [ ] Coordinate versioned, privacy-preserving SecureObs imports, authorization, lifecycle, scheduling and presentation.
- [ ] Update customer guidance and generate a catalog from the registry.
- [ ] Measure performance and collect independent test, security, packaging and presentation results.
- [ ] Audit remaining work and publish the verification matrix with coordinated open pull requests.

## Initial findings

The v0.10.0 registry contains 1,140 entries. Five Linux pairs have the same evidence and predicate. This leaves at most 1,135 distinct controls before a broader semantic review. Resource instances, findings, policy applications, advisories and standards mappings do not add to the control count.

The original unprivileged macOS scan produced duplicate observation identifiers for sysctls and shared socket endpoints. The strict reader correctly rejected that report. The assessment evaluator also rebuilt the observation index for each control. The baseline test and measured results are recorded below as work proceeds.

## Verification boundaries

Ordinary scans remain offline and read-only. Verification of privileged access, managed-device state, kernel sensors, directory services and credentials needs a separate authorized environment. A Docker run of portable tests and a Darwin cross-build do not qualify as native macOS execution. Baseline verdict and conclusive coverage are separate metrics. The coverage denominator excludes only confirmed inapplicability.
