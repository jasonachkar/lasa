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

## Catalog migration

The original 380 Linux entries included six repeated predicates and three conjunctions of controls already evaluated independently. The first audit retained 371 Linux, 380 Windows and 380 macOS controls. Later additions are counted separately. The second lockdown check used different wording for the same set of modes. The retained StrictModes rule keeps the stronger severity and includes the container baseline.

| Earlier ID | Current control IDs | Evidence |
| --- | --- | --- |
| LASA-SSH-017 | LASA-SSH-009 | Agent forwarding |
| LASA-SSH-019 | LASA-SSH-013 | StrictModes |
| LASA-MAC-007 | LASA-MAC-005 | Landlock registration |
| LASA-MAC-009 | LASA-MAC-006 | Kernel lockdown mode |
| LASA-SVC-010 | LASA-SVC-005 | NoNewPrivileges |
| LASA-SVC-011 | LASA-SVC-006 | ProtectSystem |
| LASA-SVC-007 | LASA-SVC-012, LASA-SVC-013 | PrivateTmp and PrivateDevices |
| LASA-SVC-008 | LASA-SVC-015, LASA-SVC-016 | SystemCallFilter and RestrictSUIDSGID |
| LASA-SVC-009 | LASA-SVC-018, LASA-PER-006 | Init scripts and persistence hooks |

Use `lasa controls list --id LASA-SVC-009 --format json` to look up a retired ID. Requirements and minimum assurance levels apply to every successor. For exclusions or optional overrides involving a split control, specify the individual IDs. Ambiguous overrides and conflicting selections fail validation. Historical reports keep their original identifiers and versions. Missing old identifiers in later reports cannot show that a finding was fixed.
