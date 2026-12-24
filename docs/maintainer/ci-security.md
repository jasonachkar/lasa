# CI, security verification and finding policy

## Workflows

`ci.yml` (`Linux verification`) is the only orchestrator. Release automation
depends on that name and on the gate job names, so do not rename them.

| Workflow | What it verifies |
|---|---|
| `quality.yml` | build, format, vet, staticcheck, dependency allowlist, unit, race, coverage (85% overall, 95% core), reproducibility, SBOMs, container smoke test and image scan, eBPF objects |
| `fuzz.yml` | every discovered fuzz target, 30s each, six shards on amd64 and arm64 |
| `security-static.yml` | gosec (medium and high) and staticcheck for `linux`, `windows` and `darwin`; Bandit (all severities) on Python |
| `security-dependencies.yml` | govulncheck (source per OS, and every shipped binary), OSV (Go and npm lockfiles), Trivy (filesystem, secrets, Dockerfiles), dependency review, module integrity |
| `security-secrets.yml` | Gitleaks over full history, commit messages and the tree |
| `security-supply-chain.yml` | actionlint, zizmor, hadolint, workflow policy, exception registry, CI self-tests |
| `distribution.yml` | packaging, signed repositories, release automation tests, installed-package tests |
| `cross-platform.yml` | native Windows and macOS build, tests, race, static analysis, fuzzing and CLI smoke test |
| `docs.yml` | customer documentation build |
| `codeql.yml` | CodeQL `security-extended`: Go for three OS targets, JavaScript/TypeScript, Actions |
| `nightly-security.yml` | 5 minute fuzzing per target, dependency refresh, native platforms, benchmarks, expiring exceptions |
| `weekly.yml` | distribution matrix, two-runner reproducibility, OpenSSF Scorecard |

`security.yml` is managed by SecureObs. Do not edit it.

## Gates

- **LASA verification gate** is the required merge check. It requires `success`
  from every job group. Skipped, cancelled, missing and undeclared results fail
  (`scripts/ci/gate.py`, tested in `test/ci/test_ci.py`).
- **LASA cross-platform qualification** adds native macOS. It does not block
  merging, because hosted macOS capacity can drop jobs. It does block releases:
  `verify-release-source.sh` requires it on the exact release commit. A macOS
  failure also fails the workflow run, which already stops automated release.
- A CodeQL run and a SecureObs run on the same commit remain release
  requirements.

`scripts/ci/policy.py` rejects a `ci.yml` job that no gate requires, a
conditional job inside a gated workflow, unpinned or third-party actions,
unpinned container images, `continue-on-error`, `pull_request_target`,
self-hosted runners and secret access outside the publishing workflows.

## Fuzzing

`scripts/ci/fuzz.py` discovers targets from `go list`, so adding a
`func FuzzX(f *testing.F)` schedules it. `make fuzz` runs all of them;
`make fuzz SHARD=1 SHARDS=6` runs one shard. On failure CI uploads the failing
input. Commit it under the package's `testdata/fuzz/` with the fix.

## Security finding policy

Blocking: reachable known vulnerabilities; high or critical scanner findings;
new medium findings; detected secrets; failed security regression tests,
including any false PASS; unsafe workflow changes; tampered dependencies or
artifacts; fuzz crashes; coverage below the floors. Lower severity findings stay
visible in scanner reports and code scanning.

An exception is an inline suppression naming one rule, plus an entry in
`.github/security-exceptions.json` with the file, tool, rule, count, reason,
owner and an expiry at most 366 days away. `scripts/ci/exceptions.py` fails on
an unregistered, expired or stale entry, on a suppression with no rule, and on
scanner ignore files. CODEOWNERS routes the registry to the maintainer. The
nightly run warns 30 days before expiry.

**The initial entries expire on 2027-06-30. Review them before then, or CI
fails on that date.**

Passing scans do not show that the code has no vulnerabilities.

## Timing

Time from start to the merge gate, on GitHub-hosted runners:

| Run | Layout | Gate |
|---|---|---|
| [50713852031](https://github.com/jasonachkar/lasa/actions/runs/50713852031) (`main`) | serial | 17.8 min |
| [51626127369](https://github.com/jasonachkar/lasa/actions/runs/51626127369) (PR #69) | sharded fuzzing | 8.5 min (gate failed on a docs dependency) |

This layout has not been measured until its first hosted run; record it in the
pull request.

## Repository settings

Read on 2026-12-24. Already enforced: pull request required, squash only, stale
approval dismissal, thread resolution, strict required checks (`LASA
verification gate`, `CodeQL`, each bound to its app), CodeQL alert protection,
no deletion or force push on `main`, owner-only branch writes, protected release
tags, read-only default token, SHA pinning, GitHub-owned actions only, secret
scanning, push protection and Dependabot security updates.

Open, for the owner to decide (none were changed):

- Secret scanning validity checks and non-provider patterns are off.
- The `release` environment restricts branches but has no required reviewer.
  Adding one would end fully automated publishing.
- No approving review is required. With a single maintainer, requiring one
  would block their own pull requests.
- Merge queue is not enabled. The workflows already handle `merge_group`.

## Not covered yet

- No hosted verification for Intel macOS or Windows arm64.
- Fedora, Rocky, Arch and Alpine installs run weekly, not per pull request.
  Homebrew and WinGet installation are not tested.
- SBOMs cover the Linux binaries only.
- Benchmarks record a nightly baseline and enforce no threshold.
- Privileged eBPF attachment, Secure Boot, TPM, WSL2 and kernel compatibility
  need disposable privileged machines that the project does not have.
- No custom CodeQL queries and no mutation testing.
- Coverage floors are measured on Linux only.
