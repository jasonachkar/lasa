# Windows Completion Ledger

[Maintainer index](README.md) · [Cross-platform architecture](cross-platform.md)

Status as of the commit that fixes `platformEngine`'s zero-collector bug
(the "Critical correction" section immediately below — check `git log -1
docs/maintainer/windows-completion-ledger.md` for its hash), which has not
yet had a CI run against it as this line is written. Check `gh run list
--workflow=cross-platform.yml` for whether a run against that commit exists
before treating its claims as Native-run-tier confirmed. Builds on commit
`ce9b427`/run `50546560825` (every step of `windows-verify` passed,
including `go test`, for the first time this session). Supersedes the
version written against `3df5013` earlier the same day, which said nothing
had ever run on real Windows — that is no longer true; see "Real native-run
history" below.

## Critical correction: the Windows engine ran zero collectors until now

`internal/application/collectors_windows.go`'s `platformEngine` returned
`Engine{Host: host, Rules: pack, AssessControls: true}` with `Stages` left at
its nil zero value. `Engine.Stages` is the *only* source of collectors
(`internal/application/scan.go`'s `Engine.Scan`) — nothing else populates it.
That means every real `lasa scan` run on Windows, for this entire session
until this fix, collected **zero observations**. Every one of the 252
`LASA-WIN-*` controls evaluated against an empty observation set: never a
false `PASS` (the catalog's own false-PASS-resistance tests already cover
that), but also never actually collected — the control catalog, the
authorization engine, and the trust-graph adapter were all real but entirely
disconnected from a real scan's output. Run `50546560825`'s green `go test`
did not catch this because it never exercised `platformEngine` — no test
called it on either platform before this fix. Checked macOS for the same
bug: `collectors_darwin.go`'s `platformEngine` does set `e.Stages` (two
stages, five real collectors) — the gap was Windows-only, not systemic
across both new platforms.

Fixed by wiring the one Windows collector that exists
(`wincol.PlatformBootCollector`) into `e.Stages`, backed by
`winplat.NewNativeProvider()`. A new test,
`TestPlatformEngineWiresAtLeastOneRealWindowsCollector`, asserts `Stages` is
non-empty and that running the wired collector for real produces either
observations or platform info — it would have failed before this fix. This
is a floor, not completion: most control domains (ACCT, AUDIT, AUTH, DEF,
EXEC, FS, FW, PERS, PKG, POL, REM, SMB, STOR, SVC, TLS, VIRT, WKL) still have
no collector emitting their observation keys, so those controls still
evaluate to `Unknown` on a real scan — now for the honest reason (no
collector exists yet), not the previous, undocumented reason (no collector
was ever invoked).

This ledger exists because the cross-platform initiative's own definition of done
(section 29 of the implementation brief) forbids claiming completion, native
qualification, or "100% security" without evidence, and requires every unsupported
or unverified capability to stay visibly unverified rather than silently assumed.
Read this before describing Windows support as "done" anywhere else in the repo,
including marketing copy, release notes, or `lasa doctor` output.

## Evidence-tier discipline

Every claim below is tagged with the tier it has actually reached, per section 22's
required distinction. A higher tier is never implied by a lower one:

- **Compile** — the real entrypoint (`./cmd/lasa`) builds for `GOOS=windows`.
- **Vet** — `go vet ./...` type-checks clean for `GOOS=windows`.
- **Cross-run** — unit tests execute, but on a non-Windows host (Go's test
  binary links and runs, but any real Win32 call the code path depends on was
  never exercised, because this session's only available machine is
  `darwin/arm64`).
- **Native-run** — tests executed on an actual Windows host or VM. **Reached**
  for `go build`/`go vet`/`gofmt`/`go test`/`staticcheck`/`govulncheck` via
  `.github/workflows/cross-platform.yml` on GitHub's hosted `windows-latest`
  runner — the first time this repo's Windows code has executed on real
  Windows, not a cross-compile. See "Real native-run history" below.
- **Native oracle** — LASA's authorization decision compared against a real
  `AccessCheck`/`AuthzAccessCheck` outcome on Windows. `winacl_test.go`'s
  838 lines are still pure synthetic-structure unit tests, **but**
  `oracle_windows_test.go` (section 6's actual mandatory oracle test) already
  exists and ran for real — see below. The gap is narrower than "not
  reached": one real oracle test exists and found a real bug; it needs more
  breadth (disposable registry keys, services, restricted tokens), not to be
  written from scratch.

## Real native-run history (this is the part that matters most)

Four real runs on GitHub's hosted `windows-latest`, each finding something
genuine, none of it fabricated or assumed clean:

1. **`50526576549`** (commit `298c454`, the workflow's first run): `gofmt`
   failed on nearly every file. Not a real formatting defect — `windows-latest`
   checks out with CRLF by default and this repo had no `.gitattributes`, so
   `gofmt` saw a checkout artifact, not the committed LF content (`go
   build`/`go vet`/`go test` were unaffected). Fixed with `.gitattributes`
   (`b1b03c0`).
2. **`50527761837`** (commit `b1b03c0`): `go build`, `go vet`, `gofmt` all
   passed. `go test` genuinely failed, for two different real reasons:
   - `internal/graph`'s `TestBuildContextFullSecurityGraphAndAuthzHelpers`
     **hung for the full 10-minute test timeout** inside
     `graph.buildLinuxGraph` → `filepath.Dir`. Real bug: the ancestor-walk
     loop stopped at the literal string `"/"`, which `filepath.Dir` never
     produces on Windows (it normalizes to backslash) — an actual infinite
     loop in production code reachable from any Windows scan with files, not
     a test-only issue.
   - `internal/authz/winacl`'s `TestWin32SecurityDescriptorOracle` — the real
     native authorization oracle test section 6 requires — failed because
     the real runner's own SDDL rendering of a real NTFS security descriptor
     contained `"LA"` (Local Administrator, RID 500), which `ParseSDDL`
     didn't recognize.
   - Plus ~25 failures across 9 other packages (`application`, `assessment`,
     `cli`, `config`, `remediation`, `storage`, `update`, `vuln`): pre-existing
     Linux-oriented test files with no build tag, now actually reached by a
     real non-Linux `go test ./...` for the first time ever.
   All fixed in `e8cbe97` — see that commit message for the full accounting,
   including the one deliberate coarseness (`internal/remediation/
   coverage_security_test.go` tagged `linux`-only wholesale rather than
   split, losing one portable sub-case from Windows/Darwin CI for now).
3. **`50546102029`** (commit `e8cbe97`, run this session): confirmed the
   graph.go fix — the same test that hung the full 10 minutes in run 2 now
   finishes in under 2 seconds, no hang anywhere in the suite. `go build`/
   `go vet`/`gofmt` passed again. `go test` dropped from ~25 failures across
   9 packages to exactly 2 packages, 3 tests: `internal/assessment`'s
   `TestResourceSpecificOutcomesNeverHideInsecurePeer`/
   `TestResourceEvaluationNamespaceDistinctIDsUnknownACLAndTruncation`
   (`false_pass_regression_test.go` — missed in `e8cbe97`'s sweep, a real
   oversight) and `internal/graph`'s own `coverage_security_test.go`/
   `trust_ext_test.go` (SELinux MAC enforcement, `/etc/sudoers` writability,
   mount-namespace isolation — genuinely Linux-kernel-specific, just never
   tagged before this session's CI existed to notice). These three files
   were tagged `//go:build linux` in commit `ce9b427`, pushed, and run —
   see run 4.
4. **`50546560825`** (commit `ce9b427`): **every step of `windows-verify`
   passed** — `go build`, `go vet`, `gofmt`, `go test`, `staticcheck`,
   `govulncheck`, and `lasa doctor` on the real host, confirmed step-by-step
   via `gh run view --job`. This is the first time this repo's full
   verification sequence has completed clean on real Windows. The
   `macos-verify` job in the same run also passed every step.

`go build`/`go vet`/`gofmt` reached Native-run tier on real Windows in run 2
and held since. `go test` reached Native-run tier clean for the first time
in run 4 (`50546560825`) — write "clean" for `go test` on Windows citing
that run ID, not before.

## What exists

| Area | Commit | What | Tier |
|---|---|---|---|
| Platform primitives | `2ae2324` | `internal/platform/windows`: registry key/value reader, security-descriptor-aware file metadata reader | Vet |
| Authorization | `a9d1034`, `e8cbe97` | `internal/authz/winacl`: SID, DACL (explicit/inherited ACEs, allow/deny ordering, generic-rights mapping, null-vs-empty DACL), integrity levels, token privileges, typed allow/deny/conditional/unknown effective-access outcomes for files/registry/services | **Native-run + one real oracle case** (run `50527761837`/`50546102029`: `TestWin32SecurityDescriptorOracle` ran against a real NTFS security descriptor, found the `"LA"` gap, confirmed fixed; the other 837 lines of `winacl_test.go` are still Cross-run only — pure synthetic structures) |
| Collectors | `78816a7` (collector code), pending (engine wiring fix) | `internal/collector/windows`: platform/boot identity, common registry/service/file helpers; now actually wired into `platformEngine`'s `e.Stages` — see "Critical correction" above | Native-run build/vet (`internal/collector/windows` itself still has no test file — see gap below); the new `TestPlatformEngineWiresAtLeastOneRealWindowsCollector` in `internal/application` is Native-run pending a CI confirmation on the commit noted at the top of this ledger |
| Control catalog | `f965538` | `internal/assessment/catalog_windows_1.go` + `catalog_windows_2.go`: **252** `LASA-WIN-*` controls across ACCT, AUDIT, AUTH, BOOT, DEF, DSK, EXEC, FS, FW, INT, PERS, PKG, POL, REM, SMB, STOR, SVC, TLS, VIRT, WKL | **Native-run** (this package's `go test` passed clean in run `50546560825`, the first run to include the `ce9b427` fix) |
| FIM monitoring | `a7ab08b` | `internal/monitor/fim/fim_windows.go`: `ReadDirectoryChangesW`-based bounded file-integrity monitor, `cli/fim_windows.go` wiring | Native-run build/vet (`go test` reports `[no test files]` for this package on every real run so far — the actual `ReadDirectoryChangesW` watch loop has still never executed) |
| Vulnerability intelligence | `3df5013` | `internal/vuln/windows_msrc.go`: build/edition/architecture/servicing-revision matching against MSRC data, cumulative-update-supersedence aware | **Native-run** (`go test ./internal/vuln/...` passed on real `windows-latest` in run `50546102029` and again in `50546560825`) |
| Build hygiene | `4c4cbe1`, `e8cbe97`, `ce9b427` | ~21 pre-existing Linux-oriented packages/test files that broke `go vet`/`go build`/`go test` for any non-Linux `GOOS`; unrelated to new Windows code but was blocking any honest cross-platform verification, including this table's own claims | **Native-run** (`go test ./...` passed clean, no remaining failures, in run `50546560825`) |

Control count verified with:
```
grep -ohE '"LASA-WIN-[A-Z]+-[0-9]+"' internal/assessment/catalog_windows_1.go internal/assessment/catalog_windows_2.go | sort -u | wc -l
# 252
```

False-PASS resistance verified with (darwin/arm64, cross-run tier):
```
go test ./internal/assessment/... -run TestWindowsCatalogEvaluationMatrix -v
# --- PASS: TestWindowsCatalogEvaluationMatrix (0.00s)
#     empty_snapshot_zero_false_pass, all_secure_snapshot_all_252_pass,
#     all_insecure_snapshot_all_252_fail, unknown_observation_never_passes,
#     permission_denied_observation_never_passes, error_observation_produces_error,
#     not_applicable_observation_produces_not_applicable,
#     empty_observed_value_never_passes, features_absent_returns_not_applicable
```

## Confirmed clean (Vet tier, all three GOOS)

```
GOOS=windows GOARCH=amd64 go vet ./...   # exit 0
GOOS=darwin  GOARCH=arm64 go vet ./...   # exit 0
GOOS=linux   GOARCH=amd64 go vet ./...   # exit 0
GOOS=windows GOARCH=amd64 go build -o /tmp/lasa.exe ./cmd/lasa/...   # exit 0
```

## Explicit gaps — not done, not silently assumed

Per section 29 ("not every unsupported capability is a defect... deliberate,
documented operating system restrictions must remain visible"), these are
recorded as open work, not defects to hide:

1. ~~No Windows CI runner.~~ **Done.** `.github/workflows/cross-platform.yml`
   runs on `windows-latest` via `workflow_dispatch` and push to this branch —
   see "Real native-run history" above for what it's already found. Not yet
   on every PR to `main`; promoting it to a required check is a separate
   decision once the engines are closer to qualified.
2. **`internal/collector/windows` has no test file.** `go test` reports
   `[no test files]` for this package. `internal/collector/darwin` has 714
   lines of tests for a comparable surface; Windows has none.
3. **Native authorization oracle exists but is narrow.**
   `oracle_windows_test.go` is a real test against `GetFileSecurity` output on
   a real NTFS file, and it already found and helped fix a real `ParseSDDL`
   gap (see above). `winacl_test.go`'s other 838 lines are still pure
   synthetic-structure unit tests. Section 6 asks for oracle coverage across
   disposable files, directories, registry keys, restricted tokens,
   deny-only SIDs and integrity-level restrictions — this covers one file
   case. Breadth, not existence, is the remaining gap.
4. **Windows trust-graph adapter exists but is narrower than Darwin's by
   necessity, not oversight.** `internal/graph/windows.go` connects the host
   to a boundary node when an aggregate count (`win.svc.writable_binaries_count`
   etc.) is nonzero, because — see gap 9's note on `evalPathNonAdminModify` —
   the per-resource observations a Darwin-style per-launchd-job edge would
   need are not collected yet. Revisit once that collection exists.
5. **Vulnerability database is empty.** `windows_msrc.go` implements the
   matching logic and comparator; it ships with no actual MSRC advisory data.
   An empty database must never produce a clean vulnerability assessment —
   confirmed by `windows_msrc_test.go`'s own tests — but there is no live or
   cached advisory content to match against yet.
6. **No packaging.** No MSI, no WinGet manifest, no signed portable
   executable. `docs/maintainer/distribution.md` has not been extended for
   Windows.
7. **No documentation.** `docs-site/` has no Windows installation, control
   reference, or architecture page. The control catalog documentation this
   ledger's numbers come from is not yet generated into the public docs site.
8. **No fuzzing.** None of the mandatory Windows fuzz targets (SID parsing,
   security descriptors, ACL/ACE structures, registry values, service
   configuration, scheduled-task metadata, PE metadata, firewall-rule
   representation, Windows path parsing, MSRC advisory data) exist.
9. **The writable-resource aggregate counts are evaluated but never
   collected — correct helpers, no caller.** `internal/collector/windows/
   common.go`'s `evalPathNonAdminModify`/`evalKeyNonAdminModify` are exactly
   the per-resource writability checks `win.svc.writable_binaries_count` /
   `win.fs.writable_path_dirs_count` / `win.pers.writable_task_xml_count`
   need — correctly wrapping `winacl.NonAdminCanModify`/
   `NonAdminCanModifyPath` — but nothing calls them: no collector walks real
   services/PATH directories/scheduled tasks. Those controls safely evaluate
   to `Unknown`, never a false `PASS` (confirmed by
   `TestWindowsCatalogEvaluationMatrix`), but they are not collected. Writing
   that enumeration loop is the single most concrete, well-scoped next piece
   of Windows work — the building blocks already exist and are annotated
   with exactly this explanation at each `//lint:ignore U1000` in
   `common.go`.
10. **Many catalog domains from the brief are not yet covered**, including:
    Attack Surface Reduction / Controlled Folder Access detail, WinRM/RDP deep
    configuration, scheduled-task persistence inventory, AppLocker/WDAC policy
    detail, LAPS, Credential Guard/VBS runtime-state distinction (vs. policy-only),
    WSL correlation, and the full workload-adapter list (IIS, SQL Server, Docker
    Desktop, Hyper-V, etc.). 252 controls is a strong start against "several
    hundred," not the ceiling the brief describes.
11. **Performance has never been measured** on Windows (no benchmark, no
    environment record).

## Honest summary

Real, substantive engine code exists for Windows: a genuine ACL/SID
authorization model, native collectors, a 252-control catalog with rigorous
false-PASS-resistant testing, FIM, and MSRC matching logic. It has also now
actually run on real Windows hardware via GitHub's hosted `windows-latest`
runner — four times, finding and fixing a real 10-minute production hang in
the trust graph and a real gap in the SDDL parser along the way, and on the
fourth run (`50546560825`) every step passed clean: `go build`, `go vet`,
`gofmt`, `go test`, `staticcheck`, `govulncheck`, and a real `lasa doctor`
run on the host. That is the single biggest change from this ledger's first
version — the full verification sequence this ledger tracks is now clean on
real Windows, not just partially. What's still open: the authorization
oracle needs breadth beyond one file case (gap 3), the writable-resource
controls have no collector behind them yet (gap 9), and `internal/collector/
windows` and the FIM watch loop still have no tests to run at all (gaps 2
and the FIM row above). "Clean CI" is not the same thing as "qualified" —
do not call Windows support "native-qualified" until those close.
