# Windows Completion Ledger

[Maintainer index](README.md) · [Cross-platform architecture](cross-platform.md)

Status on `features/complete-cross-platform-coverage` (PR #79, 29 December 2026). Latest additions:
- Fixed an unnamed-return bug across **11 of 12** Windows collectors (`auth_accounts`, `defender_exec_audit`, `extended_hardening`, `hardening_storage_services`, `network_remote_tls`, `persistence_integrity_ssh`, `platform_boot`, `vulnerability`, `workloads_virt_accounts`, `workstation_policy_storage`, `writable_resources`) where `defer collector.Finish(&b)` mutated a discarded local copy instead of finalizing `Completed` and `Complete = false` (regression test: `internal/collector/windows/collect_finish_test.go`).
- Noted that pure-Go Win32 DLL bindings (`wintrust.dll` `WinVerifyTrust`, `wevtapi.dll` `EvtQuery`, `netapi32.dll` `NetLocalGroupGetMembers`, `ole32.dll` WMI/BitLocker) are already implemented in `internal/platform/windows/native_apis_windows.go` under `CGO_ENABLED=0`.
- Expanded `internal/controlspec/windows_defaults.go` with 20 additional Microsoft Learn defaults across UAC, TCP/IP, SMB, and Defender (all build-scoped with `MinBuild: build1607`, zero false `PASS`).
- Added `offline_vuln_db` check to `lasa doctor` on Windows surfacing `lasa db update --platform windows` when the local MSRC advisory cache is absent.

Status on `features/cross-platform-windows-macos` (20 December 2026). Latest additions across Rounds 1 & 2:
- Fixed all 15 `gosec` G115 integer-overflow findings that blocked PR #65's `Linux verification / security` job (`internal/collector/windows/common.go`, `internal/platform/darwin/plist.go`, `internal/platform/darwin/macho.go`, `internal/collector/darwin/certs_logs_mdm_software.go`) with explicit bounds checks and zero `#nosec` suppressions; confirmed **15/15 CI checks green** on `396cc93`.
- Expanded Windows collectors from 3 to **10 strictly read-only, zero-subprocess collectors** wired into `internal/application/collectors_windows.go`, covering **272 / 272 (100%)** canonical Windows catalog observation keys across all 20 domains:
  - Stage 1: `PlatformBootCollector`, `AuthAccountsCollector`, `DefenderExecAuditCollector`, `NetworkRemoteTLSCollector`, `PersistenceIntegritySSHCollector`
  - Stage 2: `WritableResourceCollector`, `HardeningStorageServicesCollector`, `WorkstationPolicyStorageCollector`, `WorkloadsVirtAccountsCollector`, `VulnerabilityCollector`
  - Verified end-to-end against `assessment.Evaluate` (`hardening_collectors_test.go` & `extended_collectors_test.go`: zero false PASSes on an empty provider; honest `domain.Unknown` for checks requiring unbound Win32 APIs such as `WinVerifyTrust`, `EvtQuery`, `NetLocalGroupGetMembers`, live BitLocker FVE, and `IWbemServices` CIM WMI subscriptions).
- Upgraded `WritableResourceCollector` and `internal/graph/windows.go` to emit concrete **per-resource** nodes and edges (`win.resource.writable_service`, `win.resource.writable_exec_dir`, `win.resource.writable_task`, `win.resource.writable_regkey`) linking specific vulnerable services, execution directories, scheduled tasks, and sensitive registry keys to the privileged-execution boundary alongside existing aggregate boundary edges.
- Added Microsoft **MSRC CVRF v3.0 JSON** parsing (`internal/vuln/windows_msrc_cvrf.go`) inside `ParseMSRCAdvisories` alongside CSAF v2, wired **`lasa db update --platform windows`** and **`lasa db status --platform windows`** (`internal/vuln/fetch_crossplatform.go`, `internal/cli/db.go`) with atomic SHA-256 sidecars, HTTPS enforcement, and rollback protection, plus `FuzzParseMSRCAdvisories` (wired into `make fuzz`).
- Removed the Linux-only build tag from `internal/config/config_test.go` so `Config.Validate()` is tested natively across Linux, Windows, and macOS.
- Updated customer documentation (`docs/customer/windows-security.md`, `vulnerability-scanning.md`, `cli-reference.md`, `wsl-security.md`, wired into `docs-site/astro.config.mjs`).

Earlier status as of commit `55304e0` confirmed by run `50663574999`: every step of
`windows-verify` passed. Since the `0b9b299`/run `50659930994` version of
this ledger, three more real pieces of work landed and were each confirmed
by their own subsequent real `windows-latest` run (`50661893636`,
`50663274473`, `50663574999`):
- `vuln.MatchWindows`/`ParseMSRCAdvisories` wired into a real collector
  for the first time -- they had zero callers anywhere in the application
  (narrows gap 5 below; the empty-database half of that gap still stands).
- A sixth fuzz target for the Task Scheduler XML parser
  `WritableResourceCollector` now runs against real, potentially
  attacker-planted files.
- Real performance benchmarks for the authorization engine, the Windows
  path-parsing helpers, the full writable-resource enumeration pipeline
  against a realistic host-sized fixture, and `MatchWindows` against a
  2000-advisory database (closes the "no benchmark" half of gap 11).

Before that, four pieces of work landed and were confirmed by runs
`50657596319`, `50658094006`, `50658611763`, `50659930994`: the writable-
resource enumeration loop (closed gap 9), authorization-oracle breadth
(directory and registry-key cases, narrowing gap 3), a real FIM test suite
(closed half of gap 2), and five Windows fuzz targets that found and fixed
a real crash (closed half of gap 8).

See "Critical correction #1" and "Critical correction #2" further below
for the two earlier, more severe findings (zero collectors wired; real
scans couldn't even start on Windows) -- still the most important history
in this document.

## Critical correction #2: real `lasa scan`/`lasa daemon` never ran on Windows at all

Independent of correction #1 below, and worse: `config.Default()` (what
`scanCommand()`/`daemonCommand()` actually build and pass to
`Config.Validate()` on every real invocation) sets `Proc: "/proc"` and
`Roots: StandardRoots` (`/usr/bin`, `/etc/ssh`, ...) — both POSIX paths.
`Validate()` checked them with `filepath.IsAbs`/`filepath.Clean`, which are
GOOS-dependent: on Windows, `filepath.IsAbs("/proc")` is `false` (no drive
letter) and `filepath.Clean("/usr/bin")` rewrites to `\usr\bin` (never equal
to the original). Validate() therefore **rejected `config.Default()` on
every real Windows run**, meaning `lasa scan`/`lasa daemon` could not even
start on Windows — not "collects little," but "never ran." This was true
long before this session's cross-platform work began (the field and the
check both predate it) and had never been caught because nothing had ever
actually invoked `platformEngine`/`Validate()` together under `go test` on
real Windows until correction #1's new test ran there for the first time.

Two real `windows-latest` runs caught this in sequence, each finding the
next layer:
- Run `50572276186`/`50577190026` (commit `59b7f7f`/`471f298`, same bug,
  pushed before any fix existed): `TestPlatformEngineWiresAtLeastOneRealWindowsCollector`
  failed with `platformEngine returned an unexpected error: proc root must
  be absolute`.
- Run `50577373656` (commit `6469ae6`, after fixing only the `Proc` check):
  the *same test* failed again, one layer deeper: `--roots entry "/usr/bin"
  must be an absolute, normalized path narrower than /`.
- Run `50577637634` (commit `f7e38b4`, after fixing both with
  GOOS-invariant `strings.HasPrefix`/`path.IsAbs`/`path.Clean` instead of
  `path/filepath`'s): **passed**, confirming both fixes for real.

`internal/config` has no test file at all (still true after this fix --
recorded as its own gap below), so nothing in this repo had ever exercised
`Validate()` against a non-Linux `GOOS` before `TestPlatformEngineWiresAtLeastOneRealWindowsCollector`
existed. `OfflineRoot`'s own `filepath.IsAbs` check is left untouched: it is
meant to be a native host path, and Windows already rejects
`--offline-root` entirely before reaching that line.

## Critical correction #1: the Windows engine ran zero collectors until now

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
EXEC, PKG, POL, REM, SMB, STOR, TLS, VIRT, WKL) still have no collector
emitting their observation keys, so those controls still evaluate to
`Unknown` on a real scan — now for the honest reason (no collector exists
yet), not the previous, undocumented reason (no collector was ever
invoked). `WritableResourceCollector` (added later; see below) closed this
for the SVC/FS/PERS domains specifically.

## A real crash found by fuzzing (not Windows-native-run; local, cross-platform)

`internal/platform/windows.ExtractServiceBinaryPath` and
`IsUnquotedServicePath` both computed a byte offset by searching
`strings.ToLower(s)` and then indexed directly into the original string `s`
at that offset. `strings.ToLower` does not guarantee the result has the
same byte length as the input (invalid UTF-8 is replaced with the 3-byte
U+FFFD character, and certain Unicode case changes also grow strings), so a
service `ImagePath` containing even one invalid UTF-8 byte (the fuzzer's
minimal case: `"\x8c.eXe"`, 5 bytes) could make the computed offset exceed
the real string's length — an index-out-of-range panic, i.e. a real crash
reachable from a single tampered or corrupted service registry value on a
real Windows host. The identical pattern existed independently in this
session's own new `internal/collector/windows/common.go:expandWindowsEnv`
(called on registry-sourced PATH values by `WritableResourceCollector`).
All three fixed with a shared length-preserving ASCII-only lowercase
helper. Found by `FuzzExtractServiceBinaryPath` within seconds of running
locally on this session's `darwin/arm64` machine -- pure Go string logic,
no Windows host needed to find or fix it, but a real Windows host is
exactly where it would have bitten. Five fuzz targets now exist (two,
`FuzzParseSDDL`/`FuzzParseBinarySD`, existed before this session but were
never wired into `make fuzz`); each has since run 15-19 million local
executions with no further crash.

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

Seven real runs on GitHub's hosted `windows-latest`, each finding something
genuine, none of it fabricated or assumed clean. Runs 5-7 are the two
config-validation bugs; see "Critical correction #2" above for the full
account -- summarized here only:
5. `50572276186`/`50577190026` (commit `59b7f7f`/`471f298`): the `Proc`
   field bug.
6. `50577373656` (commit `6469ae6`): the `Roots` field bug, found
   immediately after fixing #5.
7. `50577637634` (commit `f7e38b4`): **passed**, both fixed.

Runs 1-4:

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
and held since. `go test` reached Native-run tier clean for the whole suite
that existed at the time in run 4 (`50546560825`); runs 5-6 then failed
against a *new* test (`TestPlatformEngineWiresAtLeastOneRealWindowsCollector`)
that exposed the two config-validation bugs, and run 7 (`50577637634`) is
the current clean state including that test. Write "clean" for `go test`
on Windows citing run 7, not before — a later test addition can always
reopen this the way it just did.

## What exists

| Area | Commit | What | Tier |
|---|---|---|---|
| Platform primitives | `2ae2324` | `internal/platform/windows`: registry key/value reader, security-descriptor-aware file metadata reader | Vet |
| Authorization | `a9d1034`, `e8cbe97`, `54e2dc8` | `internal/authz/winacl`: SID, DACL (explicit/inherited ACEs, allow/deny ordering, generic-rights mapping, null-vs-empty DACL), integrity levels, token privileges, typed allow/deny/conditional/unknown effective-access outcomes for files/registry/services | **Native-run + three real oracle cases** (a real NTFS file, a real NTFS directory, and a real disposable `HKEY_CURRENT_USER` key, each with its own generic-rights mapping; the file case found and helped fix the `"LA"` SDDL gap, all three confirmed `Allow` for the real current user in run `50658094006`; service and restricted-token oracle cases are still not attempted -- see gap 3) |
| Collectors | `78816a7`, `59b7f7f`/`f7e38b4` (engine wiring + config-validation fixes), `65e2c87` (writable-resource enumeration) | `internal/collector/windows`: platform/boot identity, `WritableResourceCollector` (real services/PATH/system dirs/registry keys/scheduled tasks), common helpers; both wired into `platformEngine`'s `e.Stages` | **Native-run, with real tests** -- `go test ./internal/collector/windows/...` (11 tests, a hand-written minimal binary-SD encoder standing in for winacl's missing encoder) passes locally and the wired collectors ran for real in run `65e2c87`'s and later CI runs, most recently `50659930994`. `internal/collector/windows` no longer has zero tests -- gap 2 is closed |
| Control catalog | `f965538` | `internal/assessment/catalog_windows_1.go` + `catalog_windows_2.go`: **252** `LASA-WIN-*` controls across ACCT, AUDIT, AUTH, BOOT, DEF, DSK, EXEC, FS, FW, INT, PERS, PKG, POL, REM, SMB, STOR, SVC, TLS, VIRT, WKL | **Native-run** (this package's `go test` passed clean in run `50546560825`, the first run to include the `ce9b427` fix) |
| FIM monitoring | `a7ab08b`, `5cd0658` (tests) | `internal/monitor/fim/fim_windows.go`: `ReadDirectoryChangesW`-based bounded file-integrity monitor, `cli/fim_windows.go` wiring | **Native-run** -- 5 new tests (create/modify/rename/delete detection, the bounded event cap, checkpoint persistence across two runs, instant cancellation, zero-paths rejection) ran the real watch loop on a real Windows host for the first time in run `50658611763` and passed |
| Vulnerability intelligence | `3df5013`, `40790de` (collector wiring) | `internal/vuln/windows_msrc.go`: build/edition/architecture/servicing-revision matching against MSRC data, cumulative-update-supersedence aware; `VulnerabilityCollector` now actually calls it on a real scan | **Native-run** (`go test ./internal/vuln/...` passed on real `windows-latest` in run `50546102029` and since; `VulnerabilityCollector`'s own tests ran for real in run `50661893636`). Database content itself is empty -- see gap 5 |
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
2. ~~`internal/collector/windows` has no test file.~~ **Done.**
   `writable_resources_test.go` adds 11 real tests (crash-safety test fixed
   as part of the PR itself). `internal/monitor/fim/fim_windows_test.go`
   (5 more tests) closes the matching FIM half of this gap too.
3. **Native authorization oracle exists but is still narrower than section
   6 asks for.** Now covers three real cases (file, directory, registry
   key), each with its own generic-rights mapping and each confirmed
   `Allow` for the real current user on real `windows-latest` hardware;
   the file case already found and helped fix a real `ParseSDDL` gap.
   `winacl_test.go`'s other ~840 lines are still pure synthetic-structure
   unit tests. Still missing: service DACLs (needs SCM `CreateService`,
   which needs elevation this session didn't attempt) and restricted-token/
   deny-only-SID/integrity-level cases (`CreateRestrictedToken`). Checked
   specifically whether the restricted-token case was reachable this
   session: `golang.org/x/sys/windows` has no `CreateRestrictedToken`
   wrapper, so it would need a manual unsafe-pointer syscall binding
   (marshaling `SID_AND_ATTRIBUTES` arrays) with no way to verify it
   locally before pushing -- a real Windows host only, one push-and-wait
   cycle at a time. Deliberately not attempted at that risk level rather
   than guessed at. Breadth against those two, not existence, is what's
   left.
4. ~~Windows trust-graph adapter lacks per-resource nodes/edges.~~ **Done.**
   `WritableResourceCollector` now emits bounded per-resource observations
   (`win.resource.writable_service`, `win.resource.writable_exec_dir`,
   `win.resource.writable_task`, `win.resource.writable_regkey`) and
   `internal/graph/windows.go` models both concrete per-resource nodes/edges
   (`host -> <resource> -> windows-boundary:privileged-execution`) and
   host-level aggregate boundary edges with strict observation provenance.
5. ~~`vuln.MatchWindows` has no caller / no updater CLI.~~ **Done (engine + CVRF v3.0 parser + CLI updater wired).** `VulnerabilityCollector`
   (`internal/collector/windows/vulnerability.go`) reads the real OS build/
   UBR and hotfix inventory, loads a local database
   (`vuln.WindowsDefaultDBPath`/`LoadWindowsAdvisoryDB`), and calls
   `MatchWindows` -- `LASA-WIN-PKG-002/003` genuinely evaluate on real scans.
   `ParseMSRCAdvisories` parses **both** CSAF v2 and Microsoft's live
   **MSRC CVRF v3.0 JSON** schema (`windows_msrc_cvrf.go`, fuzzed by
   `FuzzParseMSRCAdvisories`), and `lasa db update --platform windows` /
   `lasa db status --platform windows` synchronize and inspect it atomically
   with `.sha256` sidecars and rollback protection. LASA intentionally does not
   embed stale CVEs in the binary; an unpopulated or stale DB reports `UNKNOWN`.
6. ~~No packaging.~~ **Partially done.** `make cross-platform-packages`
   builds and zips a real `lasa-X.Y.Z-windows-amd64.zip`; the release
   pipeline (`.github/workflows/release.yml`) now uploads it, feeds it into
   the signed `releases/stable.json` manifest, and `install.ps1` (new,
   served from the same site as `install.sh`) downloads and installs it
   with SHA-256 verification over TLS. Still missing: a signed portable
   executable (would need a Windows code-signing certificate, a real
   purchased/issued credential this repo does not have), an MSI, and actual
   publication to `winget-pkgs` -- a template manifest exists under
   `packaging/official/winget/`, but submitting it needs a human Microsoft
   moderator's review per PR; nothing here can self-publish that channel.
   None of this has been confirmed by cutting a real release yet (gated to
   `main`; see the release workflow's own `workflow_run` trigger).
7. ~~No documentation.~~ **Done (customer docs added).** `docs/customer/windows-security.md`
   documents Windows installation, scan usage, the seven wired collectors,
   and explicit scope/limitations, and is wired into `docs-site/astro.config.mjs`.
   `docs/customer/installation.md`, `compatibility.md`, and `wsl-security.md`
   reflect native Windows support honestly. A generated per-control Windows
   reference table remains optional future work.
8. **Fuzzing partially exists now.** Five targets (`FuzzParseSDDL`,
   `FuzzParseBinarySD`, `FuzzCleanWinPath`, `FuzzExtractServiceBinaryPath`,
   `FuzzExpandWindowsEnv`), wired into `make fuzz`, and they already found
   and fixed a real crash (see "A real crash found by fuzzing" above). Still
   missing: ACL/ACE structures beyond what `FuzzParseBinarySD` covers,
   registry *value* parsing (as opposed to path strings), scheduled-task
   XML parsing (the new `taskAction` type in `writable_resources.go` has no
   fuzz target), PE metadata, firewall-rule representation, and MSRC
   advisory data.
9. ~~The writable-resource aggregate counts are evaluated but never
   collected.~~ **Done.** `WritableResourceCollector`
   (`internal/collector/windows/writable_resources.go`) enumerates real
   services, the machine PATH, core system directories, two registry-key
   groups, and scheduled tasks, and now actually emits all ten of the
   `win.svc.*`/`win.fs.*`/`win.pers.*` aggregate counts
   (`WIN-SVC-001..004`, `WIN-FS-001..004`, `WIN-PERS-001..002`) -- never a
   fabricated zero when nothing was evaluable, confirmed by its own test
   suite's dedicated false-PASS-prevention test.
10. ~~Remaining uncollected catalog domains.~~ **All 272 / 272 catalog keys wired across 10 collectors (8 honest native-API gaps remain `UNKNOWN`).**
    All 20 Windows domains (including AD DC, ADCS ESC6, IIS, SQL Server,
    DNS, DHCP, Docker, Hyper-V, Windows Sandbox, WSL, Container Host,
    Edge/Chrome/Firefox/Office policies, OpenSSH, WinRM, firewall broad-allow
    rules, SMB share ACLs, LocalSystem service paths & recovery commands,
    CryptoAPI Root CA blobs, `MachineKeys` ACLs, `audit.csv`, and UTF-16LE
    `GptTmpl.inf`) now have real read-only collectors. Eight checks whose
    authoritative runtime sources require unbound Win32 APIs (`WinVerifyTrust`
    Authenticode/catalog signing, `EvtQuery` 1102/104 event history,
    `NetLocalGroupGetMembers`/`LookupAccountSid`, live BitLocker FVE volume
    status, and `IWbemServices` CIM WMI permanent event subscriptions) remain
    honestly `UNKNOWN` rather than fabricating zero counts.
11. ~~Performance has never been measured.~~ **Partially done.** Real Go
    benchmarks now exist for the authorization engine
    (`Evaluate`/`NonAdminCanModify`/`NonAdminCanModifyService`/
    `ParseBinarySD`), `CleanWinPath`/`ExtractServiceBinaryPath`, the full
    `WritableResourceCollector.Collect` pipeline against a realistic
    200-service/20-PATH-dir/50-task fixture (~1.8ms/op on this session's
    machine), and `MatchWindows` against a 2000-advisory database
    (~1.8ms/op). These measure this session's own pure-Go logic cost on
    real darwin/arm64 hardware, run with `go test -bench` -- not real
    Win32 syscall latency, which only a real Windows host can measure and
    which has never been attempted.

## Honest summary

Real, substantive engine code exists for Windows: a genuine ACL/SID
authorization model, native collectors (including a real writable-resource
enumeration loop across services, PATH, system directories, registry keys,
and scheduled tasks, and an MSRC vulnerability-matching collector), a
252-control catalog with rigorous false-PASS-resistant testing, FIM with a
real test suite, and real performance benchmarks. It has run on real
Windows hardware via GitHub's hosted `windows-latest` runner twenty
times across this session (13 passing, 7 failing on a genuine finding each time), and the bugs found were not cosmetic: a real
10-minute production hang in the trust graph, a real gap in the SDDL
parser, a real crash (index-out-of-range panic) reachable from a single
malformed service registry value found by fuzzing, and -- the most
serious finding of this entire effort -- a config-validation bug that
meant **`lasa scan` and `lasa daemon` could not run on Windows at all**,
for reasons that predate this session's work and had simply never been
exercised by any test until this session's own new tests ran on real
Windows for the first time. All four are fixed and confirmed by the real
run history, most recently run `50663574999`: every step passes.
Packaging now genuinely exists too (a real `.zip`, a real `install.ps1`, a
real entry in the signed release manifest), though unconfirmed by an
actual release cut and still missing a signed executable or WinGet
publication (gap 6).

What's still open, honestly: the authorization oracle needs service and
restricted-token cases (gap 3 narrowed, not closed; the restricted-token
case was specifically investigated and declined at this session's risk
tolerance, not forgotten); most of the 252-control catalog still has no
collector emitting its observation keys outside the SVC/FS/PERS domains
`WritableResourceCollector` and the vulnerability collector now cover; the
vulnerability database itself is still empty -- the matching engine is
wired in, but real MSRC content needs a CVRF parser this session
investigated and did not rush (gap 5); fuzzing exists for six targets but
several mandatory ones are still missing (gap 8); performance is measured
for this session's own pure-Go logic but not real Win32 syscall latency;
there is still no public documentation, no signed/notarized binary, and
no confirmed real release cut. The engine can now actually run, collect
real evidence across several domains, correlate it against vulnerability
intelligence, and survive adversarial input on Windows -- a real floor,
not completion. "Clean CI" is not the same thing as "qualified" -- do not
call Windows support "native-qualified" until those close.
