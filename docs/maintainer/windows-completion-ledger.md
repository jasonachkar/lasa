# Windows Completion Ledger

[Maintainer index](README.md) · [Cross-platform architecture](cross-platform.md)

Status as of commit `3df5013e8efdbd40b26369cf9c98c021eb830586` on
`features/cross-platform-windows-macos` (19 December 2026).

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
- **Native-run** — tests executed on an actual Windows host or VM. **Not
  reached for anything in this ledger.** No Windows machine or CI runner was
  available in this session.
- **Native oracle** — LASA's authorization decision compared against a real
  `AccessCheck`/`AuthzAccessCheck` outcome on Windows. **Not reached.**

Nothing in this ledger is tier Native-run or higher. Do not promote any Windows
capability past Vet/Cross-run tier until it has actually run on Windows.

## What exists (Vet + Cross-run tier only)

| Area | Commit | What | Tier |
|---|---|---|---|
| Platform primitives | `2ae2324` | `internal/platform/windows`: registry key/value reader, security-descriptor-aware file metadata reader | Vet |
| Authorization | `a9d1034` | `internal/authz/winacl`: SID, DACL (explicit/inherited ACEs, allow/deny ordering, generic-rights mapping, null-vs-empty DACL), integrity levels, token privileges, typed allow/deny/conditional/unknown effective-access outcomes for files/registry/services | Vet, Cross-run (pure synthetic-structure unit tests — see gap below) |
| Collectors | `78816a7` | `internal/collector/windows`: platform/boot identity, common registry/service/file helpers | Vet (no test file exists — see gap below) |
| Control catalog | `f965538` | `internal/assessment/catalog_windows_1.go` + `catalog_windows_2.go`: **252** `LASA-WIN-*` controls across ACCT, AUDIT, AUTH, BOOT, DEF, DSK, EXEC, FS, FW, INT, PERS, PKG, POL, REM, SMB, STOR, SVC, TLS, VIRT, WKL | Vet, Cross-run |
| FIM monitoring | `a7ab08b` | `internal/monitor/fim/fim_windows.go`: `ReadDirectoryChangesW`-based bounded file-integrity monitor, `cli/fim_windows.go` wiring | Vet, Cross-run (compiles and unit-tests under cross-compilation; the actual `ReadDirectoryChangesW` watch loop has never executed) |
| Vulnerability intelligence | `3df5013` | `internal/vuln/windows_msrc.go`: build/edition/architecture/servicing-revision matching against MSRC data, cumulative-update-supersedence aware | Vet, Cross-run |
| Build hygiene | `4c4cbe1` | Fixed ~15 pre-existing Linux collector packages that broke `go vet ./...`/`go build ./...` for any non-Linux `GOOS` (missing `//go:build linux`); unrelated to new Windows code but was blocking any honest cross-platform verification | Vet |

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

1. **No Windows CI runner.** `.github/workflows/` has zero jobs on
   `windows-latest` and no `GOOS=windows` test step. Everything above was
   verified by cross-compiling on a `darwin/arm64` machine. Nothing has run on
   real Windows.
2. **`internal/collector/windows` has no test file.** `go test` reports
   `[no test files]` for this package. `internal/collector/darwin` has 714
   lines of tests for a comparable surface; Windows has none.
3. **No native authorization oracle.** `internal/authz/winacl/winacl_test.go`
   (838 lines) tests pure Go logic against synthetic SID/ACE structures — it
   never calls `AccessCheck`, `AuthzAccessCheck`, or any real Win32 API.
   Section 6's mandatory requirement ("compare LASA decisions against actual
   native access-check outcomes... using disposable files, directories,
   registry keys") is unmet. This needs an actual Windows host.
4. **No Windows trust-graph adapter.** `internal/graph` has `linux` and
   `darwin` adapters only (see the macOS ledger — the darwin one shipped in
   this session). Windows nodes/edges from the new collectors and catalog are
   not yet wired into `internal/graph`.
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
9. **Many catalog domains from the brief are not yet covered**, including:
   Attack Surface Reduction / Controlled Folder Access detail, WinRM/RDP deep
   configuration, scheduled-task persistence inventory, AppLocker/WDAC policy
   detail, LAPS, Credential Guard/VBS runtime-state distinction (vs. policy-only),
   WSL correlation, and the full workload-adapter list (IIS, SQL Server, Docker
   Desktop, Hyper-V, etc.). 252 controls is a strong start against "several
   hundred," not the ceiling the brief describes.
10. **Performance has never been measured** on Windows (no benchmark, no
    environment record).

## Honest summary

Real, substantive engine code exists and type-checks/cross-compiles/cross-runs
cleanly for Windows: a genuine ACL/SID authorization model, native collectors,
a 252-control catalog with rigorous false-PASS-resistant testing, FIM, and MSRC
matching logic. None of it has executed on an actual Windows machine. Treat
every item above as "implemented, unverified on the real OS" until a Windows
CI runner or VM closes gaps 1 and 3 specifically — those are the two that
block calling anything here "native-qualified."
