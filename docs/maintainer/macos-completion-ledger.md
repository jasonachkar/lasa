# macOS Completion Ledger

[Maintainer index](README.md) · [Cross-platform architecture](cross-platform.md)

Status as of commit `ce9b427` on `features/cross-platform-windows-macos`
(19 December 2026). Supersedes the version written against `3df5013` earlier
the same day: CI now exists and has run on a second, independent machine
(GitHub's hosted `macos-latest` runner, runs `50527761837`, `50546102029`,
and `50546560825`, all three with every `macos-verify` step passing), not
just this session's local Mac. The same `50546560825` run is also the first
run in this session where the paired `windows-verify` job passed every step
too — see the [Windows ledger](windows-completion-ledger.md).

Same evidence-tier discipline as the [Windows ledger](windows-completion-ledger.md).
The difference for macOS: this session's local machine **is** `darwin/arm64`,
and `.github/workflows/cross-platform.yml`'s `macos-verify` job now confirms
the same code on a second, independent `macos-latest` host too — two
machines agreeing is stronger evidence than one. It has still never run as
root, on Intel, on an MDM-managed device, or with Full Disk Access granted,
and the authorization engine has never been checked against a real native
access-check oracle.

## Evidence tiers reached

- **Native-run (unprivileged, Apple Silicon, no FDA)** — reached. Every test
  below actually executed Darwin syscalls, plist parsing, Mach-O reading, and
  FSEvents setup on real macOS, as the invoking user, with no entitlements.
- **Native-run (root)** — not reached. Nothing in this session ran as root.
- **Native-run (Intel)** — not reached. Only `arm64` hardware was available.
- **Native-run (MDM-managed / Full Disk Access granted)** — not reached.
- **Native oracle** (LASA's decision vs. a real macOS access-check) — not
  reached for the same reason as Windows: the test suite exercises the Go
  logic against constructed ACL/mode-bit fixtures, not a live comparison
  against the kernel's actual decision.

## What exists and actually ran (Native-run tier, unprivileged/arm64)

| Area | Commit | What |
|---|---|---|
| Platform primitives | `2ae2324` | `internal/platform/darwin`: BSD/Darwin file reader, XML+binary plist parser, Mach-O metadata reader (architecture, code-signing-relevant load commands) |
| Authorization | `a9d1034` | `internal/authz/darwin`: UID/GID/supplementary groups, BSD mode bits, macOS extended ACLs (ordered allow/deny, inheritance), file flags (`uchg`/`schg`); UID 0 is never treated as unrestricted access |
| Collectors | `78816a7` | `internal/collector/darwin`: platform/boot, accounts/storage/privacy (FileVault state, TCC-*visible* grants only, local accounts), certs/logs/MDM/software inventory, network/sharing/SSH, persistence (launchd/LaunchAgents)/filesystem/applications |
| Control catalog | `f965538` | `internal/assessment/catalog_darwin_1.go` + `catalog_darwin_2.go`: **252** `LASA-MACOS-*` controls across ACCT, APP, BOOT, BRW, CERT, FS, FW, GK, INT, LNCH, LOG, MDM, PKG, PRIV, SBX, SHR, SSH, STOR, STRT, WKL |
| Trust graph | `b807edd` | `internal/graph/darwin.go`: processes, files, launchd services, applications and privilege boundaries as typed nodes/edges in the shared `graph.Index` |
| FIM monitoring | `a7ab08b` | `internal/monitor/fim/fim_darwin.go`: bounded FSEvents monitor — event IDs, checkpoints, recursive roots, coalesced/dropped-event handling, baseline reconciliation, cancellation |
| Vulnerability intelligence | `3df5013` | `internal/vuln/apple_advisories.go`: macOS release/build matching against Apple security-release data, Intel/Apple Silicon applicability, explicit unknown states |

Control count, verified on this machine:
```
grep -ohE '"LASA-MACOS-[A-Z]+-[0-9]+"' internal/assessment/catalog_darwin_1.go internal/assessment/catalog_darwin_2.go | sort -u | wc -l
# 252
```

Full native test run, this session, `darwin/arm64`, unprivileged:
```
go test ./internal/authz/darwin/...    # ok   0.135s
go test ./internal/collector/darwin/...# ok   0.868s  (collector_test.go + live_darwin_test.go)
go test ./internal/platform/darwin/... # ok   0.086s
go test ./internal/graph/...           # ok   0.082s  (includes darwin_test.go)
go test ./internal/monitor/fim/...     # ok   3.137s  (includes fim_darwin_test.go)
go test ./internal/vuln/...            # ok   0.408s  (includes apple_advisories_test.go)
go test ./internal/assessment/... -run "TestDarwinCatalog|TestCrossPlatform" -v
#   TestDarwinCatalogStructureAndMetadata, TestDarwinCatalogOSApplicability,
#   TestDarwinCatalogEmptySnapshotZeroFalsePass,
#   TestDarwinCatalogAllSecurePassAndAllInsecureFail,
#   TestDarwinCatalogUnknownTCCAndNotApplicable,
#   TestDarwinCatalogEvaluatorEdgeCases — all PASS
go test ./...   # every package with tests: ok (full repo, native darwin/arm64)
```

`go vet ./...` also clean for `linux/amd64` and `windows/amd64` (cross-compiled;
see the Windows ledger for why that matters less than it sounds).

## Explicit gaps — not done, not silently assumed

1. ~~No macOS CI runner.~~ **Done.** `cross-platform.yml`'s `macos-verify` job
   ran on GitHub's `macos-latest` runner and passed every step — `go build`,
   `go vet`, `gofmt`, `go test`, `staticcheck`, `govulncheck`, `lasa doctor`
   — across three independent runs (`50527761837`, `50546102029`,
   `50546560825`), confirming this isn't just an artifact of this session's
   one local Mac. (`macos-latest` is Apple Silicon; no hosted Intel image is
   confirmed available — gap 2 stands.)
2. **Root and Intel never exercised.** `TestDarwinCatalogUnknownTCCAndNotApplicable`
   proves the catalog degrades to `UNKNOWN`/`NOT_APPLICABLE` rather than a
   false `PASS` when TCC/FDA context is missing — but that is a unit test of
   the degrade-path logic, not a run against an actual FDA-granted process to
   confirm the *positive* path (the full-access collection) also works. It
   has never been tried.
3. **No native authorization oracle.** Same gap as Windows, same reason:
   `internal/authz/darwin`'s tests construct ACL/mode-bit fixtures in Go and
   check the evaluator's output; nothing compares that output against the
   kernel's own access decision for the same disposable file.
4. **Vulnerability database is empty.** `apple_advisories.go` implements
   matching; no actual Apple security-release content ships with it.
5. **No packaging.** No Homebrew formula/tap, no notarized universal binary,
   no signed installer package.
6. **No documentation.** No macOS installation, control reference, or
   architecture page in `docs-site/`.
7. **No fuzzing.** None of the mandatory macOS fuzz targets (plists — XML and
   binary, extended ACLs, Mach-O/universal binaries, launchd configuration,
   code-signing metadata, application bundles, package receipts, Homebrew
   metadata, FSEvents serialization) exist.
8. **Gatekeeper/notarization/XProtect checks are not yet in the catalog** as
   their own verified-state controls distinct from code-signing checks already
   present — the `GK` domain exists but its depth against section 10.2's full
   list (notarization evidence, XProtect update freshness, automatic
   security-data update policy) has not been audited item-by-item in this
   session.
9. **MDM/Intune-managed-device posture** (section 10.16) is represented only
   at the level the `MDM` domain's current controls reach; a managed device
   was never available to confirm the managed-vs-user-precedence logic
   against a real profile.
10. **Performance has never been measured** on macOS (no benchmark, no
    environment record beyond "test suite completed in a few seconds").

## Honest summary

This is the stronger of the two new platforms specifically because the
available local machine is a Mac, and that strength is no longer resting on
one machine's word: `cross-platform.yml`'s `macos-verify` job confirmed the
same build/vet/gofmt/test/staticcheck/govulncheck/`lasa doctor` sequence on
GitHub's independent `macos-latest` runner, twice, both green. That is still
a narrow slice of the matrix in section 22 — one architecture, one privilege
level, no FDA, no MDM. Do not describe macOS support as "qualified" — only
as "natively verified on two independent unprivileged Apple Silicon
machines" — until the remaining gaps close.
