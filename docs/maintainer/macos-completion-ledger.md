# macOS Completion Ledger

[Maintainer index](README.md) · [Cross-platform architecture](cross-platform.md)

Status on `features/cross-platform-windows-macos` (20 December 2026). Latest additions in this round (pending CI confirmation on push):
- Fixed all macOS-side `gosec` G115 integer-overflow findings (`internal/platform/darwin/plist.go`, `internal/platform/darwin/macho.go`, `internal/collector/darwin/certs_logs_mdm_software.go`) with overflow-safe conversions and zero `#nosec` suppressions.
- Wired four macOS fuzz targets into `Makefile` (`FuzzParseDarwinACL`, `FuzzParsePlist`, `FuzzInspectMachO`, plus new `FuzzParseCodeSignatureSuperBlob`) and ran them locally on `darwin/arm64` (1.3M+ combined executions, 0 crashes).
- Added real macOS performance benchmarks (`internal/authz/darwin/bench_test.go`, `internal/platform/darwin/bench_test.go`, `internal/vuln/apple_bench_test.go`) and measured them on Apple M5 (`darwin/arm64`): `ParseDarwinACLText` 608.8 ns/op, `EvaluateDarwinACL` 101.6 ns/op, `ParsePlistXML` 5.2 µs/op, `ParsePlistBinary` 15.0 ns/op, `InspectMachOMalformedReject` 156.9 ns/op, `MatchMacOSLargeDB` (2,000 advisories) 1.74 ms/op.
- Added customer documentation (`docs/customer/macos-security.md`, wired into `docs-site/astro.config.mjs`).

Earlier status as of commit `55304e0`: `macos-verify` has now passed cleanly on GitHub's
hosted `macos-latest` runner across twenty independent runs this session
(see the [Windows ledger](windows-completion-ledger.md)'s "Real native-run
history" for the full list of run IDs) -- most of those runs were
triggered by *Windows*-only work (the config-validation bug fix, the
writable-resource collector, oracle breadth, FIM tests, and fuzzing, none
of which touch any darwin-tagged code), and `macos-verify` stayed green
through every one of them, confirming none of that work affected macOS.

One real piece of macOS-specific work *did* land this round, mirroring a
Windows finding exactly: `vuln.MatchMacOS` had zero callers anywhere in
the application, so `LASA-MACOS-PKG-001/002` always evaluated Unknown
regardless of host state. `VulnerabilityCollector`
(`internal/collector/darwin/vulnerability.go`) now wires it into a real
scan via the existing `HostReader.Sysctl()`, confirmed native-run in CI
run `50662759454`. The database itself is still empty -- the same
MSRC-vs-CSAF caveat from the Windows ledger applies to Apple's advisory
format too; not attempted this session. See "Explicit gaps" below.

Beyond that, nothing macOS-specific changed this session besides the
packaging/install.sh work recorded below -- read the Windows ledger for
everything else from this session.

New since the version written against `ce9b427`: the Homebrew tap
(`jasonachkar/lasa/lasa`) now ships a real `on_macos`/`on_arm` block (was
`depends_on :linux`-only), and `install.sh` now runs on macOS instead of
refusing at its first check -- see "Explicit gaps" below for what changed
and what's still missing.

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
| Vulnerability intelligence | `3df5013`, `8fe0f9a` (collector wiring) | `internal/vuln/apple_advisories.go`: macOS release/build matching against Apple security-release data, Intel/Apple Silicon applicability, explicit unknown states; `VulnerabilityCollector` now actually calls `MatchMacOS` on a real scan, native-run confirmed in CI run `50662759454`; database content itself is still empty -- see gap 4 |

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
4. ~~`vuln.MatchMacOS` has no caller.~~ **Done.** `VulnerabilityCollector`
   (`internal/collector/darwin/vulnerability.go`) reads the real product/
   build version via `HostReader.Sysctl()` and calls `MatchMacOS` --
   `LASA-MACOS-PKG-001/002` can now genuinely evaluate on a real scan.
   **The database itself is still empty** -- `apple_advisories.go`
   implements the matching logic; no actual Apple security-release
   content ships with it, and populating it with real data was not
   attempted (the Windows ledger's MSRC CVRF-vs-CSAF finding suggests
   Apple's real feed format should be verified directly, not assumed,
   before writing an ingester).
5. ~~No packaging.~~ **Partially done.** The existing Homebrew tap now ships
   a real `on_macos`/`on_arm` block pointing at a real
   `lasa-X.Y.Z-darwin-arm64.tar.gz` (built by the new `make
   cross-platform-packages`), and `install.sh` runs on macOS -- detects
   Homebrew if present, otherwise a generalized standalone install (same
   signed-manifest + SHA-256 flow as Linux, parameterized by OS instead of
   hardcoded). Fixed two real portability bugs found by actually running
   under Apple's own `/bin/bash` 3.2 (`${METHOD^^}` and `sha256sum`, both
   absent/broken there without Homebrew's own bash on PATH -- exactly the
   no-Homebrew-yet state this path exists to serve). Still missing: no
   notarized universal binary, no signed installer package, no
   `homebrew-core` submission (see `packaging/official/homebrew/README.md`
   for why that one needs source builds and notability criteria this repo
   does not yet meet). None of this has been confirmed by cutting a real
   release yet (gated to `main`).
6. ~~No documentation.~~ **Done (customer docs added).** `docs/customer/macos-security.md`
   documents macOS installation, scan usage, the six wired collectors, and
   explicit TCC/architecture/signing limitations, and is wired into
   `docs-site/astro.config.mjs`. `docs/customer/installation.md` and
   `compatibility.md` also reflect native macOS support.
7. ~~No fuzzing.~~ **Partially done.** Four macOS fuzz targets are now wired
   into `make fuzz` and verified locally (`FuzzParseDarwinACL` 421k execs,
   `FuzzParsePlist` 65k execs, `FuzzInspectMachO` 289k execs,
   `FuzzParseCodeSignatureSuperBlob` 534k execs — 0 crashes). Additional
   targets for `launchd` plist semantics, package receipts, and FSEvents
   serialization remain future work.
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
10. ~~Performance has never been measured~~ **Partially done.** Real Go
    benchmarks now exist and were measured on Apple M5 (`darwin/arm64`):
    `BenchmarkParseDarwinACLText` (608.8 ns/op), `BenchmarkEvaluateDarwinACL`
    (101.6 ns/op), `BenchmarkParsePlistXML` (5.2 µs/op),
    `BenchmarkParsePlistBinary` (15.0 ns/op),
    `BenchmarkInspectMachOMalformedReject` (156.9 ns/op), and
    `BenchmarkMatchMacOSLargeDB` (1.74 ms/op across 2,000 advisories). Full
    end-to-end host scan wall-clock benchmarks under root/FDA remain unmeasured.

## Honest summary

This is the stronger of the two new platforms specifically because the
available local machine is a Mac, and that strength is no longer resting on
one machine's word: `cross-platform.yml`'s `macos-verify` job confirmed the
same build/vet/gofmt/test/staticcheck/govulncheck/`lasa doctor` sequence on
GitHub's independent `macos-latest` runner twenty times this session, every
one green, including through many runs where the paired Windows job was
actively broken by a real bug -- strong evidence the two platforms' engines
are genuinely independent, not coincidentally passing together. Packaging
is also more real now: the Homebrew tap serves macOS natively, and
`install.sh` was fixed to actually work under the stock Apple `/bin/bash`
a user without Homebrew would have. One real engine gap mirroring a Windows
finding was found and fixed: `vuln.MatchMacOS` had no caller anywhere in
the application, so the two Apple-CVE controls always evaluated Unknown
regardless of host state; `VulnerabilityCollector` now wires it into a real
scan, confirmed native-run. The database it reads from is still empty --
investigated but not populated this session, same as Windows's MSRC gap.
That is still a narrow slice of the matrix in section 22 — one
architecture, one privilege level, no FDA, no MDM, no real release ever
cut. Do not describe macOS support as "qualified" — only as "natively
verified on two independent unprivileged Apple Silicon machines" — until
the remaining gaps close.
