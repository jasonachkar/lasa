# Host Security Expansion & Verification Record

Last updated: 2026-12-25  
Branch: `feature/comprehensive-host-security-expansion`  
Coordinated SecureObs branch: `feature/lasa-cross-platform-integration`

## Checklist

- [x] Preserve existing Darwin observation identity & incomplete-listener fixes (`e3dcadc`).
- [x] Consolidate overlapping Linux v1–v3 controls and validate legacy policy selections (`209099b`, 1,140 → 1,131 unique controls).
- [x] Enforce strict host observation quality, identity/scope binding, conflict provenance (preserving all conflicting IDs), positive-absence applicability, strict numeric/boolean parsing, and hoist `obsByID` out of the per-control loop (`0cf094c`).
- [x] Close native OS API gaps (`3cf1d64`):
  - Windows: pure-Go `WinVerifyTrust` + `CryptCATAdmin*` offline catalog verification, bounded count-only `EvtQuery`/`EvtNext` (Security 1102 / System 104), `NetLocalGroupGetMembers` + `LookupAccount`, read-only COM/WMI (`root\subscription` & `Win32_EncryptableVolume` with `TPMProtectorObserved` guard).
  - macOS: pure-Go Mach-O `LC_CODE_SIGNATURE` CodeDirectory page-hash verification, `Info.plist`/`CodeResources` bundle seal verification, CMS X.509 signer chain extraction, and local stapled notarization ticket detection (online revocation/notarization strictly disabled in offline scans).
  - Upgraded `lasa doctor` checks for macOS and Windows native API/boundary visibility.
- [x] Expand control catalog & read-only collectors with underlying OS-artifact deduplication (`647b508`):
  - Shared zero-dependency declarative tables (`internal/controlspec/{types,linux_v4,windows_v4,darwin_v4}.go`).
  - Stripped underlying artifact overlaps (113 Linux, 79 Windows + 58 filler EventLog channels removed; macOS built zero-overlap).
  - Added 71 new live XNU `sysctl` keys to `readDarwinSecuritySysctls()`.
  - Added table-driven read-only v4 collectors (`internal/collector/{hardening,windows,darwin}/v4_collector.go`) wired into all platform engines.
- [x] Upgrade offline HTML report (`html.go`, `html_report.gohtml`), sanitize/verify XSS & offline constraints, regenerate `docs/customer/control-catalog.md`, and synchronize customer docs (`9d424d8`).
- [x] Update SecureObs for cross-platform `linux_host` / `windows_host` / `macos_host` ingestion and expanded `lasa.report/v1` schema (`ae3bfbf`, `dd1a331`).
- [x] Verify end-to-end live native macOS scan → LASA HTML/SecureObs export → real SecureObs CLI `findings validate` interop (`macos_host`, 34 findings, 63,568 B privacy-preserving payload from 7.6 MB live report).

## Catalog Summary

| Platform | v1–v3 Controls | v4 Controls (zero-overlap) | Total Unique Controls |
|---|---:|---:|---:|
| Linux (`linux`) | 371 | 564 | **935** |
| Windows (`windows`) | 380 | 678 | **1,058** |
| macOS (`darwin`) | 380 | 382 | **762** |
| **Total** | **1,131** | **1,624** | **2,755** (67 domains) |

Semantic uniqueness (`ControlSpec.PredicateID()`) is enforced globally across all 2,755 controls by `TestNoEquivalentControlsAndLegacyPolicy` and `TestExpandedCatalogContractsAndV4Transitions`.

## Native macOS Live Verification & Benchmarks

Hardware: Apple Silicon (`darwin/arm64`, Apple M5, macOS 27.2.1 26B131).

| Metric | Baseline (v1–v3, pre-fix) | Post-Phase 2 (v1–v3, NA fix) | Final (v1–v4, 762 macOS controls) |
|---|---:|---:|---:|
| Total macOS controls | 380 | 380 | **762** |
| Passed | 197 | 196 | **351** |
| Failed | 62 | 61 | **80** |
| Unknown | 94 | 86 | **294** |
| Not Applicable | 27 | 37 | **37** |
| Observations collected | ~6,627 | 6,627 | **7,013** |
| Packages inventoried | 160 | 160 | **160** |
| `BenchmarkEvaluate252ControlsLargeHost-10` | 0.49 ms/op (1,131 cat.) | — | **1.18 ms/op** (2,755 cat., 2.4× larger) |

## Verification Matrix

| Check | Scope | Evidence Type | Result |
|---|---|---|---|
| `go test -race ./...` | All 31 LASA Go packages | Local native (`darwin/arm64`) | PASS |
| `go vet ./...` | Full LASA module | Local static | PASS |
| 6-target cross-compile | `linux/windows/darwin` × `amd64/arm64` | Cross-compilation | PASS |
| `TestVerifyMachOSignatureRealAndTampered` | `/usr/bin/true` + tampered slice byte | Local native (`darwin/arm64`) | PASS |
| `TestWindowsExtendedNativeAPIsObservedAndHonestFallback` | Win32 APIs + denied/unavailable paths | Fixture mock + Windows cross-compile | PASS |
| `TestHTMLReportEscapesHostileInputAndSeparatesOSAndVerdict` | HTML XSS escaping + offline CSP + Verdict/Coverage split | Unit test | PASS |
| `secureobs findings validate /tmp/lasa-final-mac.json` | Live 7.6 MB macOS LASA report → SecureObs CLI | Real cross-repo interop | PASS (`macos_host`, 63,568 B payload) |
| SecureObs `cli` `go test -race ./...` | All SecureObs CLI packages | Local native | PASS |
| SecureObs `ScanImportContractTests` | `linux_host`, `windows_host`, `macos_host` | .NET 10 unit tests | PASS (44/44) |
| SecureObs `public_site_consistency.py` | Marketing & policy invariants | Static check | PASS (18/18) |

## Remaining External Hardware Prerequisites

- Live privileged & unprivileged execution of the new Windows Win32 API bindings (`WinVerifyTrust`, `EvtQuery`, `NetLocalGroupGetMembers`, COM/WMI `Win32_EncryptableVolume` / `root\subscription`) and Windows v4 collector requires a physical or VM Windows host (currently verified by mock fixtures + `GOOS=windows` amd64/arm64 cross-compilation).
- Live execution of the Linux v4 collector (`internal/collector/hardening/v4_collector.go`) requires a physical or VM Linux host (currently verified by `GOOS=linux` amd64/arm64 cross-compilation + Linux test binary compilation).
- Live macOS root/Full Disk Access/MDM-enrolled paths remain honestly reported as `PERMISSION_DENIED`/`PROTECTED_RESOURCE`/`MISSING_EVIDENCE` when unprivileged.
