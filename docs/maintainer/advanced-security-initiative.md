# Advanced Host Security, Network Posture, Trust Graph & Cross-Machine Risk Initiative

Last updated: 2026-12-27  
LASA branch: `feature/advanced-host-network-security-readiness` (base: `d6a6fe9` / `v0.11.0`)  
Coordinated SecureObs branch: `feature/lasa-fleet-network-correlation` (base: `a9bf4b3`)

## Security Advisory Determination (`LASA-LNX-CFG-0498`)

- **Affected release:** **LASA `v0.11.0`** (tag `v0.11.0` / commit `d6a6fe9`, merged in PR #74).
- **Issue:** `LASA-LNX-CFG-0498` (`lnx4.cfg.redis_conf.requirepass`) previously used `LinuxConfigKV` with `EvalNotEq ""`, causing the raw `requirepass` value from `/etc/redis/redis.conf` to be copied into the observation `Value` field and emitted into JSON/HTML/terminal reports.
- **Advisory required:** **YES.** A maintainer-only draft is in `docs/maintainer/redis-requirepass-advisory-draft.md`. Do not publish the advisory or a release from this branch. Affected published range: `v0.11.0` only. The fixed version is the first automated release that contains the presence-only collector and historical sanitization.
- **Fix:** `LASA-LNX-CFG-0498` now uses `LinuxConfigPresence` (emitting only `"configured"` / `"absent"` / `Unknown`), backed by centralized `internal/domain/sensitive.go` sanitization across observations, findings, diagnostics, JSON, HTML, SARIF, terminal, TUI, and SecureObs exports. Never retains raw values, reversible encodings, or hashes of secrets.

## Workstream Checklist

- [x] Phase 0: Create isolated worktrees preserving unrelated parent changes.
- [x] Phase 1: P0 security defects (3.1 sensitive observations, 3.2 Windows signature coverage & COM/WMI lifecycle, 3.3 macOS multi-arch/CMS/nested verification & production wiring, 3.4 Linux descriptor-pinned stat, effective config include/Match precedence & module disablement).
- [x] Phase 2: Baseline macOS UNKNOWN inventory, reduce avoidable UNKNOWNs (without fabricating evidence), add targeted `MergeTargetedReassessment` / `ReassessControls`, enhance `lasa doctor`.
- [x] Phase 3: Security research gap inventory, independent vendor-truth tests, device & cross-asset controls, vulnerability applicability (`KEV`/`EPSS`/RPI), MITRE ATT&CK & D3FEND mappings.
- [x] Phase 4: Network security architecture (`internal/netsec/`), 3 operating modes, 20-class asset inventory, device capability registry, connection security, topology/segmentation, hypothetical compromise-impact, counterfactual simulations, fleet automation (`internal/fleet/`), lab fixtures.
- [x] Phase 5: CLI (`network`, `fleet`, `reassess`, `controls summary`), interactive TUI `Unknowns` tab, self-contained offline HTML environment report with inline SVG topology.
- [x] Phase 6: Fuzz tests, 10/100/500-asset benchmarks, docs & regenerated control catalog, full local CI checks.
- [ ] Phase 7: Coordinated SecureObs fleet/device contract, minimal-by-default export, cross-product asset correlation, Dashboard fleet view, cross-repo interop validation. Local `secureobs findings validate` accepts the current host report and `lasa.network.report/v1` SecureObs export. The fleet adapter still records one fleet asset per report scope, now with finding subjects and bounded asset identifier attributes. Live SecureObs credentials, organization isolation against a running service, and Dashboard verification remain outstanding. The repository owner merged SecureObs PR #399 at `2026-12-26T15:12:15Z` (`eb52829`). SecureObs merge CI was blocked by GitHub Actions billing.
- [ ] Phase 8: Push the LASA branch, keep PR #75 unmerged, verify CI, and deliver an honest acceptance report. Catalog expansion toward 3,500–4,000 controls, 90% conclusive coverage, native Windows/Linux discovery validation, vendor hardware validation, live SecureObs Dashboard verification, and mTLS fleet transport remain open. Packaged systemd, launchd and Windows scheduled-task units now exist for `lasa fleet run`.

## macOS Conclusive Coverage Tracking

| Stage | Total Controls | PASS | FAIL | UNKNOWN | N/A | Conclusive % (excl. N/A) |
|---|---:|---:|---:|---:|---:|---:|
| Baseline (`v0.11.0`, PR #74) | 762 | 351 | 80 | 294 | 37 | 59.4% |
| Post-Phase 1 (real bundle seal verifier) | 762 | 352 | 80 | 293 | 37 | 59.6% |
| Post-Phase 2 (honest MDM/absent-app applicability) | 762 | 352 | 80 | 202 | 128 | **68.1%** |
| Native re-scan on this unprivileged macOS host (2026-12-25) | 762 | 352 | 80 | 202 | 128 | **68.1%** |
| Saved native report rechecked (2026-12-26) | 762 | 352 | 80 | 202 | 128 | **68.1%** |
| Native re-scan after absent optional file-mode paths became not applicable (2026-12-26) | 762 | 352 | 80 | 182 | 148 | **70.4%** |
| Native re-scan after 64-bit sysctl collection (2026-12-26) | 762 | 353 | 80 | 181 | 148 | **70.5%** |
| Native re-scan after absent sysctl OIDs became not applicable (2026-12-26) | 762 | 353 | 80 | 170 | 159 | **71.8%** |
| Native re-scan of current head `e78425f` (2026-12-26) | 762 | 353 | 80 | 170 | 159 | **71.8%** |
| Native re-scan of current head `e131cc5` (2026-12-26) | 762 | 353 | 80 | 170 | 159 | **71.8%** |
| Native re-scan of current head `e7d167e` (2026-12-27) | 762 | 354 | 79 | 170 | 159 | **71.8%** |
| Native re-scan after `LASA-MACOS-STOR-013` rejects display sleep 0 (2026-12-27) | 762 | 353 | 80 | 170 | 159 | **71.8%** |
| Native re-scan after incomplete inspections became unknown and `/tmp` was listed (2026-12-27) | 762 | 351 | 81 | 171 | 159 | **71.6%** |

The `e7d167e` macOS re-scan kept 170 UNKNOWN results. One control, `LASA-MACOS-STOR-013`, changed from FAIL to PASS because the host display-sleep timer changed from 20 minutes to 0. macOS treats a display-sleep value of 0 as never. That earlier PASS was not evidence that the display sleeps within 15 minutes. The control now requires a timer from 1 to 15 minutes, and the later re-scan records `LASA-MACOS-STOR-013` as FAIL while the host value remains 0.

The latest native re-scan converted 11 sysctl controls from UNKNOWN to NOT_APPLICABLE after the kernel returned `ENOENT` for OIDs that this macOS version does not expose, including `net.inet.tcp.rfc1323` and `net.inet.ip.process_options`. `LASA-MACOS-BOOT-024` remains UNKNOWN because `security.mac.lockdown_mode_state_public` returned `EPERM`. Remaining 170 UNKNOWNs on this unprivileged, non-MDM macOS host are still legitimate gaps:
- `MISSING_EVIDENCE`: unmanaged browser policy keys, unconfigured optional `com.apple.alf`/`loginwindow`/sharing/storage/platform plist keys, FileVault/APFS encryption without a dedicated FileVault query, and Gatekeeper assessment keys absent from readable plists. The APFS `protect` mount flag is not treated as FileVault evidence. The bundled `/usr/libexec/ApplicationFirewall/com.apple.alf.plist` disagrees with runtime firewall state and is not used.
- `PERMISSION_DENIED`: `/etc/sudoers`, `/var/db/dslocal` account/admin DB, privileged host dirs, Time Machine preferences, and `security.mac.lockdown_mode_state_public`. A separate shell read is not used as scan evidence.
- `PROTECTED_RESOURCE`: TCC-protected databases without Full Disk Access.

These are **legitimate unknowns** and are never converted to fabricated `PASS` values. Full 97–99% conclusive coverage requires an MDM-enrolled, authorized/elevated test host with Read-Only Full Disk Access.

## Linux Container Conclusive Coverage Tracking

These figures are from an unprivileged Debian 13 `golang:1.27.5` container scan, not a fully configured reference host. They do not meet the 90% conclusive-coverage target.

| Stage | Total Controls | PASS | FAIL | UNKNOWN | N/A | Conclusive % (excl. N/A) |
|---|---:|---:|---:|---:|---:|---:|
| Before proven-absence applicability work | 935 | 83 | 14 | 271 | 567 | 26.4% |
| After optional software and file-mode absence | 935 | 83 | 14 | 78 | 760 | 55.4% |
| After Docker/containerd `/run` sockets, journald presence and systemd file-mode absence | 935 | 83 | 14 | 64 | 774 | 60.2% |
| After unused PAM pwquality/faillock applicability | 935 | 83 | 14 | 42 | 796 | **69.8%** |
| After a later re-scan hit a vanished scanner file descriptor | 935 | 82 | 14 | 43 | 796 | 69.1% |
| After vanished descriptors stopped marking process coverage incomplete | 935 | 83 | 14 | 42 | 796 | **69.8%** |

The latest container re-scan converted 22 pwquality and faillock controls from UNKNOWN to NOT_APPLICABLE because `/etc/pam.d` was readable and neither `pam_pwquality` nor `pam_faillock` was enabled. A later scan then reported 82 PASS and 43 UNKNOWN because two `/proc/<pid>/fd` entries belonging to the scanner itself closed between listing and `readlink`. That marked process coverage incomplete, so `LASA-CTR-001` stayed UNKNOWN even though capability evidence for the live processes was present. Process collection now records those vanished descriptors, leaves that process `fd_complete=false`, and keeps process coverage complete when the process identity is re-verified. Five consecutive container scans after that correction returned 83 PASS, 14 FAIL, 42 UNKNOWN and 69.8% conclusive coverage. Two of those scans still observed vanished descriptors. A current-head re-scan of `e78425f` in `golang:1.27.5` on 2026-12-26 returned the same 83 PASS, 14 FAIL, 42 UNKNOWN, 796 N/A and 69.8% conclusive coverage. A later re-scan of `e131cc5` returned the same counts. A re-scan of `e7d167e` in `golang:1.27.5` on 2026-12-27 returned the same 83 PASS, 14 FAIL, 42 UNKNOWN, 796 N/A and 69.8% conclusive coverage. Remaining 42 UNKNOWNs are legitimate gaps:
- Unset `login.defs` keys, including `FAIL_DELAY`.
- Missing systemd, coredump, logind, resolved and timesyncd configuration files. Compiled defaults are not treated as collected evidence.
- Missing optional APT drop-in files on an APT host.
- No local vulnerability database.

## Verification Matrix

| Check | Evidence Type | Status |
|---|---|---|
| Synthetic secret non-leakage (JSON/HTML/SARIF/terminal/TUI/SecureObs) | Unit tests | PASS (local Darwin and Linux) |
| Windows partial signature coverage + COM/WMI lifecycle | Fixture tests + `GOOS=windows` vet/build | PASS (cross-build and Windows staticcheck). PR #75 native Windows job passed on `59b9913` after reserved device names such as `AUX.txt` were rejected, and again on `f32ee41` and ledger head `f0c0616`. |
| macOS real Mach-O multi-arch, CMS, bundle seal, fake-ticket rejection | Native `darwin/arm64` tests | PASS (`go test ./internal/platform/darwin`) |
| Linux include/Match precedence + `blacklist`-only vs `install /bin/false` | Unit tests + `GOOS=linux` vet/build | PASS (Linux Docker `go test` / vet) |
| Default local scan makes zero network requests | Regression test (`TestDefaultLocalScanMakesZeroNetworkRequests`) | PASS |
| Shareable discovery export redaction | Unit tests plus native macOS `lasa network discover` | PASS. Default JSON and SecureObs exports omitted addresses, MAC-derived IDs and interface prefixes. `--include-topology` retained local identifiers. |
| Fuzzing (`FuzzTopologyImport` 449,314 execs; `FuzzGraphImpactInputs` 393,480 execs; plus SSH/sudo/hardening/logging parsers and report rendering) | Go native fuzzing | PASS. Linux Docker `make fuzz` passed 57/57 and Darwin `make fuzz` passed 40/40 with Go 1.27.5. CI fuzz shards on `204eb5e` also passed. |
| Environment benchmarks (Apple M5, 2026-12-26) | Go benchmark | PASS. 10=11.6µs / 39 KB / 238 allocs; 100=91.2µs / 351 KB / 1,587 allocs; 1,000=883µs / 3.6 MB / 14,943 allocs; 10,000=8.61ms / 34.5 MB / 148,323 allocs. |
| Separated original rule counts (`lasa controls summary`) | Declared/implemented 2,821; tested 1,690; applicable host linux=935 windows=1,058 macos=762 | PASS |
| Multi-asset lab (hosts + router/FW/switch/printer/NAS/hypervisor/IoT) | Isolated fixtures | PASS for synthetic fixtures in `internal/netsec/lab_fixtures_test.go`. No physical device lab was available. |
| Real SecureObs CLI interop (`findings validate` host & fleet) | Cross-repo execution | PASS locally for the native macOS host report, the redacted discovery SecureObs export, and the shared fleet fixture. This is CLI validation, not a live Dashboard upload. |
| Local Linux coverage / race / staticcheck / gosec | Docker `golang:1.27.5` | PASS (coverage 85.5%, core 95.8%) on the previous verification pass |
| LASA CI (all workflows + CodeQL) | GitHub Actions | Linux verification `52171661243` and CodeQL `52171661038` passed on code head `f32ee41`. The ledger update `f0c0616` then passed Linux verification `52174250135` and CodeQL `52174250006`. All 53 listed PR checks passed on both heads, including native Windows, installed-package matrices, fuzz shards, race, coverage, gosec, secrets/history, supply-chain audit and the verification gate. Earlier heads failed without a gate being weakened: `c1e296b` left daemon resolution unknown after comparable-evidence checks, and `b74afa5` kept a stale G304 exception count after sidecar reads moved to the bounded storage reader. PR #75 stays unmerged. |
