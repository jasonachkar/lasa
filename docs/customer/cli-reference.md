# CLI reference

[Documentation home](../../README.md)

## Conventions and global options

Run `lasa --help` or `lasa COMMAND --help` for command options. Fatal errors go to stderr. Use `--diagnostics-format json` for structured errors. Text errors include a code, the cause and a next step when available.

`--color auto|always|never` controls terminal color. The default honors `NO_COLOR` and `TERM=dumb`. Pass `--plain` to disable terminal borders, colors and interactive styling even on a TTY. By default, reports go to stdout. Use `--output` to write a private file. Commands that read a saved report accept `-` for standard input.

Packages install the `lasa(1)` manual page and bash, zsh and fish completions. With other installation methods, generate completions yourself:

<!-- lasa:os -->
<!-- lasa:os:windows -->
**Windows**

```powershell
lasa completion powershell | Out-String | Invoke-Expression
lasa version
```
<!-- lasa:os:macos -->
**macOS**

```sh
lasa completion zsh > _lasa
lasa version
```
<!-- lasa:os:linux -->
**Linux**

```sh
lasa completion bash > lasa-completion.bash
lasa version
```
<!-- lasa:endos -->

## `lasa scan`

```sh
lasa scan --profile standard --timeout 30s
lasa scan --min-severity high
lasa scan --verbose --min-severity medium
lasa scan --format json --output host.report.json --strict
lasa scan --format sarif --output host.sarif --fail-on high
```

| Flag | Default | Meaning |
| --- | --- | --- |
| `--profile` | `standard` | `standard`, `deep` (requires euid 0), `container`, `sensor` |
| `--timeout` | `30s` (`2m` deep) | Cooperative collection deadline, 1ms through 24h |
| `--workers` | `4` (`8` deep) | Process collection workers, 1–32 |
| `--max-processes` | `4096` (`16384` deep) | Visible PID inspection budget, maximum 65,536 |
| `--max-fds` | `512` (`2048` deep) | Descriptors inspected per PID, maximum 65,536 |
| `--max-files` | `4096` (`16384` deep) | File metadata budget, maximum 100,000 |
| `--max-depth` | `2` (`3` deep) | Maximum filesystem traversal depth beneath each root (`0`..`6`) |
| `--roots` | 11 standard / 24 deep | Comma-separated explicit metadata roots, replaces profile defaults; relative paths are resolved against the working directory |
| `--baseline` | `auto` | Security baseline: `auto`, `general`, `workstation`, `server`, `hardened`, `container`, or `wsl` |
| `--baseline-file` | none | Optional custom organizational baseline YAML policy (`lasa.baseline/v1`) |
| `--enforce-baseline` | false | Exit `4` if the security baseline verdict is `FAIL` or `INCONCLUSIVE`, after writing the report |
| `--vuln-db` | `~/.cache/lasa/vulndb.json` | Path to local offline vulnerability advisory database (no network calls during `lasa scan`) |
| `--integrity-baseline` | none | Optional local SHA-256 file integrity baseline JSON manifest |
| `--offline-root` | none | Optional absolute path to an offline Linux rootfs directory (static inspection only; skips live `/proc` and Netlink) |
| `--sensor-duration` | `3s` | Optional event window, 1ms–10m, only used by sensor profile |
| `--format` | `terminal` | `terminal`, `json`, `html`, `sarif`, `cyclonedx` |
| `--interactive` (`-i`) | false | Launch the keyboard-driven terminal findings explorer after scanning (requires interactive TTY) |
| `--verbose` | false | Full terminal report with evidence, attack-path diagrams, risk factors, remediation commands and diagnostic groups |
| `--min-severity` | all | Show findings at or above this severity in the terminal report. Applies to compact and verbose output. |
| `--limit` | 20 compact, unlimited verbose | Maximum findings to display. Use `--limit 0` to display all matching findings. |
| `--output` | stdout | Atomic private destination; existing regular files are replaced. The directory must be owned by you or root, or, for a scan run with sudo, by the invoking user (the report is then assigned to that user) |
| `--rules` | none | Explicit additional local YAML rule pack; builtin IDs cannot be overridden |
| `--suppressions` | none | Explicit versioned local JSON suppression file |
| `--strict` | false | Incomplete collection yields exit 3 after report output |
| `--fail-on` | disabled | Unsuppressed severity threshold: informational, low, medium, high, critical |

Display filters leave collection, suppression, exports and exit codes intact. Interactive terminal scans show the current phase on stderr when collection takes longer than a moment.

Timeouts are checked between bounded operations. A blocked kernel or remote-filesystem syscall can outlast the deadline. Use at most 128 normalized roots. LASA rejects `/` and traversal paths. Limits on namespaces, tables, graph edges, rule size and report input produce diagnostics when reached.

## `lasa reassess`

Use a recent full JSON report from the same machine. Keep the original file for comparison.

```sh
lasa scan --format json --output initial.json
lasa reassess --from initial.json --only-unknown --output refreshed.json
lasa report --input refreshed.json --format terminal
```

Select specific controls with `--controls` and comma-separated IDs. For example, use `--controls LASA-KRN-001` on Linux. Include `--only-unknown` explicitly to refresh both selections. Without either flag, LASA selects UNKNOWN results. Without `--output`, it prints the delta and saves nothing.

LASA collects platform context and the required collectors for those controls. It uses the original profile. Supply the same custom roots, limits, rule pack, advisory database and baseline policy if you changed the defaults. A new full scan is required for older reports without a collection fingerprint, offline images, changed policies, incompatible collector versions or unverified machine identity. The Windows and macOS identity bindings have changed. Start with a new full scan after upgrading.

The original report completion time stays fixed. Each refreshed control has a `reassessment` receipt with its own time, status transition, evidence, resource IDs and collector versions. Refreshing part of a report does not establish current whole-host posture. A changed resource set requires a new full scan. Recheck suppressions against current policy.

Modified reports are unsigned by default. Supply `--signing-key-dir` to endorse the combined report. Verify the saved file with `lasa evidence verify --input refreshed.json --trusted-key public.json` using an independently trusted public key. A signed refresh authenticates the combined document. It does not establish the origin of previously imported evidence or authorize remediation. Ordinary signed full scans authenticate the remediation evidence subset.

## Exit codes

| Code | Meaning |
| --- | --- |
| `0` | Command completed; a scan can be partial unless `--strict` was requested |
| `1` | At least one unsuppressed finding met `--fail-on` |
| `2` | Fatal command, configuration, platform, input or output error |
| `3` | Strict-mode scan had incomplete collection; the report was still written |
| `4` | `--enforce-baseline` was set and the security baseline verdict was `FAIL` or `INCONCLUSIVE`; the report was still written |
| `130` | Interrupted scan/command where interruption is reported |

Fatal errors take precedence. When both strict incompleteness and a severity threshold apply, exit 3 takes precedence. Suppressed findings remain in the report but do not trigger `--fail-on`. A daemon normally exits 0 on graceful SIGTERM.

Shell example that preserves the scanner's status:

<!-- lasa:os -->
<!-- lasa:os:windows -->
**Windows**

```powershell
lasa scan --strict --fail-on high --format json --output host.report.json
switch ($LASTEXITCODE) {
  0 { 'scan completed within selected acceptance policy' }
  1 { 'review severity threshold findings' }
  3 { 'review incomplete coverage before interpreting findings' }
  default { Write-Error "command failed with status $LASTEXITCODE" }
}
```
<!-- lasa:os:macos -->
**macOS**

```sh
rc=0
lasa scan --strict --fail-on high --format json --output host.report.json || rc=$?
case "$rc" in
  0) echo 'scan completed within selected acceptance policy' ;;
  1) echo 'review severity threshold findings' ;;
  3) echo 'review incomplete coverage before interpreting findings' ;;
  *) echo "command failed with rc $rc" >&2; exit "$rc" ;;
esac
```
<!-- lasa:os:linux -->
**Linux**

```sh
status=0
lasa scan --strict --fail-on high --format json --output host.report.json || status=$?
case "$status" in
  0) echo 'scan completed within selected acceptance policy' ;;
  1) echo 'review severity threshold findings' ;;
  3) echo 'review incomplete coverage before interpreting findings' ;;
  *) echo "command failed with status $status" >&2; exit "$status" ;;
esac
```
<!-- lasa:endos -->

## `lasa doctor`

```sh
lasa doctor
lasa doctor --format json
lasa doctor --report host.report.json --format json
```

Checks platform prerequisites and optional visibility. On Linux this includes `openat2` availability (required; LASA has no path-following fallback), the scanner's own procfs/security/socket/mount access and optional BTF/tracepoint visibility. The informational `environment` check identifies WSL2, gVisor and containers and explains what they hide; on WSL2, for example, Windows processes and listeners are not visible. On macOS it checks `sysctl_visibility`, `tcc_boundary`, `sudoers_visibility`, `mdm_enrollment_profiles`, `codesign_offline_verifier`, `native_cgo_probes` (reporting whether IOKit, Security.framework, CoreFoundation, and `libsqlite3` probes are compiled in), and `offline_vuln_db` (pointing to `lasa db update --platform macos` when the local Apple advisory database is absent). On Windows it checks `token_visibility`, `os_version`, offline read-only Win32 DLL availability (`winverifytrust_offline_api`, `evtquery_api`, `netlocalgroup_api`, `wmi_com_api`), and `offline_vuln_db` (pointing to `lasa db update --platform windows` when the local MSRC advisory database is absent). Optional failures do not prevent the static prerequisite result from succeeding. Doctor does not prove that all other processes are accessible or that a BPF program can load; the selected sensor performs actual feature probing and attachment.

Pass `--report` to classify UNKNOWN and NOT_APPLICABLE controls from a saved scan. Categories include unsupported platform features, missing permissions, missing applications, missing integrations, expired evidence, collector defects, malformed evidence, insufficient visibility, and genuine non-applicability. These labels explain gaps. They never convert UNKNOWN into PASS.

## `lasa explain <finding-id> --report <path>`

```sh
lasa explain 5601ae00 --report host.report.json
lasa explain LASA-013 --report host.report.json --format json
lasa explain LASA-MACOS-STOR-004 --report host.report.json
```

On Linux and macOS, `explain` can also read a report from standard input:

<!-- lasa:platform linux macos -->
```sh
lasa scan --format json | lasa explain 5601ae00 --report -
```

Pass the full finding fingerprint, a unique prefix of at least six characters (the ID shown by `lasa report`), or a control or rule ID. When a rule ID matches more than one finding, the command returns `FINDING_AMBIGUOUS` with the candidate IDs; pass one of those instead. A control ID also works when the control passed or is unknown and so has no finding.

The explanation says what LASA found, how it decided, what the risk depends on and what is still unknown, then gives a read-only check, the change to consider, how to roll it back and how to verify it. Nothing is run or changed. JSON output for a finding uses `lasa.explanation/v1`. A control without a finding uses `lasa.control-explanation/v1`.

## `lasa diff <previous-report> <current-report>`

```sh
lasa diff before.json after.json
lasa diff before.json after.json --format terminal
lasa diff before.json after.json --fail-on-new high
```

`--format terminal` groups new, changed, resolved, continuing and unknown findings. The default JSON output includes every finding and gives reasons for unknown results in `unknown_reasons`. Reports must have matching host identities. `--fail-on-new SEVERITY` exits 1 if a new unsuppressed finding meets the threshold. See [comparing snapshots](results.md#comparing-snapshots) for the criteria LASA uses to mark a finding resolved.

## `lasa report --input <path> --format <format>`

```sh
lasa report --input host.report.json --interactive
lasa report --input host.report.json --verbose
lasa report --input host.report.json --min-severity high --limit 0
lasa report --input host.report.json --format html --output host.report.html
lasa report --input host.report.json --format sarif --output host.sarif
lasa report --input host.report.json --format cyclonedx --output host.sbom.json
```

Renders without contacting or inspecting the scanned host. Inputs are capped at 64 MiB. A scan whose JSON would exceed that limit omits file metadata entries that no finding depends on, records the omission as skipped filesystem coverage with a `RESOURCE_LIMIT` diagnostic and still writes the report. Inputs must be regular files, must use the supported report schema and must preserve valid evidence references. Unknown JSON fields are rejected for this schema version.

## `lasa rules list`

`--format terminal|json` lists builtin rule versions, categories, conditions and remediation. `--rules PATH` appends an explicit local pack for inspection. No rule pack is downloaded automatically and no shell/expression code is executed from rules.

`lasa rules validate PACK` checks a local pack without scanning, and `lasa rules predicates` lists the predicates conditions can use, with their subject, type and meaning. See [write custom rules](custom-rules.md).

## `lasa controls list`

```sh
lasa controls list
lasa controls list --domain kernel
lasa controls list --baseline server --format json
```

Lists LASA's implemented security controls with their domain, severity, mandatory baselines, expected secure state, remediation, and verification commands.

## `lasa controls summary`

```sh
lasa controls summary
lasa controls summary --format json
```

Shows declared, implemented, tested and applicable host control counts. Declared counts stay separated by Linux, Windows, macOS, network infrastructure, device-specific and cross-asset catalogs. Implemented counts controls with a registered evaluator. Tested counts controls covered by automated PASS and FAIL evaluation tests or registered device and cross-asset evaluation paths. Applicable host counts are catalog sizes for each operating system, not live scan results.

## `lasa db`

```sh
lasa db update
lasa db update --ecosystems Ubuntu,Debian,Alpine
lasa db update --platform windows --max-releases 6
lasa db update --platform macos
lasa db status
lasa db status --platform auto --format json
```

Manages LASA's local offline vulnerability advisory databases across Linux (OSV + optional `--vendor-feed`), Windows (Microsoft MSRC CVRF v3.0 / CSAF v2 via `--platform windows`), and macOS (Apple GDMF v2 PMV / structured JSON via `--platform macos`). Databases are written atomically with a `.sha256` integrity sidecar and rollback protection. Ordinary `lasa scan` invocations remain strictly offline and read only the local database.

## `lasa remediate`

```sh
lasa remediate --input host.report.json
lasa remediate --input host.report.json --format json
```

Computes a counterfactual, strictly read-only remediation impact plan from a saved report, ranking actions by mandatory baseline blockers and findings resolved without modifying the host.

## `lasa policy check`

```sh
lasa policy check --policy policy.yaml --input host.report.json
lasa policy check --policy policy.yaml --input host.report.json --format json
```

Evaluates a declarative, non-executing YAML policy (`lasa.policy/v1`) offline against a saved JSON report. Exits `4` when any policy rule fails or is inconclusive due to missing evidence.

## `lasa monitor fim`

<!-- lasa:os -->
<!-- lasa:os:windows -->
**Windows**

```powershell
lasa monitor fim --paths "$env:ProgramData\ssh" --duration 30s --output fim.json
```
<!-- lasa:os:macos -->
**macOS**

```sh
lasa monitor fim --paths /etc/ssh,/etc/sudoers.d --duration 30s --output fim.json
```
<!-- lasa:os:linux -->
**Linux**

```sh
lasa monitor fim --paths /etc/ssh,/etc/sudoers.d --duration 30s --output fim.json
```
<!-- lasa:endos -->

Opt-in bounded native file integrity monitor (`inotify` on Linux, `kqueue` `EVFILT_VNODE` on macOS, `ReadDirectoryChangesW` on Windows). Never runs during ordinary `lasa scan` invocations. Explicitly records `queue_overflow` and `gap_detected` when kernel event overflows or watch/event caps occur.

## `lasa daemon`

The scan flags for profile, timeout and resource scope apply. Additional flags:

| Flag | Default | Meaning |
| --- | --- | --- |
| `--state-dir` | `~/.local/state/lasa`, or `./lasa-state` if home lookup fails | Private state directory and exclusive daemon lock |
| `--interval` | `15m` | Delay after a completed snapshot, minimum 1s |
| `--retention` | `96` | Retained LASA snapshot count, 1–10,000 |
| `--rules` | none | Local additional rule pack, loaded at startup |
| `--suppressions` | none | Suppression policy, loaded at startup |

```sh
lasa daemon --state-dir ./private-state --interval 15m --retention 96
```

The daemon runs scans sequentially, persists one JSON report at a time and logs to stderr: one `snapshot` line per scan, one `finding new|changed|resolved severity=... rule=... id=... subject=...` line per change compared with the previous snapshot (restored from the state directory after a restart), a count of findings whose status is unknown, and each `retention removed` snapshot. It does not overlap scans or make remote API calls. Stop with SIGINT or SIGTERM. If a stop signal arrives during a scan, LASA logs that the in-progress snapshot was not retained and keeps the last completed snapshot as the restart baseline. Persistence, retention or fatal scan failures terminate the daemon with a diagnostic so a supervisor can alert and restart it.

## `lasa network`

```sh
lasa network discover
lasa network discover --format json --output network.json
lasa network devices
lasa network doctor
lasa network inventory --report host.report.json
lasa network posture --report host.report.json --import topology.json
lasa network posture --report host.report.json --class router --enrollment enrolled
lasa network posture --report host.report.json --interactive
```

`lasa network discover` reads local interface, neighbor, routing and existing socket metadata. It never sends discovery probes, never captures packets, and never enrolls a discovered device. Multicast, broadcast, loopback and incomplete neighbor entries are not inventoried as devices, and repeated observations of the same MAC are merged. Shareable exports redact addresses, MAC-derived identifiers and topology details unless `--include-topology` is supplied. JSON exports include the environment `scope`, `generated_at` and segmentation findings. Use `--format secureobs` when the destination expects the coordinated SecureObs fleet contract. Unsupported `--format` values return an error instead of falling back to terminal output.

Network inventory, devices, posture, topology, connections, impact and counterfactual commands accept `--class`, `--enrollment`, `--segment`, `--severity`, `--outcome`, `--evidence-status` and `--stale`. Filters apply to the assets, findings and posture totals together. Posture summaries include native host control totals from included reports and device control totals from authorized or imported evidence. `--interactive` opens the local network explorer, where `c`, `s`, `e` and `f` cycle class, severity, enrollment and stale filters.

## `lasa fleet`

<!-- lasa:os -->
<!-- lasa:os:windows -->
**Windows**

```powershell
lasa fleet init --scope org:prod
lasa keys export-public --dir "$HOME\.lasa\keys" --output host.pub.json
lasa fleet enroll --asset host:srv-01 --class linux_server --scope org:prod --identity-key host.pub.json
lasa scan --format json --output host.report.json --signing-key-dir "$HOME\.lasa\keys"
lasa fleet assess --asset host:srv-01 --report host.report.json --nonce unique-nonce
lasa fleet rotate --asset host:srv-01
lasa fleet run
lasa fleet doctor
lasa fleet sync --enable --output fleet.secureobs.json
```
<!-- lasa:os:macos -->
**macOS**

```sh
lasa fleet init --scope org:prod
lasa keys export-public --dir ~/.lasa/keys --output host.pub.json
lasa fleet enroll --asset host:mac-01 --class macos_workstation --scope org:prod --identity-key host.pub.json
lasa scan --format json --output host.report.json --signing-key-dir ~/.lasa/keys
lasa fleet assess --asset host:mac-01 --report host.report.json --nonce unique-nonce
lasa fleet rotate --asset host:mac-01
lasa fleet run
lasa fleet doctor
lasa fleet sync --enable --output fleet.secureobs.json
```
<!-- lasa:os:linux -->
**Linux**

```sh
lasa fleet init --scope org:prod
lasa keys export-public --dir ~/.lasa/keys --output host.pub.json
lasa fleet enroll --asset host:srv-01 --class linux_server --scope org:prod --identity-key host.pub.json
lasa scan --format json --output host.report.json --signing-key-dir ~/.lasa/keys
lasa fleet assess --asset host:srv-01 --report host.report.json --nonce unique-nonce
lasa fleet rotate --asset host:srv-01
lasa fleet run
lasa fleet doctor
lasa fleet sync --enable --output fleet.secureobs.json
```
<!-- lasa:endos -->

Enrollment tokens are read from an environment variable, never from the command line. Host enrollment also requires the host Ed25519 public key. A matching token alone is not treated as proof that a submitted report came from that host. Discovered neighbors are not enrolled automatically. `lasa fleet run --loop` repeats scheduling until canceled and is the entry point for the packaged systemd, launchd and Windows scheduled-task units. `lasa fleet sync` sends nothing unless you ask. `--enable` opts in, `--output` saves a redacted SecureObs network export, `--upload` sends it with the SecureObs CLI, and `--upload --auto` also sends it after every `lasa fleet run` cycle. A failed upload is retried and recorded. See [fleet operations](fleet-operations.md).

## `lasa update`

```sh
lasa update
lasa update --check
lasa update --check --format json
lasa update --dry-run
lasa update --yes
```

Checks for and installs LASA updates using the package manager that owns the running executable, or the cryptographically signed release manifest for verified standalone binaries.

| Flag | Default | Meaning |
| --- | --- | --- |
| `--check` | false | Check availability without modifying packages, repositories, services, or files |
| `--dry-run` | false | Show planned repository and upgrade commands without modifying the system |
| `--yes`, `-y` | false | Authorize updating LASA noninteractively (never authorizes unrelated OS upgrades) |
| `--refresh` | false | Refresh local package-manager metadata during `--check` (may require root) |
| `--format` | `terminal` | `terminal` or `json` |

Ownership detection queries native package databases (`dpkg-query`, `rpm`, `pacman`, `apk`), Homebrew Cellar paths, and validated standalone install records. LASA never overwrites a package-manager-owned binary directly and refuses ambiguous ownership.

- **Cached metadata**: Without `--refresh`, package-manager `--check` queries local package caches and reports `metadata_cached: true` so it never claims cached candidates are the latest upstream release.
- **Holds, pins, and locks**: Respects APT holds (`apt-mark hold`), DNF versionlocks, Zypper locks, Alpine `/etc/apk/world` pins, Homebrew pins, and active package-manager locks.
- **Arch Linux partial-upgrade safety**: When other system packages are pending updates, `lasa update` refuses an unsupported partial upgrade and instructs you to run `sudo pacman -Syu`.
- **Standalone verification**: Authenticates `https://lasa.secureobs.com/releases/stable.json` via detached OpenPGP signature (`stable.json.asc`) against the embedded pinned keyring, verifies archive and binary SHA-256 digests, stages on the same filesystem, replaces atomically, verifies `lasa version`, and restores the previous known-good binary if verification fails.
- **Offline scanning**: `lasa scan`, `lasa report`, `lasa explain`, `lasa reassess`, `lasa diff`, and `lasa daemon` make no network requests. The deliberate online operations are `lasa update`, `lasa db update`, `lasa fleet sync --upload` (and `--auto`), and reads from device providers you enroll for `lasa fleet run`. Opt-in cached update notices (`LASA_UPDATE_NOTICE=1`) read local cache only and never appear in JSON, SARIF, or redirected output.
- **Daemons**: Existing configuration, suppression policies, and saved reports are preserved. Restart any running `lasa daemon` after updating so it runs the new executable.
