# Custom scan configuration

[Documentation home](../../README.md) · [CLI reference](cli-reference.md) · [Custom rules](custom-rules.md)

Every scan profile provides safe, bounded defaults that you can tailor with explicit CLI flags without editing global config files.

## Precedence rules

1. LASA resolves profile defaults from `--profile` (`standard`, `deep`, `container`, or `sensor`).
2. Any explicit flag you pass on the command line overrides the profile default for that setting only.
3. All budgets remain bounded by hard validation limits (`--timeout` up to `24h`, `--workers` `1..32`, `--max-processes` up to `65536`, `--max-fds` up to `65536`, `--max-files` up to `100000`, `--roots` up to `128` paths).

## Scoping filesystem roots

<!-- lasa:os -->
<!-- lasa:os:windows -->
**Windows**

```powershell
lasa scan --roots "$env:ProgramData\ssh,$env:ProgramFiles"
```
<!-- lasa:os:macos -->
**macOS**

```sh
lasa scan --roots /etc/ssh,/usr/local/bin,/Library/LaunchDaemons
```
<!-- lasa:os:linux -->
**Linux**

```sh
lasa scan --roots /etc/sudoers.d,/etc/ssh,/usr/local/bin
```
<!-- lasa:endos -->

- `--roots` replaces the profile's default root list.
- Each root must be narrower than `/`. LASA never follows symbolic links (`O_NOFOLLOW`) and traverses at most two directory levels from each configured root.

## Applying custom rules and suppressions

Combine your own validated YAML rules and versioned JSON suppression policy:

```sh
lasa rules validate ./team-rules.yaml
lasa scan --rules ./team-rules.yaml --suppressions ./exceptions.json --fail-on high --strict
```

## Controlling display vs exit gates

Presentation flags (`--verbose`, `--min-severity`, `--limit`, `--plain`, `--color`, `--interactive`) affect only terminal output. They **never** alter saved JSON/SARIF/HTML reports, finding fingerprints, `--fail-on` thresholds, or `--strict` exit codes.
