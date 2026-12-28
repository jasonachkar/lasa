# Standard scan

[Documentation home](../../README.md) · [Deep scan](deep-scan.md) · [CLI reference](cli-reference.md)

The `standard` profile is LASA's default read-only host scan. It runs as an ordinary unprivileged user, makes no network requests, and inspects only the processes, sockets, kernel controls, and configured filesystem roots visible to your account. On Linux that means your current namespaces; on macOS, what privacy controls (TCC) allow; on Windows, what your token and the access control lists allow.

## Run a standard scan

```sh
lasa scan
```

On an interactive terminal, `lasa scan` shows live collector progress on `stderr` and renders a static dashboard on `stdout` with:

- Host, kernel, profile, duration, scan ID, and collection completeness badge.
- Process, socket, file, and finding overview cards.
- Severity distribution bar chart (active and suppressed counts, without fabricated host security scores).
- Prioritized findings table, conditional risk-path previews, collector coverage table, collection gaps, and top actionable recommendations.

For full evidence and diagnostics, or to browse findings interactively:

```sh
lasa scan --verbose --limit 0
lasa scan --interactive
```

For scripts, pipes, or CI logs without borders or ANSI escapes, pass `--plain` or redirect output:

```sh
lasa scan --plain
lasa scan --format json --output standard.report.json
```

## Default resource budgets

| Setting | Default | Flag to override |
| --- | --- | --- |
| Timeout | `30s` | `--timeout` |
| Workers | `4` | `--workers` |
| Max processes | `4096` | `--max-processes` |
| Max file descriptors per PID | `512` | `--max-fds` |
| Max filesystem metadata entries | `4096` | `--max-files` |
| Default metadata roots | 11 scoped paths | `--roots` |

## Example terminal output (synthetic fixture)

Captured from LASA against a deterministic synthetic fixture:

```text
╭──────────────────────────────────────────────────────────────────────────────────────────────╮
│ LASA · Security Surface Report                                                     ! PARTIAL │
│ ──────────────────────────────────────────────────────────────────────────────────────────── │
│ Host     Ubuntu 24.04.2 LTS (synthetic fixture)    Scope       4 processes · 2 sockets · 8   │
│          (linux/arm64) · kernel 6.8.0-fixture                  files                         │
│ Profile  standard profile · 2.48s                  Visibility  Generated presentation        │
│ Scan ID  4645931a                                              fixture from an isolated scan │
╰──────────────────────────────────────────────────────────────────────────────────────────────╯

╭──────────────────────────────────────────────────────────────────────────────────────────────╮
│ SEVERITY DISTRIBUTION                                      6 total · 5 active · 1 suppressed │
│ ──────────────────────────────────────────────────────────────────────────────────────────── │
│ CRITICAL  ████████████████████████████████████  2                                            │
│ HIGH      ██████████████████░░░░░░░░░░░░░░░░░░  1                                            │
│ MEDIUM    ██████████████████░░░░░░░░░░░░░░░░░░  1                                            │
│ LOW       ██████████████████░░░░░░░░░░░░░░░░░░  1                                            │
│ INFO      ██████████████████░░░░░░░░░░░░░░░░░░  1                                            │
╰──────────────────────────────────────────────────────────────────────────────────────────────╯
```

## When to escalate to deep scan

Because an ordinary user cannot read other users' `/proc/<pid>/fd` links or restricted root-owned directories such as `/etc/sudoers.d` and `/root/.ssh`, a standard scan often reports `PARTIAL` coverage with `PERMISSION_DENIED` diagnostics. Use [deep scan](deep-scan.md) when you have explicit authorization to run with effective UID 0.
