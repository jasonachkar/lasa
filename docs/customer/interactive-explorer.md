# Interactive explorer

[Documentation home](../../README.md) · [Attack-path visualization](attack-path-visualization.md) · [Evidence and explanations](evidence-and-explanations.md)

LASA includes a full-screen, keyboard-driven terminal explorer for triaging findings, inspecting recorded evidence, visualizing conditional attack paths, and reviewing collector coverage without leaving your terminal.

## Launch the explorer

Open directly after a live scan:

```sh
lasa scan --interactive
```

Or open a previously saved JSON report completely offline without rescanning or holding elevated privileges:

```sh
sudo lasa scan --profile deep --format json --output deep.report.json
lasa report --input deep.report.json --interactive
```

Separating elevated collection (`sudo lasa scan --format json`) from unprivileged review (`lasa report --interactive`) keeps the long-lived interactive UI running as an ordinary user.

## Keyboard navigation

The explorer requires no mouse and adapts automatically to terminal resizes (split-pane at 100+ columns; drill-down view on narrow terminals).

| Key | Action |
| --- | --- |
| `↑` / `↓` or `j` / `k` | Move finding selection or scroll detail view |
| `PgUp` / `PgDn` (`Ctrl+u` / `Ctrl+d`) | Scroll detail, attack-path, or diagnostics panes faster |
| `Enter` | Toggle detail focus / expand finding on narrow terminals |
| `Esc` | Return from detail view, clear active search/filters, or close help |
| `Tab` / `Shift+Tab` | Switch between Findings, Attack Path, Coverage, and Diagnostics tabs |
| `1`, `2`, `3`, `4` | Jump directly to a tab |
| `/` | Live incremental search across titles, rule IDs, fingerprints, resources, and evidence |
| `f` | Cycle severity filter (`All`, `Critical`, `High+`, `Medium+`, `Low+`) |
| `s` | Cycle sort order (`Priority`, `Severity`, `Rule ID`) |
| `u` | Cycle suppression filter (`All`, `Active`, `Suppressed`) |
| `?` | Toggle keyboard shortcuts help overlay |
| `q` or `Ctrl+C` | Exit cleanly and restore terminal screen state |

## Safety and automation boundaries

- `--interactive` requires an interactive TTY on both `stdin` and `stdout`, and refuses to run in CI pipes, with `--plain`, with `--output`, or with `--input -`.
- The explorer is strictly read-only and offline: it never rescans the host, makes network calls, or executes remediation commands automatically.
- Exit gates (`--fail-on` and `--strict` on `lasa scan --interactive`) still evaluate all unsuppressed findings after you exit the explorer.
