# Interactive explorer

[Documentation home](../../README.md) · [Attack-path visualization](attack-path-visualization.md) · [Evidence and explanations](evidence-and-explanations.md)

LASA includes a full-screen, keyboard-driven terminal explorer for triaging findings, inspecting recorded evidence, visualizing conditional attack paths, and reviewing collector coverage without leaving your terminal.

## Launch the explorer

Open directly after a live scan:

```sh
lasa scan --interactive
```

Or open a previously saved JSON report completely offline without rescanning or holding elevated privileges:

<!-- lasa:os -->
<!-- lasa:os:windows -->
**Windows**

From a terminal opened with **Run as administrator**:

```powershell
lasa scan --profile deep --format json --output deep.report.json
lasa report --input deep.report.json --interactive
```
<!-- lasa:os:macos -->
**macOS**

```sh
sudo lasa scan --profile deep --format json --output deep.report.json
lasa report --input deep.report.json --interactive
```
<!-- lasa:os:linux -->
**Linux**

```sh
sudo lasa scan --profile deep --format json --output deep.report.json
lasa report --input deep.report.json --interactive
```
<!-- lasa:endos -->

Separating elevated collection (`sudo lasa scan --format json`) from unprivileged review (`lasa report --interactive`) keeps the long-lived interactive UI running as an ordinary user.

## Keyboard navigation

The explorer requires no mouse and adapts to terminal resizes. At 100 columns or more, lists and details sit side by side. Narrower terminals show one at a time.

The seven views are Findings, Attack Path, Coverage, Diagnostics, Controls, Posture and Unknowns. Findings, Controls and Unknowns open the same explanation: what LASA found, how it decided, the risk and what is still unknown, and how to check, fix and verify it. Controls that passed or are unknown can be opened even though they have no finding.

| Key | Action |
| --- | --- |
| `↑` / `↓` or `j` / `k` | Move the selection or scroll the detail |
| `PgUp` / `PgDn` (`Ctrl+u` / `Ctrl+d`) | Scroll the detail faster |
| `Enter` | Open or close the selected finding or control |
| `v` `w` `r` `x` | In a detail, jump to evidence, decision, risk or fix |
| `a` / `b` | Open the attack path / go back |
| `n` / `p` | Select the next or previous step of a path |
| `Tab` / `Shift+Tab`, `1`–`7` | Switch views |
| `/` | Search findings, or controls on the Controls and Unknowns views |
| `f` | Cycle severity filter (`All`, `Critical`, `High+`, `Medium+`, `Low+`) |
| `s` | Cycle sort order (`Priority`, `Severity`, `Rule ID`) |
| `u` | Cycle suppression filter (`All`, `Active`, `Suppressed`) |
| `Esc` | Back to the list, clear search and filters, or close help |
| `?` | Show keyboard help |
| `q` or `Ctrl+C` | Exit and restore the terminal |

On an attack path, each step is marked observed, derived, conditional, blocked or unknown, in text as well as color. A path stops where the evidence stops.

## Network explorer

`lasa network posture --report host.report.json --interactive` lists discovered and imported assets. Press `Enter` to see the control results for an asset and `Enter` again for the explanation. Press `g` for every cross-asset result, including those that name no single asset. `Esc` goes back. Asset names follow the same redaction as network exports.

## Safety and automation boundaries

- `--interactive` requires an interactive TTY on both `stdin` and `stdout`, and refuses to run in CI pipes, with `--plain`, with `--output`, or with `--input -`.
- The explorer is strictly read-only and offline: it never rescans the host, makes network calls, or executes remediation commands automatically.
- Exit gates (`--fail-on` and `--strict` on `lasa scan --interactive`) still evaluate all unsuppressed findings after you exit the explorer.
