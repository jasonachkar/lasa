# Attack-path visualization

[Documentation home](../../README.md) · [Interactive explorer](interactive-explorer.md) · [Understanding findings](results.md)

LASA renders evidence-backed conditional attack-path diagrams from the saved `domain.Graph` and `domain.AttackPath` structures in `lasa explain`, `lasa scan --verbose`, and the **Attack Path** tab of the interactive explorer.

## How to view an attack-path diagram

```sh
lasa explain LASA-001 --report host.report.json
lasa report --input host.report.json --interactive
```

## Reading the visual legend

Every diagram explicitly separates verified host observations from deductions, prerequisites, conditional risk steps, unknowns, and potential consequences:

| Symbol (Unicode / ASCII) | Meaning |
| --- | --- |
| `●` / `*` **Observed** (`──▶` / `-->`) | Directly observed host fact or graph relationship backed by collected evidence |
| `◆` / `+` **Deduced** (`━━▶` / `==>`) | Evidence-supported graph deduction derived from observed facts |
| `◇` / `?` **Requires** | Entry condition or prerequisite required before the scenario applies |
| `▲` / `^` **Conditional** (`┄┄▶` / `..>`) | Conditional risk relationship — exploitation or compromise is not proven |
| `○` / `o` **Unknown** | Missing, inaccessible, or unverified context (for example upstream firewalls) |
| `■` / `!` **Potential impact** | Possible consequence if the prerequisites and conditional step are met |

## Example attack-path diagram (synthetic fixture)

Generated from `lasa explain LASA-001` against a deterministic synthetic fixture:

```text
╭──────────────────────────────────────────────────────────────────────────────────────────────╮
│ CONDITIONAL ATTACK PATH                            Evidence-backed · exploitation not proven │
│ ──────────────────────────────────────────────────────────────────────────────────────────── │
│ ● OBSERVED SUBJECT  [process] /usr/local/bin/edge-proxy                                      │
│   ├─ ● EXECUTES ──▶ [file] [unlabeled 05b82eb9]                                              │
│   ├─ ◆ HAS_CAPABILITY ━━▶ [capability] CAP_NET_ADMIN in initial user namespace               │
│   │  └─ ◆ SCOPES_PROCESS ━━▶ [process] /usr/local/bin/edge-proxy (cycle)                     │
│   ├─ ● LISTENS_ON ──▶ [socket] tcp 0.0.0.0:9090                                              │
│   ├─ ● LISTENS_ON ──▶ [socket] tcp 0.0.0.0:8443                                              │
│   └─ ◆ <- SCOPES_PROCESS ━━▶ [capability] CAP_NET_ADMIN in initial user namespace            │
│   ◆ DEDUCED     network.potential = true                                                     │
│   ◇ REQUIRES    Network path to 0.0.0.0:8443 or 0.0.0.0:9090                                 │
│   ◇ REQUIRES    Application flaw or credential compromise in edge-proxy                      │
│   ▲ CONDITIONAL ┄┄▶ If an attacker gains code execution in edge-proxy, CAP_NET_ADMIN and     │
│                     euid 0 could alter host network state.                                   │
│   ■ IMPACT      Host network stack tampering or privilege escalation within visible          │
│                 namespaces.                                                                  │
│   ○ UNKNOWN     network.confirmed is unknown (graph correlation)                             │
│   ○ UNKNOWN     Upstream firewall, NAT, and cloud security groups are unknown.               │
│                                                                                              │
│ Legend: ● Observed  ·  ◆ Deduced  ·  ◇ Requires  ·  ▲ Conditional  ·  ○ Unknown  ·  ■ Impact │
╰──────────────────────────────────────────────────────────────────────────────────────────────╯
```

## Graph safety and bounded previews

- Finding diagrams show only the bounded finding-specific subgraph (capped at 12 relationships and 16 nodes) rather than dumping the entire host graph.
- Cycles are detected and labeled `(cycle)`; missing node labels appear as `[unlabeled <short-id>]`; disconnected graphs still display direct observations and conditional steps.
- Narrow terminals and `--plain` automatically render readable indented equivalents with the same legend and distinctions.
- LASA never implies that privilege escalation or internet reachability has been confirmed.
