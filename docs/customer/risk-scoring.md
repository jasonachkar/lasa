# Risk scoring

[Documentation home](../../README.md) · [Understanding findings](results.md) · [Evidence and explanations](evidence-and-explanations.md)

LASA assigns every finding a transparent, bounded **0–100 priority index** alongside three independent dimensions: **severity**, **confidence**, and **exposure**.

## What priority measures — and what it does not

- Priority orders findings within a scan so operators investigate high-impact, exposed, privileged subjects first.
- Every finding records `score_version` and named `factors` showing each positive contribution and its reason.
- LASA intentionally **does not** compute a single "host security score" or "percentage secure" grade, because partial collection coverage and unknown upstream controls make aggregate scores misleading.

## Example priority breakdown (synthetic fixture)

Generated from `lasa explain LASA-001` against a deterministic synthetic fixture:

```text
╭──────────────────────────────────────────────────────────────────────────────────────────────╮
│ PRIORITY CALCULATION                                            Transparent factor breakdown │
│ ──────────────────────────────────────────────────────────────────────────────────────────── │
│ Priority 96 / 100  ·  scoring lasa.priority/v1  ·  prioritization index (not exploit         │
│ probability)                                                                                 │
│                                                                                              │
│ rule.severity        ██████████████████░░░░░░░░░░░░░░░░░░  +50                               │
│ privilege.host_root  ██████████░░░░░░░░░░░░░░░░░░░░░░░░░░  +26                               │
│ network.potential    ████████░░░░░░░░░░░░░░░░░░░░░░░░░░░░  +20                               │
│                                                                                              │
│   rule.severity (+50): Critical severity rule                                                │
│   privilege.host_root (+26): Effective UID 0 in initial user namespace                       │
│   network.potential (+20): Wildcard non-loopback TCP listener observed                       │
╰──────────────────────────────────────────────────────────────────────────────────────────────╯
```

## Independent dimensions

- **Severity** (`critical`, `high`, `medium`, `low`, `informational`): rule-defined potential consequence.
- **Confidence** (`confirmed`, `high`, `medium`, `low`, `unknown`): strength of the supporting observations and inference.
- **Exposure** (`confirmed`, `potential`, `local`, `unknown`): observed network reachability state (`n/a` for file subjects).

Configuration presence of seccomp or LSM controls does not automatically deduct priority points because configuration presence alone does not prove mitigation effectiveness.
