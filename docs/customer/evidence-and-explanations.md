# Evidence and explanations

[Documentation home](../../README.md) · [Attack-path visualization](attack-path-visualization.md) · [Risk scoring](risk-scoring.md)

Use `lasa explain` (or `lasa scan --verbose`) to inspect every saved observation, evaluation result, scoring factor, conditional attack path, and relevant collector status behind a finding.

## Run `lasa explain`

Reference a finding by its full fingerprint, any unique prefix of at least 6 characters (shown in the `ID` column of `lasa scan` / `lasa report`), or its rule ID when the report contains a single finding for that rule:

```sh
lasa explain ea846d6c --report host.report.json
lasa explain LASA-001 --report host.report.json
lasa explain LASA-001 --report host.report.json --format json
```

## What every explanation answers

1. **What was detected & affected resource**: Rule ID, version, affected process/file/socket, observed summary, and description.
2. **Supporting evidence**: Tabulated observations (`STATE`, `KIND`, `KEY`, `VALUE`, `SOURCE`) distinguishing directly observed facts from graph deductions and unknowns.
3. **Why it matters & exploitable conditions**: Entry conditions / prerequisites and conditional risk scenario.
4. **Conditional attack path**: Evidence-backed visual diagram with legend.
5. **Potential impact & what remains unknown**: Possible consequence alongside explicit caveats and unknown observations.
6. **Priority calculation**: Named scoring factors and horizontal bar breakdown.
7. **Investigation, remediation & verification**: Practical inspection steps, remediation guidance, safe reviewable command when applicable (never auto-executed), and how to verify resolution with `lasa diff`.
8. **Relevant collector coverage**: Completeness and gap counters for the collectors that supplied the finding's evidence.

When evidence or prerequisites are absent from a saved report, LASA reports them explicitly as unavailable or unknown rather than inventing explanations.
