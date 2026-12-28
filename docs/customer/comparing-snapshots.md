# Comparing snapshots

[Documentation home](../../README.md) · [Understanding findings](results.md) · [Exporting reports](exporting-reports.md)

Use `lasa diff` to compare two JSON snapshots of the same Linux host after a hardening change, deployment, or routine scan interval.

## Run a snapshot comparison

```sh
lasa diff before.report.json after.report.json --format terminal
lasa diff before.report.json after.report.json --format json
lasa diff before.report.json after.report.json --fail-on-new high
```

`lasa diff` defaults to JSON (`--format json`) for automation and renders a structured summary strip and categorized tables with `--format terminal`.

## Diff classifications

| Bucket | Meaning |
| --- | --- |
| **New** | Present in the current scan and absent from the previous scan |
| **Changed** | Same fingerprint with a material change in priority, severity, confidence, exposure, or suppression state |
| **Resolved** | Absent from the current scan **and** proven resolved under the same profile by an explicit negative/not-applicable rule evaluation, or by a current catalog control result of `PASS` or `NOT_APPLICABLE`, with complete collector coverage |
| **Unknown** | Absent from the current scan, but resolution cannot be proven (for example profile changed, collector was partial, or subject disappeared); `unknown_reasons` states why |
| **Continuing** | Present in both scans without material changes |

## Conservative resolution guarantees

LASA refuses to treat a permission error or partial scan as a "fixed" security issue. Whenever a required collector was incomplete or the scan profile changed (for example comparing `container` against `deep`), missing findings appear under **Unknown** with an explicit coverage-gap explanation.
