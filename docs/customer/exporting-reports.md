# Exporting reports

[Documentation home](../../README.md) · [SecureObs and local exports](secureobs.md) · [CLI reference](cli-reference.md)

Every scan can be exported directly with `lasa scan --format ...` or re-rendered offline from a saved JSON snapshot with `lasa report --input ...` without rescanning the host.

## Supported report formats

| Format | Flag | Primary use |
| --- | --- | --- |
| **Terminal** | `--format terminal` | Interactive dashboard (`--verbose`, `--min-severity`, `--limit`, `--plain`, `--color`, `--interactive`) |
| **JSON** | `--format json` | Canonical versioned archive (`lasa.report/v1`) for `lasa report`, `lasa explain`, `lasa diff`, and SecureObs ingestion |
| **HTML** | `--format html` | Self-contained offline browser report with expandable evidence, coverage, and diagnostics |
| **SARIF 2.1.0** | `--format sarif` | Static analysis interchange for CI pipelines and security dashboards |

## Common export workflows

Capture one canonical JSON report and generate every presentation offline:

```sh
lasa scan --format json --output host.report.json
lasa report --input host.report.json --format html --output host.report.html
lasa report --input host.report.json --format sarif --output host.report.sarif
lasa report --input host.report.json --interactive
```

## File permissions and atomic writes

`--output` writes atomically with private file permissions (`0600`) inside an existing parent directory without following symbolic links. Presentation filters (`--min-severity`, `--limit`, `--verbose`, `--plain`) are terminal-only and never modify JSON, HTML, or SARIF exports.
