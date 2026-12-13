# LASA Performance Baseline

Measured on **2026-12-13** (`features/linux-production-readiness`, Go 1.27.5 `linux/arm64` inside Docker container on Apple Silicon).

## Benchmark measurements (`go test -bench=. -benchmem`)

| Benchmark | Workload | Time / op | Bytes / op | Allocs / op |
| --- | --- | ---: | ---: | ---: |
| `BenchmarkAuthzCanWriteWithACLsAndAncestors` | Full DAC + POSIX ACL + mask + 3-level ancestor traversal | `885.5 ns/op` | `568 B/op` | `28 allocs/op` |
| `BenchmarkEvaluate252ControlsLargeHost` | 252 controls across 1,000 processes, 2,000 packages, 250 files, 100 sockets | `637.2 µs/op` | `1.26 MB/op` | `13,347 allocs/op` |
| `BenchmarkGraphBuildLargeHost` | 500 processes, 100 files, `internal/authz` edge derivation + bounded DFS (`maxDepth=4, maxPaths=64`) | `126.5 ms/op` | `103.0 MB/op` | `3,700,936 allocs/op` |

## End-to-end live Linux container scan

- Command: `./bin/lasa scan --profile container --format json --output /tmp/live-scan.json`
- Real wall-clock duration: **0.148 s** (`user 0.182s`, `sys 0.029s`)
- Report artifacts:
  - Full JSON snapshot (`0600`): `4.7 MB`
  - SecureObs host export (`lasa.secureobs-host/v1`): `589 KB`
  - Counterfactual remediation plan JSON: `18 KB`

## Practical scale budgets

- Process enumeration, directory depth/file counts, graph edges (`200,000` cap; `2,048` authz edge derivation cap), DFS step budget (`50,000`), FIM watches (`512` default) and events (`4,096` default), and report input (`64 MiB`) are explicitly bounded so large hosts degrade deterministically with explicit truncation/gap diagnostics rather than OOMing.
