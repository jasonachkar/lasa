# Runtime sensor

[Documentation home](../../README.md) · [Deep scan](deep-scan.md) · [Operations](operations.md)

The `sensor` profile runs the static metadata collectors together with a bounded, finite eBPF metadata event window. It is always opt-in and is never enabled automatically by `standard` or `deep`.

## Prerequisites

Run `lasa doctor` first to inspect kernel BTF and tracepoint visibility:

```sh
lasa doctor
```

Required host prerequisites for `--profile sensor`:

- Kernel BTF available at `/sys/kernel/btf/vmlinux`.
- Tracepoint format metadata readable under `/sys/kernel/tracing/events/`.
- Authorized `CAP_BPF` / `CAP_PERFMON` (or `CAP_SYS_ADMIN` on older kernels) and sufficient memlock/cgroup limits.

## Run a sensor scan

<!-- lasa:platform linux -->
```sh
sudo lasa scan --profile sensor --sensor-duration 5s
sudo lasa scan --profile sensor --sensor-duration 10s --format json --output sensor.report.json
```

`--sensor-duration` accepts durations between `1ms` and `10m` (default `3s`).

## Understanding sensor coverage and gaps

- A sensor window observes only metadata events during the configured finite window — it is not continuous 24/7 EDR monitoring.
- Even under `lasa daemon --profile sensor --interval 15m`, gaps exist between windows.
- Ring-buffer drops (`lost_runtime_events`), attachment failures, and namespace correlation limits are recorded explicitly in `coverage` and `diagnostics`. A failed eBPF attachment is never represented as successful runtime coverage.
