# Deep scan

[Documentation home](../../README.md) · [Standard scan](standard-scan.md) · [CLI reference](cli-reference.md)

The `deep` profile performs an explicitly authorized, elevated host metadata inspection with expanded process, file descriptor, and filesystem metadata budgets. It stays strictly read-only, never reads credential contents, never follows symbolic links, and never enables the eBPF runtime sensor automatically.

## What deep scanning means

Running `sudo lasa scan --profile deep` combines two capabilities:

1. **Elevated read visibility (effective UID 0)**: Allows the kernel to authorize reading other users' `/proc/<pid>/fd` socket ownership links, executable inodes, and restricted metadata directories such as `/etc/sudoers.d` and `/root/.ssh` where host policy permits.
2. **Expanded bounded defaults**: Increases timeout, worker parallelism, process/FD/file budgets, and scoped metadata roots to cover larger production hosts without premature truncation.

LASA never elevates privileges on its own. Running `--profile deep` without effective UID 0 fails immediately with `PERMISSION_DENIED`.

## When to use deep scan

- Auditing a full Linux host where you need complete socket-to-process attribution across system daemons.
- Inspecting root-owned privilege configuration paths (`/etc/sudoers.d`, `/etc/cron.d`, `/etc/pam.d`, `/etc/ld.so.conf.d`, systemd unit directories, and container runtime sockets).
- Establishing a complete host baseline before comparing snapshots with `lasa diff` or gating CI/fleet compliance with `--strict`.
- Troubleshooting `PERMISSION_DENIED` or `RESOURCE_LIMIT` gaps reported during a `standard` scan.

## Common commands

Run an elevated interactive deep scan:

<!-- lasa:os -->
<!-- lasa:os:windows -->
**Windows**

From a terminal opened with **Run as administrator**:

```powershell
lasa scan --profile deep
```
<!-- lasa:os:macos -->
**macOS**

```sh
sudo lasa scan --profile deep
```
<!-- lasa:os:linux -->
**Linux**

```sh
sudo lasa scan --profile deep
```
<!-- lasa:endos -->

Inspect every finding with full recorded evidence and diagnostics:

<!-- lasa:os -->
<!-- lasa:os:windows -->
**Windows**

From a terminal opened with **Run as administrator**:

```powershell
lasa scan --profile deep --verbose --limit 0
```
<!-- lasa:os:macos -->
**macOS**

```sh
sudo lasa scan --profile deep --verbose --limit 0
```
<!-- lasa:os:linux -->
**Linux**

```sh
sudo lasa scan --profile deep --verbose --limit 0
```
<!-- lasa:endos -->

Export a machine-readable JSON snapshot and generate an offline HTML report:

<!-- lasa:os -->
<!-- lasa:os:windows -->
**Windows**

From a terminal opened with **Run as administrator**:

```powershell
lasa scan --profile deep --format json --output deep.report.json
lasa report --input deep.report.json --format html --output deep.report.html
```
<!-- lasa:os:macos -->
**macOS**

```sh
sudo lasa scan --profile deep --format json --output deep.report.json
lasa report --input deep.report.json --format html --output deep.report.html
```
<!-- lasa:os:linux -->
**Linux**

```sh
sudo lasa scan --profile deep --format json --output deep.report.json
lasa report --input deep.report.json --format html --output deep.report.html
```
<!-- lasa:endos -->

Inspect a saved deep-scan snapshot interactively as an ordinary unprivileged user (separating privileged collection from interactive UI rendering):

```sh
lasa report --input deep.report.json --interactive
```

## Standard vs deep defaults

| Setting | `standard` | `deep` | Override flag |
| --- | --- | --- | --- |
| Required privilege | Ordinary user | Effective UID 0 | — |
| Timeout | `30s` | `2m` | `--timeout` |
| Workers | `4` | `8` | `--workers` |
| Max processes | `4096` | `16384` | `--max-processes` |
| Max FDs per process | `512` | `2048` | `--max-fds` |
| Max filesystem entries | `4096` | `16384` | `--max-files` |
| Scoped metadata roots | 11 paths | 24 paths | `--roots` |
| Runtime eBPF sensor | Disabled | Disabled | Use `--profile sensor` |

Explicit user flags always override profile defaults. For example, `sudo lasa scan --profile deep --timeout 45s --max-files 2000` keeps the deep process/FD budgets and roots while applying your custom timeout and file cap.

## Scoped filesystem metadata roots

In addition to the 11 standard roots (`/usr/bin`, `/usr/sbin`, `/usr/local/bin`, `/etc/systemd/system`, `/usr/lib/systemd/system`, `/etc/sudoers`, `/etc/sudoers.d`, `/etc/ssh`, `/root/.ssh`, `/run/docker.sock`, `/run/containerd/containerd.sock`), `deep` inspects 13 additional Linux privilege and service metadata roots (at most two directory levels deep, metadata only via `openat2` + `O_NOFOLLOW`):

- `/usr/local/sbin`
- `/run/systemd/system`, `/lib/systemd/system`, `/usr/local/lib/systemd/system`
- `/etc/cron.d`, `/etc/cron.daily`, `/etc/cron.hourly`, `/etc/cron.weekly`, `/etc/cron.monthly`
- `/etc/pam.d`, `/etc/ld.so.conf.d`
- `/run/crio/crio.sock`, `/run/podman/podman.sock`

Missing roots (such as `/run/crio/crio.sock` on a host without CRI-O) are recorded as `NOT_PRESENT` (`unsupported`), not as collection failures.

## Custom roots and timeouts

Replace the default root list when auditing a specific service or staging mount:

<!-- lasa:os -->
<!-- lasa:os:windows -->
**Windows**

From a terminal opened with **Run as administrator**:

```powershell
lasa scan --profile deep --roots "$env:ProgramData\ssh,$env:ProgramFiles" --timeout 60s
```
<!-- lasa:os:macos -->
**macOS**

```sh
sudo lasa scan --profile deep --roots /etc/ssh,/Library/LaunchDaemons,/usr/local/bin --timeout 60s
```
<!-- lasa:os:linux -->
**Linux**

```sh
sudo lasa scan --profile deep --roots /etc/sudoers.d,/etc/systemd/system,/opt/service/bin --timeout 60s
```
<!-- lasa:endos -->

`--roots` rejects `/` and any relative or non-normalized path to prevent accidental full-filesystem traversal.

## Collector coverage and performance considerations

On a reference Linux container rootfs benchmark (`TestStandardVsDeepActualCollection`):

- `standard`: `494 ms`, `3.44 MiB` JSON report, `584` filesystem entries checked.
- `deep`: `500 ms`, `3.61 MiB` JSON report, `617` filesystem entries checked.

On larger multi-tenant hosts with thousands of processes and open descriptors, expect proportionally higher memory and scan time within the configured `2m` timeout and `64 MiB` JSON export cap. Under a cgroup v2 memory limit (such as `MemoryMax=512M` in `deploy/systemd/lasa-deep.service`), LASA automatically sets Go's soft memory limit to 80% of the cgroup cap unless `GOMEMLIMIT` is set.

## Rootless containers and common permission failures

- **Rootless containers and user namespaces**: UID 0 inside a user namespace is not host root. Kernel controls in `/sys/kernel/security`, host PIDs, and host-owned files can still return `EACCES` or `EPERM` and appear as `PARTIAL` coverage.
- **Yama ptrace and LSM policies**: Strict `kernel.yama.ptrace_scope`, AppArmor, or SELinux policies can block `/proc/<pid>/fd` or `/proc/<pid>/exe` inspection even for UID 0.
- **Unmounted `securityfs`**: When `/sys/kernel/security` is not mounted (common in containers and WSL2), LSM and lockdown states remain `unknown`.

## Interpreting partial coverage

A deep scan can still finish with `PARTIAL` coverage if a short-lived process exits mid-read (`PROCESS_VANISHED`), a budget limit is reached (`RESOURCE_LIMIT`), or kernel policy restricts a control. Review the **Collector coverage** table and **Collection gaps** callout before treating zero findings as proof of absence. Add `--strict` when automation must exit with code `3` on incomplete collection.

## Example deep scan report (synthetic fixture)

Generated from LASA against a deterministic synthetic deep-scan fixture:

```text
╭──────────────────────────────────────────────────────────────────────────────────────────────╮
│ LASA · Security Surface Report                                                    ✓ COMPLETE │
│ ──────────────────────────────────────────────────────────────────────────────────────────── │
│ Host     Ubuntu 24.04.2 LTS (synthetic fixture)    Scope       4 processes · 2 sockets · 8   │
│          (linux/arm64) · kernel 6.8.0-fixture                  files                         │
│ Profile  deep profile · 2.48s                      Visibility  Elevated deep-profile scan    │
│ Scan ID  4645931a                                              (euid 0): expanded budgets    │
╰──────────────────────────────────────────────────────────────────────────────────────────────╯

COLLECTOR COVERAGE ──────────────────────────────────────────────────────────────── 5/5 complete
┌────────────┬────────────┬─────────┬──────┬──────┬────────────────────────────────────────────┐
│ COLLECTOR  │ STATUS     │ CHECKED │   OK │ GAPS │ SCOPE                                      │
├────────────┼────────────┼─────────┼──────┼──────┼────────────────────────────────────────────┤
│ filesystem │ ✓ COMPLETE │    1842 │ 1838 │    0 │ metadata only; configured roots, max depth │
│ identity   │ ✓ COMPLETE │       1 │    1 │    0 │ visible mount namespaces and user mappings │
│ kernel     │ ✓ COMPLETE │      12 │    8 │    0 │ allowlisted kernel controls                │
│ network    │ ✓ COMPLETE │       8 │    8 │    0 │ TCP/UDP v4/v6 and UNIX tables              │
│ process    │ ✓ COMPLETE │     214 │  214 │    0 │ bounded visible procfs PIDs                │
└────────────┴────────────┴─────────┴──────┴──────┴────────────────────────────────────────────┘
```

## Limitations of elevated static scanning

Deep scanning captures a point-in-time snapshot of local kernel and filesystem metadata. It does **not**:

- Monitor live process executions continuously (use [runtime sensor](runtime-sensor.md) for finite eBPF event windows).
- Read file contents, private keys, password hashes, environment variables, or process command-line arguments.
- Probe the network, test credentials, or verify upstream firewall and cloud security group rules.
- Automatically modify system files or apply remediation commands.
