# Product guide

[Documentation home](../../README.md)

## The problem LASA helps investigate

LASA connects local host metadata across **Linux**, **macOS**, and **Windows** so you can review findings in context. For example, a network-listening process with elevated privileges, a writable LocalSystem service binary, or a LaunchDaemon executing from a user-writable path deserves attention before an isolated informational warning.

Use a scan to review host or workload posture, evaluate against OS security baselines, and compare saved scans to verify hardening changes. For interpretation and coverage limits, see [understanding results](results.md).

## What happens during a scan

1. LASA determines its visible operating-system scope (Linux namespaces, macOS TCC/SIP context, or Windows token/ACL visibility) and records time and host identity metadata.
2. It runs strictly read-only, zero-subprocess native collectors for processes, sockets, effective permissions, persistence, OS hardening controls, and optional local offline CVE databases.
3. It builds an evidence-backed trust graph connecting subjects, permissions, and privilege boundaries.
4. It evaluates built-in controls (935 Linux, 1,058 Windows, or 762 macOS — 2,755 unique zero-overlap controls total) and reviewed local rules, preserving unknown and conflicting evidence without fabricating `PASS`.
5. It emits findings, supporting observations, conditional risk scenarios, coverage, and diagnostics.

There is no network reconnaissance or outbound discovery request. Local socket information is read from the kernel; LASA does not try connecting to each service. The optional sensor observes a finite event window and is requested explicitly through the sensor profile.

## Your first investigation

The same commands work in Windows PowerShell, macOS Terminal and a Linux shell. Each one reads only.

<!-- lasa:platform windows macos linux -->
```sh
lasa version
lasa doctor
lasa scan --format json --output host.json
lasa report --input host.json --interactive
lasa doctor --report host.json
```

You should see the version, then what this account can and cannot inspect. The scan writes `host.json`. The explorer opens on the findings; its Controls and Unknowns views explain every other result. The last command groups unknown results by the reason they are unknown. `--interactive` needs a terminal.

To follow one result, use its control ID. This example is for a macOS report that contains it:

<!-- lasa:platform macos -->
```sh
lasa explain LASA-MACOS-STOR-004 --report host.json
lasa reassess --from host.json --controls LASA-MACOS-STOR-004 --output refreshed.json
lasa diff host.json refreshed.json
```

`explain` shows the evidence, the decision, what is not established and how to check and change the setting. `reassess` collects that control again and keeps the other results with their original collection time. `diff` shows what changed; a result that is missing or could not be collected again does not count as fixed. If more than one finding shares a control ID, `explain` lists the finding IDs to choose from.

## Facts, deductions and scenarios

A fact might establish that a process owns a TCP listener or that a file has a particular permission mode. A deduction may associate a conventional management port with that process. A scenario explains a possible consequence **if** an attacker first obtains the necessary access or control.

Those are different kinds of statements. A wildcard listener is potentially reachable outside loopback, but its internet reachability is unknown. An SSH authorized-key file with permissive metadata might still be rejected by SSH. A container-looking cgroup name is a hint rather than proof of a container runtime boundary. LASA includes these qualifications in the relevant finding.

## Profiles

| Profile | Intended use | Privilege behavior |
| --- | --- | --- |
| `standard` | Safe baseline of what the current account can see | Ordinary user; no elevation |
| `deep` | Explicitly authorized higher-visibility host metadata inspection | Linux requires effective UID 0; on macOS use `sudo`, on Windows an Administrator terminal. Privacy controls and policy still apply |
| `container` | Linux only: an explicitly acknowledged container view | Does not add host access |
| `sensor` | Linux only: static snapshot plus a finite eBPF metadata event window | Requires separately authorized kernel prerequisites; failures remain visible |

Deep does not turn off security controls, connect to runtime sockets, read credentials or recursively crawl the whole filesystem. Root in a restricted container does not become host root merely by selecting a profile.

## Reading the outcome

Review the declared scope and collection diagnostics before interpreting findings. A scan may successfully write a useful report while some checks remain incomplete. Enable `--strict` when automation must distinguish this state through the process exit code.

For each finding, examine its observed evidence, prerequisites, confidence, uncertainty and recommended remediation. Verify impact and maintenance constraints before changing a production service. LASA does not execute remediation actions.

## Where the product fits

Reports are usable on their own, in a local operations process, or by a future SecureObs ingestion service. LASA does not require a backend, a graph database or an always-running agent to perform a one-shot scan. It does not monitor activity continuously unless an operator arranges repeated sensor windows; scheduled windows can have observation gaps.

See [data and privacy](data-and-privacy.md), [result interpretation](results.md) and [compatibility](compatibility.md) before deploying it fleet-wide.
