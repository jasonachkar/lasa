# Changelog

## Unreleased

- Linux settings for software that is not installed (such as Samba, Redis or MySQL) are reported as not applicable instead of unknown.
- Fixed: Windows RC2, RC4 and DES cipher settings, and several event channel settings, were read from registry keys Windows does not use. `EnableDCOM` is now read as text.
- Windows settings left unconfigured are judged against the documented default for UAC, Schannel protocols (by Windows build), Netlogon, NTLM, Defender and Windows LAPS. A setting made outside policy takes precedence over the default.
- Office policies are reported as not applicable when the application is not installed.
- Fixed: the Windows LAPS controls read a registry key Windows does not use, so configured LAPS policy was never seen.
- `LASA-LNX-KRN-0001` now checks that the process accounting service is enabled; the old `kernel.acct` value could not show it.
- Nine critical and high SSH, sudo, LDAP, Kerberos and DNF settings are now judged against the vendor's documented default when not configured; the report names the source. Kerberos `includedir` is now followed.
- Fixed false passes: a forbidden SSH or TLS algorithm inside a list, a CPU flaw reported as `Vulnerable: ...`, a disabled AppArmor or SELinux flag, and an exposed debugfs or tracefs now fail.
- Fixed: Windows event channels whose names contain `/` (such as Defender's Operational log) were looked up under the wrong registry key and read as disabled, and the Security, System and Application log sizes were not found.
- Fixed: live Linux scans could not read `/proc/mounts` or the user-namespace map (both are behind symlinks), leaving mount checks unknown. An audit rules directory with no rules is now reported as having none, not as unreadable.
- Windows scans read the effective audit, account and user-rights policy from the operating system instead of relying on Group Policy files.
- `lasa fleet sync --upload` sends the redacted fleet report through the SecureObs CLI, with retries; `--auto` repeats it after each `fleet run` cycle.

- A policy or preference that is not configured is now reported as `NOT_CONFIGURED` instead of missing evidence.

- `lasa db update --threat-intel` downloads CISA KEV and FIRST EPSS for offline prioritization. Scans still make no network requests.

- Windows reports record whether the scan ran elevated, so results from different privilege levels are not compared.
- On macOS releases with no Application Firewall settings file, the firewall controls report an unsupported platform feature, not an unreadable file. They remain UNKNOWN.
- Targeted reassessment now says how to proceed when the privilege level differs from the original report.
- Passive topology no longer treats loopback listeners, unresolved neighbors or Windows virtual switches as network exposure, and counterfactual filters apply only to the selected assets.
- Windows counts of hijacks, suspicious recovery commands and writable shares are unknown, not zero, when access to some entries was denied.
- Linux scans run without elevated privileges no longer pass controls whose configuration they could not read. Unreadable or oversized directories now leave those controls UNKNOWN; findings from readable files still fail.
- Linux effective configuration is unknown when a drop-in or included file cannot be read or the include limit is reached.
- `sshd_config.d`, `sudoers.d` and `nginx/conf.d` are applied only when the main file includes them, as the applications do. sudo `#includedir` directives are now followed.
- macOS count controls are unknown, not passing, when a directory listing was cut short or an entry could not be read. A count above zero is still reported.
- macOS now checks `/tmp` for SUID and SGID files. The reader previously refused the `/tmp` symlink, and the controls passed without looking.
- macOS inspects up to 4,096 entries in temporary, shared and container directories, and up to 1,024 local binaries.
- A missing MDM profile is not applicable only on a Mac that is not managed. On a managed Mac, or when enrollment cannot be determined, the control is unknown.
- `LASA-AUTH-019`, `LASA-AUTH-020`, `LASA-AUTH-024`, `LASA-LNX-CFG-0366` and `LASA-LNX-CFG-0377` fail when the observed value is 0. pwquality uses 0 to disable the matching character check, faillock uses `deny = 0` to disable lockout, and `fail_interval = 0` prevents failed attempts from counting toward lockout.
- `LASA-WIN-ACCT-031` and `LASA-WIN-V4-AUTH-0138` fail when `InactivityTimeoutSecs` is 0. Windows uses 0 to disable the machine inactivity lock.
- `LASA-WIN-AUTH-025` and `LASA-WIN-V4-POL-0712` fail when the computer account maximum password age is 0. Windows uses 0 to stop computer account password changes.
- `LASA-WIN-V4-REM-0241` and `LASA-WIN-V4-REM-0242` fail when the RDP idle or disconnected session limit is 0. Windows uses 0 to mean the session never expires.
- `LASA-MACOS-V4-MDM-0183` fails when screensaver `idleTime` is 0. macOS uses 0 to mean the screen saver never activates.
- `LASA-MACOS-SSH-026` and `LASA-LNX-SSH-0330` fail when LoginGraceTime is 0. OpenSSH uses 0 to mean there is no authentication time limit, so that value is outside the 1 to 60 second range.
- `LASA-LNX-SSH-0332` fails when ClientAliveInterval is 0. OpenSSH uses 0 to disable keepalive messages, so that value is outside the 1 to 300 second range.
- `lasa diff` resolves a disappeared package vulnerability finding when a later scan has a fresh, complete advisory match and complete package inventory that no longer reports that package, version and advisory. An aggregate package-control PASS alone still leaves the finding unknown.
- Linux maximum-value controls with a non-negative limit fail when the observed integer is negative. pwquality credit controls still accept values of -1 or lower.
- The security-exception registry no longer lists G304 suppressions for `internal/vuln/enrich.go`. KEV and EPSS sidecars are read through the bounded storage reader.
- `LASA-MACOS-STOR-013` fails when the display-sleep timer is 0. macOS uses 0 to mean the display never sleeps, so that value is outside the 1 to 15 minute range.
- Linux discovery reads bridge and tunnel attributes only for a validated interface name under `/sys`. Unsafe names are ignored.
- `lasa diff` resolves a disappeared catalog finding when the current control result is `PASS` or `NOT_APPLICABLE` and the collectors that supplied that control's evidence completed. Incomplete evidence, `UNKNOWN`, and `FAIL` stay unknown.
- Windows private state rejects reserved device names, including names with an extension such as `AUX.txt`.
- The daemon does not retain a snapshot from a scan interrupted by SIGINT or SIGTERM. Restart comparison continues from the last completed snapshot.
- Linux process collection records a descriptor that closed after listing, leaves that process `fd_complete=false`, and keeps process coverage complete when the process identity is re-verified. `LASA-CTR-001` is no longer forced UNKNOWN by that expected race.
- Passive discovery classifies local `vmnet` and `vmenet` interfaces as virtualization bridges inferred from interface names only.
- Security: private management destinations always require an explicit authorized CIDR. `AllowPrivate` no longer opens unrestricted private-network access.
- Linux SSH, sudo, hardening and logging configuration parsers, plus host and network report renderers, now have dedicated fuzz targets.
- Passive discovery now reads Windows IPv6 neighbor and routing tables through IP Helper APIs, and records local Linux bridge-member visibility without authorizing those peers.
- Windows discovery records local network-profile categories and VPN phonebook presence without collecting profile names, wireless identifiers or credentials.
- Linux applicability now requires proven presence evidence for optional software and PAM modules. Confirmed absence of SSH, sudo, Redis, Nginx, auditd, journald, SSSD, Kerberos, LDAP, chrony, Docker, containerd, cloud-init, a display manager, `pam_pwquality` or `pam_faillock` is not applicable. Missing presence evidence stays unknown. Docker and containerd sockets are detected through `/run` even when `/var/run` is a symlink.
- Network JSON exports always include `segmentation_findings`, using an empty array when no findings were produced.
- The installed-package smoke test prints the restarted daemon log when baseline restoration or finding resolution is missing.
- macOS sysctl collection treats a confirmed absent kernel OID as not applicable and keeps permission-denied sysctls unknown. `lasa controls summary` now reports declared, implemented, tested and applicable host counts separately.
- Security: HTTPS or SNMPv3 reachability no longer produces a PASS for encrypted-only management or disabled SNMPv1/v2c. Those controls stay unknown unless a collector inspects the relevant service or community configuration.
- macOS security sysctl collection reads 64-bit values such as `vm.global_user_wire_limit` instead of dropping them when they exceed a 32-bit integer.
- Network JSON exports include `scope`, `generated_at` and `segmentation_findings`. `--format secureobs` remains the field-allowlisted SecureObs contract.
- Authorized UniFi and vSphere collectors now read documented configuration endpoints. Wireless security and guest isolation are recorded only from returned UniFi fields. vSphere SSH, shell and NTP responses stay observations and do not claim firmware support. Collected evidence remains unverified until an independent receipt is checked.
- Authorized MikroTik, OPNsense, Proxmox and printer collectors now read documented configuration endpoints. Version or update-status responses no longer claim vendor firmware support. Collected evidence remains unverified until an independent receipt is checked.
- `lasa fleet sync --enable --output` writes a redacted SecureObs network export of enrolled assets and reports a missing credential. LASA still does not upload reports.
- macOS file-mode checks treat a confirmed absent optional path as not applicable. Permission failures remain unknown.
- Security: shareable network exports now redact discovery identifiers, interface address prefixes and multicast observations. Passive discovery skips non-device neighbor entries and merges repeated observations of the same MAC.
- Security: `golang.org/x/net` is updated to v0.65.0 so Darwin routing collection is outside the module advisories reported by dependency review and binary vulnerability scanning.
- Security: fleet host reports now require a bound Ed25519 identity and a matching signed snapshot manifest. A stored enrollment-token fingerprint alone no longer authenticates a report, and a report from another host ID is rejected.
- Security: SNMPv3 collection validates destination addresses before connecting, using the same loopback, link-local, metadata and authorized-CIDR rules as HTTPS management APIs.
- Security: Redis authentication is recorded as configured or absent, and saved reports are sanitized before persistence and re-export. If a v0.11.0 report from a Redis host was shared, rotate that Redis credential and upgrade.
- Fleet scheduling now queues health checks, retains previous verdicts when a device is unavailable, and can collect authorized device providers without treating API reachability as a verified PASS.
- `--format secureobs` for network commands now emits the coordinated `lasa.network.report/v1` contract used by SecureObs fleet ingestion.
- Security: macOS code-signing verification now requires a matching signer certificate, current validity, and code-signing usage. Apple publisher status requires a verified chain to an Apple root. Partial Windows Authenticode results stay incomplete instead of producing a signature PASS.
- Linux configuration checks fail closed when an Include target cannot be read, so configuration text alone cannot establish effective enforcement.
- `lasa doctor --report` classifies UNKNOWN controls by missing permission, expired evidence, insufficient visibility and related causes.
- `lasa network` commands can filter by class, enrollment, segment, severity, outcome, evidence status and freshness. Posture summaries include host and device control totals.
- `lasa network discover` passively inventories locally cached neighbors, routes and sockets. Discovered devices stay unverified and unauthorized until an administrator enrolls them.
- `lasa scan` and `lasa report` show compact, prioritized findings. Use `--verbose` for recorded evidence, `--min-severity` to filter the display and `--limit 0` to show every matching finding.
- Interactive commands adapt to the terminal width and color preferences. Interactive scans report collection and rule evaluation on stderr when they take longer than a moment.
- HTML reports add light and dark themes, expandable evidence, collector coverage, section navigation and print styles. Reports still open offline.
- The customer site adds a revised homepage, responsive reading layouts, keyboard-friendly controls and reduced-motion support.

## 0.2.2 — automated publishing (2026-11-25)

- APT metadata is signed in CI by a dedicated signing subkey; packages carry the APT keyring.

## 0.2.1 — bounded memory for large scans (2026-11-24)

- Reducing an oversized report no longer builds the full JSON document to measure it, and picks the reduced file scope from each file's measured size, cutting peak memory for very broad scans from about 625–825 MB to about 410 MB. Under the example unit's `MemoryMax=512M`, such a scan now completes instead of being OOM-killed (#30).
- LASA sets the Go soft memory limit to 80% of a cgroup v2 `memory.max` when `GOMEMLIMIT` is unset (#30).
- `lasa doctor` states what each failed check affects and prints a `hint:` line, replacing the generic evidence impact text (#31).

## 0.2.0 — readable findings and reliable coverage (2026-11-24)

- Terminal output leads with a findings table (short ID, severity, priority, finding, affected resource), followed by short per-finding blocks with the observed facts, rule-specific risk and impact, fix, and a suggested command for permission findings. Diagnostics are grouped into collection gaps and items not inspected by design; caveats common to every finding appear once. Adds `--color auto|always|never`.
- HTML reports show the affected resource, observed facts and evidence on each finding card, a severity summary and findings table, grouped diagnostics and collapsed full evidence. SARIF results name the affected resource and give file findings a `file://` location.
- Builtin rules carry rule-specific prerequisites, scenarios and impacts; custom rules accept optional `scenario` and `impact`. Fingerprints are unchanged.
- Sensitive files are classified by canonical location instead of name alone.
- Policy-excluded symlinks, absent configured roots and kernel controls the kernel does not provide no longer make coverage partial.
- `lasa diff` resolves findings verified by complete evidence collectors, regardless of unrelated gaps, and reports `unknown_reasons`.
- Oversized scans omit unneeded file metadata instead of failing, and record the omission.
- JSON never encodes empty collections as `null`.
- The daemon logs new, changed and resolved findings and retention removals, and restores its baseline after a restart.
- Command errors are one line with a specific hint and name the offending flag and its valid range.
- `lasa explain` accepts unique ID prefixes and rule IDs; `report`, `explain` and `diff` read `-` from standard input; `lasa diff` adds `--format terminal` and `--fail-on-new`.
- `lasa doctor` checks `openat2` and identifies WSL2, gVisor and container environments.
- `lasa rules validate` and `lasa rules predicates`, plus a custom rules guide.
- Packages install a `lasa(1)` manual page and bash, zsh and fish completions; packaged documentation links work offline.
- Scans run through sudo can write to the invoking user's private directory and assign the report to that user. Relative `--roots` resolve against the working directory.
- A test keeps customer documentation from describing commands or flags the binary does not provide.

## Unreleased — publishing and customer website

Automated semantic versions and immutable Linux releases, reproducible DEBs/archives for AMD64 and ARM64, signed APT metadata and checksum-pinned Linux Homebrew formula updates. A macOS-compatible bootstrap configures scoped deployment/signing keys, protected-environment secrets, repositories, GoDaddy DNS and GitHub Pages HTTPS.

Added a customer-only MkDocs Material website targeting `lasa.secureobs.com`, with local search, collection/privacy/access documentation, installation/updates, CLI guidance and versioned Mike deployments. Live publishing still requires the owner's GitHub and GoDaddy authorization; native macOS/Windows scanning remains unsupported.

## 0.1.0 — initial implementation

Local bounded Linux process/socket/identity/filesystem/kernel metadata collection, provenance graph, strict typed local rules, conditional correlation and transparent prioritization. Fifteen builtin definitions include explicit unknown behavior; confirmed external exposure has no fabricated static source.

CLI scan, doctor, explain, diff, saved-report rendering, completion and daemon. Private atomic snapshots, conservative drift, justified suppressions, count retention, JSON/terminal/HTML/SARIF exports and versioned SecureObs ingestion contract.

Optional compiled CO-RE eBPF metadata sensor with feature/attachment diagnostics and bounded event windows. Privileged VM event validation remains a release gate. Linux AMD64/ARM64 build, repeated-build comparison, SBOM, deployment examples and CI/attestation configuration.

Customer and maintainer documentation are separated. Existing MIT license is retained. See the [verification record](docs/maintainer/verification.md) for actual tested platforms, skipped checks and remaining production risks.
