# Windows Security Assessment

[Documentation home](../../README.md) · [Install LASA](installation.md) · [Compatibility and limits](compatibility.md)

LASA provides a native, read-only, zero-subprocess security assessment engine for Windows AMD64 and ARM64. Ordinary scans read Win32 registry keys, Service Control Manager metadata, IP Helper socket tables, Event Log channels, NTFS security descriptors, and offline MSRC advisory databases without launching PowerShell, `cmd.exe`, or `wmic`.

## Install on Windows

Download and inspect the official installer script, then run it:

```powershell
Invoke-WebRequest -UseBasicParsing -Uri https://lasa.secureobs.com/install.ps1 -OutFile install-lasa.ps1
# Inspect install-lasa.ps1 before running
powershell -ExecutionPolicy Bypass -File .\install-lasa.ps1
```

See [Install LASA](installation.md) for checksum verification, archive installation, and WinGet manifest details.

## Run a Windows scan

```powershell
# Check host readiness and visibility
lasa doctor

# Run a read-only local scan
lasa scan

# Evaluate against a Windows baseline (workstation, server, enterprise, high-security)
lasa scan --baseline windows-workstation
```

Run from an elevated Administrator terminal when you want full read visibility into restricted registry keys, protected service security descriptors, and system directories. Standard (unprivileged) runs never attempt elevation and report unreadable controls as `UNKNOWN` rather than `PASS`.

## What LASA collects and evaluates on Windows

LASA includes 252 `LASA-WIN-*` controls across 20 security domains and seven read-only native collectors wired into every Windows scan:

| Collector | Domains covered | Native read-only sources |
| --- | --- | --- |
| `win-platform-boot` | OS lifecycle, Secure Boot, TPM, VBS/HVCI, Credential Guard, Secure Launch, LSA PPL boot, Kernel DMA, Fast Startup | HKLM version/DeviceGuard/SecureBoot/TPM registry keys |
| `win-auth-accounts` | UAC, LAPS, blank-password limits, NTLM/LM compatibility, WDigest, LSA RunAsPPL, Kerberos AES, LDAP signing/channel binding, CredSSP, anonymous access | HKLM `Control\Lsa`, `Policies\System`, `WDigest`, `LDAP`, `CredSSP` |
| `win-defender-exec-audit` | WinDefend service, Real-Time/Behavior/Cloud/Tamper/IOAV/PUA/Network Protection, CFA, 7 ASR rules, broad exclusions, signature freshness, SmartScreen, DLL search, WDAC/KMCI, AppLocker, audit & PowerShell logging, Event Log sizes | HKLM Defender/CI/SrpV2/PowerShell policy keys, SCM, Event Log channels |
| `win-network-remote-tls` | Windows Firewall profiles & defaults, LLMNR, exposed non-loopback SMB/RDP/WinRM/DB sockets, SMBv1/signing/encryption/null sessions, Schannel SSL/TLS/ciphers/MD5/DH, RDP & WinRM hardening | HKLM FirewallPolicy/LanmanServer/SCHANNEL/Terminal Services/WinRM, IP Helper |
| `win-writable-resources` | Unquoted service paths, writable service binaries & parent dirs, weak service DACLs, writable `PATH` & system directories, weak Services/LSA/autorun registry ACLs, SYSTEM scheduled tasks & task XML ACLs | SCM, NTFS/Registry binary security descriptors, Task Scheduler XML |
| `win-hardening-storage-services` | Print Spooler, RemoteRegistry, legacy & discovery services, `AppInit_DLLs`, Winlogon `Shell`/`Userinit`, IFEO & `SilentProcessExit`, pagefile/8dot3/MOTW, AutoRun/AutoPlay, `AlwaysInstallElevated`, WSH, pending reboot, privacy/telemetry, WSL v1/v2 inventory | SCM, HKLM hardening & policy keys, `HKCU\...\Lxss` |
| `win-vulnerability` | OS build/UBR & installed KB matching against offline MSRC CSAF v2 or MSRC CVRF v3.0 JSON databases (`LASA-WIN-PKG-002`, `LASA-WIN-PKG-003`) | OS build/UBR, hotfix registry inventory, local Windows advisory DB |

## Explicit scope and current limits

- **No false assurance**: Missing, unreadable, or access-denied evidence always produces `UNKNOWN`, never `PASS`.
- **Uncollected catalog domains**: Controls requiring domain-controller/ADCS inspection, IIS/SQL workload adapters, or NetUserModals/LSA user-rights enumeration evaluate as `UNKNOWN` until dedicated collectors are added.
- **Offline vulnerability database**: LASA parses both MSRC CSAF v2 and MSRC CVRF v3.0 JSON locally, but does not bundle pre-populated MSRC advisories in the binary. An empty or stale database reports `UNKNOWN`.
- **Read-only scanning**: Ordinary Windows scans never modify registry keys, services, firewall rules, or ACLs, and never read `SAM`, `SECURITY`, or `LSA\Secrets` hives.
- **No `--offline-root` on Windows**: Offline root-directory scanning currently applies to Linux hosts only.
