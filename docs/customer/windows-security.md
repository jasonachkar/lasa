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

WinGet package `jasonachkar.LASA` has also been submitted to `microsoft/winget-pkgs` (PR #512716); once accepted by Microsoft, install and upgrade natively with `winget install jasonachkar.LASA`.

See [Install LASA](installation.md) for checksum verification, archive installation, and WinGet details.

## Run a Windows scan

```powershell
# Optional: sync Microsoft MSRC CVRF v3.0 advisories for offline CVE matching
lasa db update --platform windows

# Check host readiness and visibility
lasa doctor

# Run a read-only local scan
lasa scan

# Evaluate against a Windows baseline (workstation, server, enterprise, high-security)
lasa scan --baseline windows-workstation
```

Run from an elevated Administrator terminal when you want full read visibility into restricted registry keys, protected service security descriptors, and system directories. Standard (unprivileged) runs never attempt elevation and report unreadable controls as `UNKNOWN` rather than `PASS`.

## What LASA collects and evaluates on Windows

LASA includes 1,058 `LASA-WIN-*` controls (380 v1–v3 + 678 zero-overlap v4 controls) and twelve read-only native collectors wired into every Windows scan (including offline `WinVerifyTrust`/`CryptCATAdmin`, bounded count-only `EvtQuery`, `NetLocalGroupGetMembers`/`LookupAccount`, and read-only COM/WMI bindings):

| Collector | Domains covered | Native read-only sources |
| --- | --- | --- |
| `win-platform-boot` | OS lifecycle, Secure Boot, TPM, VBS/HVCI, Credential Guard, Secure Launch, LSA PPL boot, Kernel DMA, Fast Startup | HKLM version/DeviceGuard/SecureBoot/TPM registry keys |
| `win-auth-accounts` | UAC, LAPS, blank-password limits, NTLM/LM compatibility, WDigest, LSA RunAsPPL, Kerberos AES, LDAP signing/channel binding, CredSSP, anonymous access | HKLM `Control\Lsa`, `Policies\System`, `WDigest`, `LDAP`, `CredSSP` |
| `win-defender-exec-audit` | WinDefend service, Real-Time/Behavior/Cloud/Tamper/IOAV/PUA/Network Protection, CFA, 7 ASR rules, broad exclusions, signature freshness, SmartScreen, DLL search, WDAC/KMCI, AppLocker, audit & PowerShell logging, Event Log sizes | HKLM Defender/CI/SrpV2/PowerShell policy keys, SCM, Event Log channels |
| `win-network-remote-tls` | Windows Firewall profiles & defaults, LLMNR, exposed non-loopback SMB/RDP/WinRM/DB sockets, SMBv1/signing/encryption/null sessions, Schannel SSL/TLS/ciphers/MD5/DH, RDP & WinRM hardening | HKLM FirewallPolicy/LanmanServer/SCHANNEL/Terminal Services/WinRM, IP Helper |
| `win-persistence-integrity-ssh` | Run/RunOnce autoruns, Winlogon Notify/GPExtensions, LSA packages, HKCU COM overrides, Print Monitors & Netsh helpers, `hosts` file, WinINET proxy settings, `AppCertDlls`/`KnownDLLs`, WinRM HTTP & OpenSSH Server (`sshd_config` + key ACLs) | HKLM/HKCU persistence & proxy keys, SCM, bounded file reads, NTFS SDs |
| `win-writable-resources` | Unquoted service paths, writable service binaries & parent dirs, weak service DACLs, writable `PATH` & system directories, weak Services/LSA/autorun registry ACLs, SYSTEM scheduled tasks & task XML ACLs, plus concrete per-resource trust-graph nodes/edges | SCM, NTFS/Registry binary security descriptors, Task Scheduler XML |
| `win-hardening-storage-services` | Print Spooler, RemoteRegistry, legacy & discovery services, `AppInit_DLLs`, Winlogon `Shell`/`Userinit`, IFEO & `SilentProcessExit`, pagefile/8dot3/MOTW, AutoRun/AutoPlay, `AlwaysInstallElevated`, WSH, pending reboot, privacy/telemetry, WSL v1/v2 inventory | SCM, HKLM hardening & policy keys, `HKCU\...\Lxss` |
| `win-workstation-policy-storage` | Edge/Chrome/Firefox & Microsoft Office/Outlook policies, NTFS symlink evaluation, `C:\` & temp drop-zone ACLs, Exploit Protection & Driver Signature Enforcement, BitLocker recovery policy, removable storage, Kernel DMA, hibernation/EFS, LocalMachine Root CA & `MachineKeys` ACLs, domain GPO/MDM/Wi-Fi Sense, OS servicing & EOL .NET/Python/Java/OpenSSL, Store/Winget & HTA policies | HKLM/HKCU policy keys, CryptoAPI certificate blobs, NTFS SDs, Uninstall inventory |
| `win-workloads-virt-accounts` | Broad inbound firewall allow rules, SMB share ACLs, LocalSystem non-standard paths & failure recovery commands, GPO `audit.csv` subcategories, GPO `GptTmpl.inf` account/lockout/user-rights policies, Active Directory DC & ADCS ESC indicators, IIS, SQL Server, DNS, DHCP, Docker, Hyper-V, Windows Sandbox, WSL policy, and Container Host isolation | HKLM firewall/share/workload keys, SCM, IP Helper, bounded GPO/config reads |
| `win-vulnerability` | OS build/UBR & installed KB matching against offline MSRC CSAF v2 or MSRC CVRF v3.0 JSON databases (`LASA-WIN-PKG-002`, `LASA-WIN-PKG-003`) | OS build/UBR, hotfix registry inventory, local Windows advisory DB |

LASA's Windows trust graph models both host-level privilege/integrity boundaries and concrete per-resource nodes and edges naming each vulnerable service, execution directory, scheduled task, and sensitive registry key backed by observed evidence.

## Explicit scope and current limits

- **No false assurance**: Missing, unreadable, or access-denied evidence always produces `UNKNOWN`, never `PASS`.
- **Unbound Win32 APIs stay `UNKNOWN`**: Checks whose authoritative runtime verification requires native Win32 API bindings not yet exposed (`WinVerifyTrust` Authenticode/catalog checks, `EvtQuery` Event ID 1102/104 history, `NetLocalGroupGetMembers`/`LookupAccountSid` local Administrators & orphaned SID resolution, live BitLocker FVE volume status, and `IWbemServices` CIM WMI permanent event subscriptions) explicitly report `UNKNOWN` rather than fabricating zero counts.
- **Offline vulnerability database**: Run `lasa db update --platform windows` to populate the local MSRC CVRF v3.0 database with SHA-256 integrity verification. Ordinary `lasa scan` invocations remain strictly offline; a missing or stale database reports `UNKNOWN`.
- **Read-only scanning**: Ordinary Windows scans never modify registry keys, services, firewall rules, or ACLs, and never read `SAM`, `SECURITY`, or `LSA\Secrets` hives.
- **No `--offline-root` on Windows**: Offline root-directory scanning currently applies to Linux hosts only.
