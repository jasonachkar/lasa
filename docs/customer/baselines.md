# Security Baselines & Custom Policies

LASA separates **collection profiles** (`--profile standard`, `deep`, `container`, `sensor`) from **security baselines** (`--baseline`). The collection profile controls how much local evidence LASA gathers; the baseline determines which controls are mandatory when computing the security verdict.

## Built-in baselines

| Baseline | Target environment | Typical use |
| --- | --- | --- |
| `auto` (default) | Auto-detected from platform evidence | Selects `wsl` under WSL1/WSL2, `container` inside containers, and `general` on native Linux hosts or VMs. |
| `general` | General-purpose Linux hosts | Core kernel, network, account, SSH, sudo, filesystem, package trust, MAC, and logging hygiene. |
| `workstation` | Linux laptops and desktops | General controls plus local workstation protections such as disk encryption evidence. |
| `server` | Production Linux servers | Stricter SSH, PAM quality/lockout, firewall default-deny, `/tmp` and `/dev/shm` mount isolation, `auditd`, persistent `journald`, and time sync. |
| `hardened` | High-assurance hardened hosts | Full server baseline plus kernel lockdown, module signature enforcement, `kexec` lock, `noexec` mounts, AppArmor complain elimination, immutable `auditd`, Secure Boot, and AIDE/IMA. |
| `container` | Linux container workloads | Tailored to container boundaries (capabilities, seccomp, non-root UID, mounted runtime sockets, package trust, file integrity) without flagging host-only boot or kernel controls. |
| `wsl` | Windows Subsystem for Linux (WSL1/WSL2) | Linux guest hardening plus WSL-specific controls for Windows interop, PATH inheritance, and DrvFs metadata permissions. |
| `windows-workstation`, `windows-developer`, `windows-enterprise`, `windows-high-security` | Native Windows desktops & managed endpoints | Secure Boot, Defender/ASR, Firewall, UAC, LSA/WDigest, BitLocker, and enterprise hardening policies. |
| `windows-server`, `windows-server-core`, `windows-domain-controller`, `windows-cloud-server`, `windows-vm`, `windows-container-host` | Native Windows servers, DCs, and container hosts | Server SMB/TLS/RDP/WinRM hardening, SCM service ACLs, AD DC/ADCS controls, and Hyper-V container isolation. |
| `macos-personal`, `macos-developer`, `macos-enterprise`, `macos-high-security`, `macos-build-agent`, `macos-vm`, `macos-apple-silicon` | Native macOS Apple Silicon hosts | SIP/Secure Boot, Gatekeeper/XProtect, FileVault, Application Firewall, launchd/app entitlements, and managed endpoint posture. |

LASA baselines are original, evidence-backed security policies inspired by official Linux kernel, OpenSSH, systemd, distribution, Microsoft Windows/WSL, and Apple macOS security guidance. LASA does not claim CIS Benchmark certification.

## Selecting a baseline

<!-- lasa:os -->
<!-- lasa:os:windows -->
**Windows**

From a terminal opened with **Run as administrator**:

```powershell
# Auto-detect the environment baseline
lasa scan --profile deep

# Evaluate against the server baseline and enforce a passing verdict (exit 4 on FAIL/INCONCLUSIVE)
lasa scan --profile deep --baseline windows-server --enforce-baseline

# Evaluate against the hardened baseline
lasa scan --profile deep --baseline hardened
```
<!-- lasa:os:macos -->
**macOS**

```bash
# Auto-detect the environment baseline
sudo lasa scan --profile deep

# Evaluate against the server baseline and enforce a passing verdict (exit 4 on FAIL/INCONCLUSIVE)
sudo lasa scan --profile deep --baseline macos-enterprise --enforce-baseline

# Evaluate against the hardened baseline
sudo lasa scan --profile deep --baseline hardened
```
<!-- lasa:os:linux -->
**Linux**

```bash
# Auto-detect the environment baseline
sudo lasa scan --profile deep

# Evaluate against the server baseline and enforce a passing verdict (exit 4 on FAIL/INCONCLUSIVE)
sudo lasa scan --profile deep --baseline server --enforce-baseline

# Evaluate against the hardened baseline
sudo lasa scan --profile deep --baseline hardened
```
<!-- lasa:endos -->

To inspect which controls are mandatory under any baseline:

```bash
lasa controls list --baseline server
```

## Custom organizational policy (`--baseline-file`)

Organizations can extend any built-in baseline with a versioned YAML policy file (`lasa.baseline/v1`):

```yaml
apiVersion: lasa.baseline/v1
name: acme-production-server
extends: server
require:
  - LASA-KRN-014
optional:
  - LASA-PKG-005
exclude:
  - id: LASA-MNT-003
    reason: "Shared memory workload requires executable segments on ML inference nodes"
```

Run a scan with the custom policy:

<!-- lasa:os -->
<!-- lasa:os:windows -->
**Windows**

From a terminal opened with **Run as administrator**:

```powershell
lasa scan --profile deep --baseline-file acme-server.yaml --enforce-baseline
```
<!-- lasa:os:macos -->
**macOS**

```sh
sudo lasa scan --profile deep --baseline-file acme-server.yaml --enforce-baseline
```
<!-- lasa:os:linux -->
**Linux**

```sh
sudo lasa scan --profile deep --baseline-file acme-server.yaml --enforce-baseline
```
<!-- lasa:endos -->

Every `exclude` entry requires a non-empty `reason`. Excluded controls are recorded with status `NOT_ASSESSED` and are never silently reported as `PASS`.
