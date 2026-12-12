# WSL Security Assessment

Windows Subsystem for Linux (WSL) introduces a cross-OS boundary between the Linux guest environment and the Windows host. LASA automatically detects WSL1 and WSL2 from kernel release and procfs metadata and selects the `wsl` security baseline when `--baseline auto` is active.

## What LASA assesses inside WSL

In addition to Linux kernel, account, SSH, sudo, filesystem, package, and integrity controls, LASA evaluates five WSL-specific controls:

| Control | Check | Why it matters |
| --- | --- | --- |
| `LASA-WSL-001` | `[interop] enabled=false` in `/etc/wsl.conf` | By default, Linux processes in WSL can execute Windows binaries (`powershell.exe`, `cmd.exe`) with the Windows user's privileges. |
| `LASA-WSL-002` | `[interop] appendWindowsPath=false` | Prevents Windows user directories from being appended to the Linux `PATH`. |
| `LASA-WSL-003` | DrvFs `metadata` mount option (or automount disabled) | Without `metadata`, Windows drives mounted at `/mnt/c` appear with permissive `0777` modes, breaking Linux file and SSH key permission checks. |
| `LASA-WSL-004` | WSL2 kernel VM architecture | Distinguishes WSL2 (isolated Linux kernel VM with namespaces/cgroups) from legacy WSL1 syscall translation. |
| `LASA-WSL-005` | `[boot] systemd=true` (optional / `hardened`) | Enables native systemd service sandboxing and `journald` inside WSL2. |

## Recommended WSL assessment commands

```bash
# Update offline advisories first if you want package CVE coverage
lasa db update --ecosystems Ubuntu,Debian

# Run an elevated deep scan with the WSL baseline
sudo lasa scan --profile deep --baseline wsl

# Enforce baseline compliance in automated checks
sudo lasa scan --profile deep --baseline wsl --enforce-baseline
```

## Explicit scope limitations

LASA is a Linux-only security scanner. When running inside WSL:

- **Out of scope**: Windows host OS patches, Windows Defender Firewall, BitLocker disk encryption, Windows user accounts, and UEFI Secure Boot are **not** audited by LASA.
- **Microsoft-managed kernel**: Default WSL2 kernels frequently omit AppArmor, SELinux, and kernel lockdown LSMs. Host-only controls (such as GRUB, Secure Boot, and native host firewall) are marked `NOT_APPLICABLE` with an explicit WSL reason rather than falsely passing or failing.
- **No false assurance**: An unhardened default WSL2 installation will explicitly fail mandatory WSL and Linux hardening controls rather than appearing to pass.
