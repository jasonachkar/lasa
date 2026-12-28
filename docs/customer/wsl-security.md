# WSL Security Assessment

Windows Subsystem for Linux (WSL) introduces a cross-OS boundary between the Linux guest environment and the Windows host. LASA automatically detects WSL1 and WSL2 from kernel release and procfs metadata and selects the `wsl` security baseline when `--baseline auto` is active.

## What LASA assesses inside WSL

In addition to Linux kernel, account, SSH, sudo, filesystem, package, and integrity controls, LASA evaluates six WSL-specific controls comparing saved `/etc/wsl.conf` settings against live runtime state:

| Control | Check | Why it matters |
| --- | --- | --- |
| `LASA-WSL-001` | `[interop] enabled=false` in `/etc/wsl.conf` AND runtime `binfmt_misc/WSLInterop` inactive | By default, Linux processes in WSL can execute Windows binaries (`powershell.exe`, `cmd.exe`) with the Windows user's privileges. |
| `LASA-WSL-002` | `[interop] appendWindowsPath=false` AND no `/mnt/<drive>/` entries in `PATH` | Prevents Windows user directories from being appended to the Linux `PATH`. |
| `LASA-WSL-003` | Live `/proc/self/mountinfo` DrvFs `metadata` enforcement (or zero mounted Windows drives when automount disabled) | Without `metadata`, Windows drives mounted at `/mnt/c` appear with permissive `0777` modes, breaking Linux file and SSH key permission checks. Missing mount evidence reports `UNKNOWN`, never `PASS`. |
| `LASA-WSL-004` | WSL2 kernel VM architecture | Distinguishes WSL2 (isolated Linux kernel VM with namespaces/cgroups) from legacy WSL1 syscall translation. |
| `LASA-WSL-005` | `[boot] systemd=true` AND PID 1 running `systemd` (optional / `hardened`, WSL2 only) | Enables native systemd service sandboxing and `journald` inside WSL2. |
| `LASA-WSL-006` | Saved `/etc/wsl.conf` matches active WSL runtime state | Hardening edits in `/etc/wsl.conf` do not take effect until that specific WSL distribution is restarted from Windows. |

## Recommended WSL assessment commands

<!-- lasa:platform linux -->
```bash
# Update offline advisories first if you want package CVE coverage
lasa db update --ecosystems Ubuntu,Debian

# Run an elevated deep scan with the WSL baseline
sudo lasa scan --profile deep --baseline wsl

# Enforce baseline compliance in automated checks
sudo lasa scan --profile deep --baseline wsl --enforce-baseline
```

## Explicit scope limitations

When running the Linux LASA binary inside WSL, assessment is scoped strictly to the Linux guest environment (to audit the Windows host itself, run the native Windows LASA binary described in [Windows Security Assessment](windows-security.md)):

- **Out of scope for the Linux WSL binary**: Windows host OS patches, Windows Defender Firewall, BitLocker disk encryption, Windows user accounts, and UEFI Secure Boot are audited by the native Windows LASA engine rather than from inside WSL.
- **Microsoft-managed kernel**: Default WSL2 kernels frequently omit AppArmor, SELinux, and kernel lockdown LSMs. Host-only controls (such as GRUB, Secure Boot, and native host firewall) are marked `NOT_APPLICABLE` with an explicit WSL reason rather than falsely passing or failing.
- **DrvFs metadata scope**: Enabling `metadata` on DrvFs controls Linux-side permission representation only; effective Windows NTFS ACLs remain enforced by the Windows host outside LASA's Linux scope.
- **No false assurance**: An unhardened default WSL2 installation will explicitly fail mandatory WSL and Linux hardening controls rather than appearing to pass, and manual Windows mounts without `metadata` still fail even if `automount=false` is saved in `/etc/wsl.conf`.
