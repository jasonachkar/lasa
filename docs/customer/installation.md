# Install LASA

[Documentation home](../../README.md)

## Requirements

LASA runs locally without a database, account, or telemetry service across three native platforms:

- **Linux (`amd64`, `arm64`)**: Little-endian Linux with procfs mounted and `openat2` available (Linux 5.6+, or Enterprise Linux 9/10 kernels). Seccomp and container policies can block `openat2` on newer kernels.
- **macOS (Apple Silicon `arm64`)**: Native read-only scanning using BSD `sysctl`, plist, Mach-O, and POSIX/ACL APIs. Intel macOS is unsupported (outside Apple's active support window).
- **Windows (`amd64`)**: Native read-only scanning using Win32 Registry, SCM, IP Helper, Event Log, and NTFS security descriptor APIs (zero PowerShell/CMD execution). You can also install the Linux package inside a supported WSL2 Linux distribution where `openat2` and procfs are available.

See [compatibility and limits](compatibility.md) for the full distribution and platform support matrices.

To build from source, use Go **1.27.5**. Release binaries disable CGO and Linux builds include the optional eBPF CO-RE object.

## Quick install (Linux, macOS, and Windows)

Download the official installer, inspect it according to your organization's policy, and run it. Installing LASA never starts a scan or enables a service. Downloading is an online step; scans are not.

<!-- lasa:os -->
<!-- lasa:os:windows -->
**Windows**

`install.ps1` downloads the release archive over TLS 1.2+, verifies its SHA-256 against LASA's release manifest, installs `lasa.exe` and updates your user `PATH`.

```powershell
Invoke-WebRequest -UseBasicParsing -Uri https://lasa.secureobs.com/install.ps1 -OutFile install-lasa.ps1
# Inspect install-lasa.ps1 before running
powershell -ExecutionPolicy Bypass -File .\install-lasa.ps1
```
<!-- lasa:os:macos -->
**macOS**

Use the Homebrew tap:

```bash
brew install jasonachkar/lasa/lasa
```

Or use `install.sh`, which uses Homebrew if present and otherwise the signed standalone archive:

```bash
curl --proto '=https' --tlsv1.2 -fsSLo install-lasa.sh https://lasa.secureobs.com/install.sh
less install-lasa.sh
bash install-lasa.sh
```
<!-- lasa:os:linux -->
**Linux**

`install.sh` detects the distribution, architecture and package manager, and verifies LASA's signing key fingerprint before trusting a repository.

```bash
curl --proto '=https' --tlsv1.2 -fsSLo install-lasa.sh https://lasa.secureobs.com/install.sh
less install-lasa.sh
bash install-lasa.sh
```

Useful options:

```bash
bash install-lasa.sh --check          # Detect distribution, architecture and method without installing
bash install-lasa.sh --dry-run        # Show exact repository, trust and package steps without changes
bash install-lasa.sh --yes            # Proceed noninteractively
bash install-lasa.sh --method standalone
```

The installer never switches installation methods silently and never disables GPG, APK or TLS verification.
<!-- lasa:endos -->

Then confirm the installation. Both commands read only; `doctor` lists what this account can and cannot see:

```sh
lasa version
lasa doctor
```

## Install by distribution

<div id="apt-and-homebrew-packages" class="legacy-heading-anchor"></div>

Native commands such as `sudo apt install lasa` or `sudo dnf install lasa` require the one-time trusted repository registration below (LASA is hosted in signed repositories at `https://lasa.secureobs.com` while official distribution archive inclusion is tracked separately).

<!-- lasa:os -->
<!-- lasa:os:windows -->
**Windows**

Supported: Windows 10/11 and Windows Server (`amd64`).

**1. Official PowerShell installer (SHA-256 verified over TLS):**

```powershell
Invoke-WebRequest -UseBasicParsing -Uri https://lasa.secureobs.com/install.ps1 -OutFile install-lasa.ps1
# Inspect install-lasa.ps1 before running
powershell -ExecutionPolicy Bypass -File .\install-lasa.ps1
lasa doctor
```

**2. WinGet is not available yet.** The `jasonachkar.LASA` package is still in Microsoft's review queue, so `winget install` does not find it.

**3. Portable ZIP archive (manual verification):**

Download `lasa-<VERSION>-windows-amd64.zip` and `SHA256SUMS` from GitHub Releases, verify the SHA-256 with `Get-FileHash`, extract `lasa.exe`, and add its directory to `PATH`.

See [Windows security assessment](windows-security.md) for elevated vs. standard visibility, baselines, and `lasa db update --platform windows`.
<!-- lasa:os:macos -->
**macOS**

Supported: macOS on Apple Silicon (`arm64`). Intel macOS (`x86_64`) is unsupported.

**1. Homebrew tap (recommended — updates automatically on every release):**

```bash
brew install jasonachkar/lasa/lasa
lasa doctor
```

**2. Universal installer (uses Homebrew if present, or signed standalone archive):**

```bash
curl --proto '=https' --tlsv1.2 -fsSLo install-lasa.sh https://lasa.secureobs.com/install.sh
less install-lasa.sh
bash install-lasa.sh
```

**3. Upgrade and uninstall:**

```bash
brew upgrade jasonachkar/lasa/lasa
brew uninstall lasa
```

See [macOS security assessment](macos-security.md) for TCC/SIP visibility boundaries and `lasa db update --platform macos`.
<!-- lasa:os:linux -->
**Linux**

<!-- lasa:tabs -->
<!-- lasa:tab:Ubuntu / Debian -->
### Ubuntu / Debian

Supported: Debian 12/13, Ubuntu 22.04/24.04/26.04 LTS, Kali Linux, Linux Mint, Pop!_OS (`amd64`, `arm64`).

**1. One-time trusted repository setup** (verifies pinned primary fingerprint `93C97405D749DF2D46D803DD5A6DF1D212A34CA4`):

```bash
curl --proto '=https' --tlsv1.2 -fsSLo install-lasa.sh https://lasa.secureobs.com/install.sh
bash install-lasa.sh --method apt
```

Existing APT scripts at `https://lasa.secureobs.com/install-apt.sh` remain supported.

**2. Native package commands (after setup):**

```bash
sudo apt update
sudo apt install lasa
```

**3. Uninstall:**

```bash
sudo apt remove lasa
```

The repository source (`/etc/apt/sources.list.d/lasa.list`) and keyring (`/usr/share/keyrings/lasa-archive-keyring.gpg`) remain until you remove them explicitly.

<!-- lasa:tab:Fedora / RHEL -->
### Fedora / RHEL

Supported: Fedora (current supported releases), RHEL 9/10, Rocky Linux 9/10, AlmaLinux 9/10, CentOS Stream 9/10, Amazon Linux 2023 (`x86_64`, `aarch64`). Enterprise Linux 8 (kernel 4.18) and Amazon Linux 2 are unsupported because they lack `openat2`.

**1. One-time trusted repository setup** (imports and verifies GPG key, enables `gpgcheck=1` and `repo_gpgcheck=1`):

```bash
curl --proto '=https' --tlsv1.2 -fsSLo install-lasa.sh https://lasa.secureobs.com/install.sh
bash install-lasa.sh --method dnf
```

**2. Native package commands (after setup):**

```bash
sudo dnf install lasa
```

**3. Uninstall:**

```bash
sudo dnf remove lasa
```

Remove `/etc/yum.repos.d/lasa.repo` and `/etc/pki/rpm-gpg/RPM-GPG-KEY-lasa` if you no longer want the repository configured.

<!-- lasa:tab:openSUSE -->
### openSUSE

Supported: openSUSE Leap 15.6 / 16.0 and openSUSE Tumbleweed (`x86_64`, `aarch64`).

**1. One-time trusted repository setup** (enables `gpgcheck=1`, `repo_gpgcheck=1`, and `pkg_gpgcheck=1`):

```bash
curl --proto '=https' --tlsv1.2 -fsSLo install-lasa.sh https://lasa.secureobs.com/install.sh
bash install-lasa.sh --method zypper
```

**2. Native package commands (after setup):**

```bash
sudo zypper install lasa
```

**3. Uninstall:**

```bash
sudo zypper remove lasa
```

<!-- lasa:tab:Arch -->
### Arch

Supported: Arch Linux and Manjaro (`x86_64`, `aarch64`).

**1. One-time trusted repository setup** (verifies pinned GPG fingerprint and configures `SigLevel = Required DatabaseRequired`):

```bash
curl --proto '=https' --tlsv1.2 -fsSLo install-lasa.sh https://lasa.secureobs.com/install.sh
bash install-lasa.sh --method pacman
```

**2. Native package commands (after setup):**

```bash
sudo pacman -S lasa
```

Follow Arch Linux's full-system upgrade policy (`sudo pacman -Syu`) when syncing official repositories. Never disable pacman signature verification.

**3. Uninstall:**

```bash
sudo pacman -R lasa
```

<!-- lasa:tab:Alpine -->
### Alpine

Supported: Alpine Linux 3.21+ (`x86_64`, `aarch64`). Native APK packages and `APKINDEX.tar.gz` are signed with an RSA-SHA256 signing key.

**1. One-time trusted repository setup** (verifies the pinned Alpine public key SHA-256 before installing to `/etc/apk/keys/`):

```bash
curl --proto '=https' --tlsv1.2 -fsSLo install-lasa.sh https://lasa.secureobs.com/install.sh
bash install-lasa.sh --method apk
```

Never install packages with `--allow-untrusted`. On systems where the Alpine repository key is not yet enabled, use `--method standalone`.

**2. Native package commands (after setup):**

```bash
sudo apk add lasa
```

**3. Uninstall:**

```bash
sudo apk del lasa
```

<!-- lasa:tab:Standalone -->
### Standalone

Use the verified standalone binary archive on compatible Linux systems without a supported package manager.

**User-local installation (`~/.local/bin/lasa`):**

```bash
curl --proto '=https' --tlsv1.2 -fsSLo install-lasa.sh https://lasa.secureobs.com/install.sh
bash install-lasa.sh --method standalone
```

**System-wide installation (`/usr/local/bin/lasa`):**

```bash
sudo bash install-lasa.sh --method standalone --system
```

The standalone installer authenticates `https://lasa.secureobs.com/releases/stable.json` using its detached OpenPGP signature (`stable.json.asc`) against the pinned primary fingerprint, checks the archive SHA-256 digest, refuses to overwrite any binary owned by a package manager, and verifies `lasa version`.

<!-- lasa:tab:Homebrew -->
### Homebrew

Homebrew also works on Linux (`amd64` and `arm64`). Never run Homebrew as root.

**Install:**

```bash
brew install jasonachkar/lasa/lasa
lasa doctor
```

**Upgrade and uninstall:**

```bash
brew upgrade jasonachkar/lasa/lasa
brew uninstall lasa
```

The formula verifies exact archive SHA-256 checksums and installs the `lasa(1)` manual page, bash/zsh/fish shell completions, and documentation.

<!-- lasa:endtabs -->
<!-- lasa:endos -->

## Update LASA

<div id="updating-and-uninstalling" class="legacy-heading-anchor"></div>

Use `lasa update` to check for and apply updates safely:

```bash
lasa update --check        # Check availability without modifying anything
lasa update --dry-run      # Preview planned commands without making changes
lasa update                # Prompt for confirmation, then update and verify
lasa update --yes          # Authorize updating LASA noninteractively
```

How `lasa update` works:

- **Ownership detection**: LASA inspects the running executable path and queries native package databases (`dpkg-query`, `rpm`, `pacman`, `apk`) and Homebrew Cellar paths. It never overwrites a package-manager-owned binary directly.
- **Native upgrades**: For APT, DNF/YUM, Zypper, Pacman, APK, and Homebrew installs, `lasa update` delegates to the owning package manager, respects holds/pins/locks, and verifies `lasa version` afterward. On Arch Linux, it avoids unsafe partial upgrades and directs you to `sudo pacman -Syu` when other system packages are pending.
- **Standalone upgrades**: For verified standalone binaries, LASA authenticates `https://lasa.secureobs.com/releases/stable.json` with its embedded pinned OpenPGP keyring, verifies archive and binary SHA-256 digests, stages on the same filesystem, replaces atomically, verifies the new executable, and restores the previous known-good binary if verification fails.
- **Existing users upgrading from pre-`update` releases**: Upgrade once through your original installation method (for example `sudo apt-get update && sudo apt-get install --only-upgrade lasa` or `brew upgrade jasonachkar/lasa/lasa`). Do not uninstall LASA or delete your saved reports or suppression files.
- **Offline scanning guarantee**: `lasa scan`, `lasa report`, `lasa explain`, `lasa diff`, and `lasa daemon` remain completely offline by default and never check for updates over the network.
- **Daemon restarts**: Configuration files, suppression policies, and saved reports are preserved across updates. A running `lasa daemon` continues using the previous binary until you restart it (for example, `sudo systemctl restart lasa`).

## Verify a release

All official LASA repositories and release manifests are signed under primary OpenPGP fingerprint:

```text
93C97405D749DF2D46D803DD5A6DF1D212A34CA4
```

Verify a downloaded GitHub Release archive and checksum manifest with GitHub build provenance attestations:

<!-- lasa:os -->
<!-- lasa:os:windows -->
**Windows**

```powershell
gh attestation verify SHA256SUMS --repo jasonachkar/lasa --signer-workflow jasonachkar/lasa/.github/workflows/release.yml --source-ref refs/heads/main --deny-self-hosted-runners
Get-FileHash .\lasa-<VERSION>-windows-amd64.zip -Algorithm SHA256
Select-String -Path .\SHA256SUMS -Pattern 'windows-amd64.zip'
```

The two hashes must match.
<!-- lasa:os:macos -->
**macOS**

```bash
gh attestation verify SHA256SUMS --repo jasonachkar/lasa \
  --signer-workflow jasonachkar/lasa/.github/workflows/release.yml \
  --source-ref refs/heads/main \
  --deny-self-hosted-runners
shasum -a 256 -c --ignore-missing SHA256SUMS
```
<!-- lasa:os:linux -->
**Linux**

```bash
gh attestation verify SHA256SUMS --repo jasonachkar/lasa \
  --signer-workflow jasonachkar/lasa/.github/workflows/release.yml \
  --source-ref refs/heads/main \
  --deny-self-hosted-runners
sha256sum -c --ignore-missing SHA256SUMS
```
<!-- lasa:endos -->

Verify the signed release manifest directly with `gpgv`:

<!-- lasa:platform linux macos -->
```bash
curl --proto '=https' --tlsv1.2 -fsSLo lasa-signing-key.asc https://lasa.secureobs.com/apt/lasa-signing-key.asc
curl --proto '=https' --tlsv1.2 -fsSLo stable.json https://lasa.secureobs.com/releases/stable.json
curl --proto '=https' --tlsv1.2 -fsSLo stable.json.asc https://lasa.secureobs.com/releases/stable.json.asc
gpg --show-keys --with-fingerprint lasa-signing-key.asc
gpg --dearmor -o lasa-keyring.gpg lasa-signing-key.asc
gpgv --keyring ./lasa-keyring.gpg stable.json.asc stable.json
```

## Build from source

<!-- lasa:platform linux macos -->
```sh
go version                         # should report go1.27.5
make build
./bin/lasa version
./bin/lasa doctor
```

Module versions and checksums are pinned in `go.mod` and `go.sum`. Installation must preserve module checksum and TLS verification. Do not work around a failed checksum with `GOSUMDB=off`, an insecure proxy, or modified expected digests.

## Native installation

An administrator may install a reviewed build:

<!-- lasa:platform linux macos -->
```sh
sudo install -m 0755 bin/lasa /usr/local/bin/lasa
lasa doctor
lasa scan
```

This command installs the binary; the scanner itself never invokes sudo. Do not make the binary SUID or assign broad file capabilities to it. Packages carry optional systemd unit examples under `/usr/share/doc/lasa/examples/`; follow [operations](operations.md) before enabling a service.

## First private report

<!-- lasa:os -->
<!-- lasa:os:windows -->
**Windows**

```powershell
New-Item -ItemType Directory -Force "$HOME\LASA reports"
lasa scan --format json --output "$HOME\LASA reports\first.report.json"
lasa report --input "$HOME\LASA reports\first.report.json" --interactive
lasa report --input "$HOME\LASA reports\first.report.json" --format html --output "$HOME\LASA reports\first.report.html"
```
<!-- lasa:os:macos -->
**macOS**

```sh
mkdir -m 0700 ./reports
lasa scan --format json --output ./reports/first.report.json
lasa report --input ./reports/first.report.json --interactive
lasa report --input ./reports/first.report.json --format html --output ./reports/first.report.html
```
<!-- lasa:os:linux -->
**Linux**

```sh
mkdir -m 0700 ./reports
lasa scan --format json --output ./reports/first.report.json
lasa report --input ./reports/first.report.json --interactive
lasa report --input ./reports/first.report.json --format html --output ./reports/first.report.html
```
<!-- lasa:endos -->

The scan prints where the report was written. The explorer lists findings, every control result and the unknowns; `q` exits.

Report parents must already exist. LASA rejects symlinks in report paths and replaces files atomically. On Linux and macOS it uses mode `0600`; on Windows the directory's access control list applies. The HTML file is self-contained; it does not load fonts, scripts, images, or other resources from a remote service. Protect HTML and JSON equally because both may expose infrastructure metadata.

## Narrowing collection

<!-- lasa:os -->
<!-- lasa:os:windows -->
**Windows**

```powershell
lasa scan --roots "$env:ProgramFiles,$env:ProgramData\ssh" --max-files 2048 --timeout 20s
```
<!-- lasa:os:macos -->
**macOS**

```sh
lasa scan --roots /usr/local/bin,/Library/LaunchDaemons --max-files 2048 --timeout 20s
```
<!-- lasa:os:linux -->
**Linux**

```sh
lasa scan --roots /usr/local/bin,/etc/systemd/system --max-files 2048 --timeout 20s
```
<!-- lasa:endos -->

`--roots` replaces the default file roots. It does not change process or socket collection. Inspection is limited to metadata and two directory levels beneath each explicit root; it does not promise an exhaustive recursive crawl. Use separate, narrowly scoped roots for deeper relevant directories.

## Elevated and container views

First inspect `lasa doctor` and the unprivileged report. Run a deep scan only in a host context and with authorization appropriate to your organization:

<!-- lasa:os -->
<!-- lasa:os:windows -->
**Windows**

From a terminal opened with **Run as administrator**:

```powershell
lasa scan --profile deep --format json --output "$HOME\LASA reports\deep.report.json"
lasa report --input "$HOME\LASA reports\deep.report.json"
```
<!-- lasa:os:macos -->
**macOS**

```sh
mkdir -m 0700 -p ~/reports
sudo lasa scan --profile deep --format json --output ~/reports/deep.report.json
lasa report --input ~/reports/deep.report.json
```
<!-- lasa:os:linux -->
**Linux**

```sh
mkdir -m 0700 -p ~/reports
sudo lasa scan --profile deep --format json --output ~/reports/deep.report.json
lasa report --input ~/reports/deep.report.json
```
<!-- lasa:endos -->

When a scan runs through sudo and the destination directory is a private directory of the invoking user, the report is written with mode `0600` and assigned to that user, so it can be read without sudo. Directories that other users can write to are refused. Without sudo, root-owned reports remain private to root. Procfs hidepid, ptrace policy, user namespaces, and container restrictions can still limit root's view. An elevated scan does not certify that the entire host was observed.

`--profile container` is Linux-only. Use it when scanning inside a container. It reports that limited scope rather than silently presenting the result as a host audit. See [operations](operations.md) before exposing additional host namespaces or mounts.
