# LASA — Local Attack Surface Analyzer

LASA is a standalone, read-only, offline-first host security assessment and attack-surface analyzer for **Linux**, **macOS**, and **Windows**. It connects runtime exposure, effective permissions, isolation, persistence, software vulnerabilities, and OS hardening controls into evidence-backed findings and conditional risk scenarios — explaining what it observed, why it matters, what remains unknown, and what to investigate next.

Ordinary scans are strictly read-only and zero-subprocess. LASA never exploits vulnerabilities, modifies host security settings, collects process environments or command arguments, reads password hashes or private keys (`SAM`, `SECURITY`, `LSA\Secrets`, `/etc/shadow` hashes, private TLS/SSH keys), or sends telemetry. Its binary, CLI, TUI, and JSON/HTML/SARIF/CycloneDX reports work completely offline without a cloud service or SecureObs account.

**Release status:** active pre-1.0 development (see published GitHub releases and [https://lasa.secureobs.com](https://lasa.secureobs.com) for the latest version).
- **Linux (`amd64`, `arm64`)**: 935 `LASA-*` / `LASA-LNX-*` controls (371 consolidated v1–v3 + 564 zero-overlap v4 controls across 21 domains), native Netlink `nftables`/legacy `iptables`, native POSIX/ACL/namespace authorization engine with kernel oracle, 31 workload adapters, cross-distribution package integrity, offline OSV + vendor CVE matching, `inotify` FIM, and optional eBPF CO-RE sensor.
- **macOS (Apple Silicon `arm64`)**: 762 `LASA-MACOS-*` controls (380 v1–v3 + 382 zero-overlap v4 controls across 20 domains) and 8 read-only collectors (native XNU `csrctl` SIP, `pcblist_n` TCP/UDP sockets, `proc_pidpath`, `vm.swapusage`, 100 AMFI/MACF/network sysctls, BSD/ACL/chflags authorization engine with live XNU oracle, pure-Go Mach-O `LC_CODE_SIGNATURE` CodeDirectory page-hash + `CodeResources` seal + CMS signer + stapled ticket verification, Darwin trust graph, native `kqueue` FIM, and offline Apple GDMF v2 vulnerability matching).
- **Windows (`amd64`, `arm64`)**: 1,058 `LASA-WIN-*` controls (380 v1–v3 + 678 zero-overlap v4 controls across 20+ domains) and 12 read-only collectors, native Win32 offline `WinVerifyTrust`/`CryptCATAdmin`, bounded count-only `EvtQuery`, `NetLocalGroupGetMembers`/`LookupAccount`, read-only COM/WMI (`root\subscription` & `Win32_EncryptableVolume`), Win32 binary SD/SDDL authorization engine with Win32 oracle, per-resource + boundary trust graph, `ReadDirectoryChangesW` FIM, and offline Microsoft MSRC CVRF v3.0 / CSAF v2 vulnerability matching.

See [compatibility and limits](docs/customer/compatibility.md) and the maintainer completion ledgers for exact verification tiers and intentional platform boundaries. This is not a claim of universal detection or completed production certification.

[Documentation](docs/customer/) · [Project board](https://github.com/users/jasonachkar/projects/7) · [Roadmap](ROADMAP.md) · [Issues](https://github.com/jasonachkar/lasa/issues) · [Releases](https://github.com/jasonachkar/lasa/releases) · [Security](SECURITY.md) · [Contributing](CONTRIBUTING.md)

## Install LASA

Full guides, signed repositories, and checksum verification are published at **https://lasa.secureobs.com**.

### Linux (Debian, Ubuntu, Fedora, RHEL/Rocky/Alma, Amazon Linux, openSUSE, Arch, Alpine, Homebrew, Standalone)

```bash
curl --proto '=https' --tlsv1.2 -fsSLo install-lasa.sh https://lasa.secureobs.com/install.sh
less install-lasa.sh
bash install-lasa.sh
```

Or via Homebrew on Linux (`amd64` / `arm64`):

```bash
brew install jasonachkar/lasa/lasa
```

### macOS (Apple Silicon `arm64`)

```bash
# Homebrew tap (recommended — updates automatically on every release)
brew install jasonachkar/lasa/lasa
```

Or via the verified universal installer:

```bash
curl --proto '=https' --tlsv1.2 -fsSLo install-lasa.sh https://lasa.secureobs.com/install.sh
less install-lasa.sh
bash install-lasa.sh
```

### Windows (`amd64`)

```powershell
# Download, inspect, and run the official PowerShell installer (SHA-256 verified over TLS)
Invoke-WebRequest -UseBasicParsing -Uri https://lasa.secureobs.com/install.ps1 -OutFile install-lasa.ps1
# Inspect install-lasa.ps1 before running
powershell -ExecutionPolicy Bypass -File .\install-lasa.ps1
```

WinGet is not available yet: the `jasonachkar.LASA` package is still in Microsoft's review queue. On Windows you can also install the Linux package inside a supported WSL2 distribution.

## Quickstart

```sh
lasa doctor
lasa scan
lasa scan --format json --output scan.report.json
lasa report --input scan.report.json --format html --output scan.report.html
lasa report --input scan.report.json --interactive
```

Optional offline vulnerability database synchronization (ordinary `lasa scan` stays 100% offline):

```sh
lasa db update                      # Linux OSV distribution advisories
lasa db update --platform windows   # Microsoft MSRC CVRF v3.0 advisories
lasa db update --platform macos     # Apple GDMF v2 macOS release metadata
lasa db update --threat-intel       # CISA KEV and FIRST EPSS, used to order vulnerability findings
lasa db status --platform auto
```

Build from source with Go **1.27.5**:

```sh
git clone https://github.com/jasonachkar/lasa.git
cd lasa
make build
./bin/lasa doctor
./bin/lasa scan
```

Start as an ordinary user. Restricted evidence is reported as `UNKNOWN`, never `PASS`. A finding-free or incomplete scan is not an assurance that a host is secure. Report files are written atomically with private mode `0600`; parent directories must exist and paths must not traverse symlinks.

## Customer documentation

These documents explain LASA's behavior, installation, and operational contract without walking through implementation internals.

| Document | What you will learn |
| --- | --- |
| [Product guide](docs/customer/product-guide.md) | Purpose, scanning workflow, evidence and suitable use cases |
| [Installation and quickstart](docs/customer/installation.md) | Linux, macOS, and Windows installation, verification, and `lasa update` |
| [Windows security assessment](docs/customer/windows-security.md) | Native Windows collectors, baselines, trust graph, and explicit scope |
| [macOS security assessment](docs/customer/macos-security.md) | Native macOS collectors, TCC/SIP boundaries, XNU oracle, and scope |
| [WSL security assessment](docs/customer/wsl-security.md) | WSL1/WSL2 guest scanning, interop checks, and visibility boundaries |
| [Security assessment & verdicts](docs/customer/security-assessment.md) | Control outcomes, strict baseline verdicts, and exit code 4 enforcement |
| [Baselines & custom policies](docs/customer/baselines.md) | Built-in Linux/Windows/macOS baselines and organizational YAML policies |
| [Offline vulnerability scanning](docs/customer/vulnerability-scanning.md) | `lasa db update`/`status` for Linux OSV, Windows MSRC, and macOS GDMF |
| [CLI reference](docs/customer/cli-reference.md) | Every command, flag, exit code, and automation example |
| [Interactive explorer](docs/customer/interactive-explorer.md) | Keyboard-driven terminal findings dashboard and offline inspection |
| [Attack-path visualization](docs/customer/attack-path-visualization.md) | Evidence-backed graphs separating observed facts from conditional risk |
| [Data access and privacy](docs/customer/data-and-privacy.md) | Exactly what is read, retained, omitted, and disclosed |
| [Understanding results](docs/customer/results.md) | Confidence, exposure, conditional scenarios, scoring, and comparison |
| [Operations and deployment](docs/customer/operations.md) | Daemon, storage, retention, systemd, and containers |
| [Compatibility and limits](docs/customer/compatibility.md) | Linux/macOS/Windows support matrices, visibility boundaries, and limits |
| [Troubleshooting](docs/customer/troubleshooting.md) | Error codes, causes, impact, and corrective actions |
| [SecureObs ingestion](docs/customer/secureobs.md) | Versioned local export (`--format secureobs`) and offline compatibility |

## Maintainer documentation

**Maintainer material contains implementation details.** See the [maintainer index](docs/maintainer/README.md).

- [Cross-platform architecture](docs/maintainer/cross-platform.md)
- [Windows completion ledger](docs/maintainer/windows-completion-ledger.md)
- [macOS completion ledger](docs/maintainer/macos-completion-ledger.md)
- [Linux release qualification](docs/maintainer/linux-release-qualification.md)
- [System architecture](docs/maintainer/architecture.md)
- [Code and collector design](docs/maintainer/code-design.md)
- [Data model and schemas](docs/maintainer/data-model.md)
- [Rules and detection catalog](docs/maintainer/rules.md)
- [Rule authoring](docs/maintainer/rule-authoring.md)
- [Threat model](docs/maintainer/threat-model.md)
- [eBPF sensor and kernel validation](docs/maintainer/ebpf.md)
- [Build, tests, CI and releases](docs/maintainer/development.md)
- [Verification and production readiness](docs/maintainer/verification.md)
- [Licensing and distribution](docs/maintainer/distribution.md)
- [Automated publishing and channel submissions](docs/maintainer/publishing.md)

## Commands

```text
lasa scan                 Local read-only snapshot, control assessment, and analysis
lasa doctor               Platform, visibility, and optional sensor checks
lasa report --input FILE  Render saved JSON without rescanning (terminal/HTML/SARIF/CycloneDX/TUI)
lasa explain ID --report  Evidence, attack-path, and explanation for one finding
lasa diff OLD NEW         Coverage-aware report comparison and security drift
lasa controls list        List built-in Linux/Windows/macOS security controls and baselines
lasa rules list           Rule metadata, validation, and supported predicates
lasa db update|status     Manage local offline vulnerability databases (Linux/Windows/macOS)
lasa policy check         Evaluate declarative YAML policy offline against a saved report
lasa remediate            Counterfactual impact simulation, verification, and experimental apply
lasa monitor fim          Opt-in bounded file-integrity monitor (inotify / kqueue / ReadDirectoryChangesW)
lasa daemon               Sequential scheduled scans and local retention
lasa update               Safe native package-manager or signed standalone self-updater
lasa completion SHELL     Shell completion (bash, zsh, fish, powershell)
lasa version              Scanner version
```

## Development and contribution

```sh
make tools                         # pinned lint/vulnerability/SBOM tools
export PATH="$(go env GOPATH)/bin:$PATH"
make check                         # format, vet, tests, race, lint, dependency policy, vulnerabilities
make coverage                      # >=85% overall and >=95% core security engine coverage
make fuzz reproducible release-binaries sbom
```

The scanner has no required external services. Dependency installation, `lasa db update`, `lasa update`, `lasa fleet sync --upload` and enrolled device providers need network access; scans do not. Do not run privileged tests on a workstation or a shared CI runner. See [CONTRIBUTING.md](CONTRIBUTING.md) and [SECURITY.md](SECURITY.md).

## License

The existing [MIT license](LICENSE) is retained. Selling software and support is compatible with that license; it does not restrict a recipient's rights to inspect, modify, or redistribute the licensed source.
