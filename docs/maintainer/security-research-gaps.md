# Security Research Gap Inventory

This document records LASA's defensive coverage gaps and authoritative references informing the cross-host, network infrastructure, device, and trust-graph expansion. Proprietary benchmarks are never copied verbatim.

## Authoritative Frameworks & Sources

- **MITRE ATT&CK** (Enterprise tactics: Initial Access, Persistence, Privilege Escalation, Defense Evasion, Credential Access, Discovery, Lateral Movement, Impact) — defensive context only; tactic tags never prove an intrusion occurred.
- **MITRE D3FEND** (Hardening, Isolate, Detect, Deceive, Evict defensive countermeasures).
- **NIST SP 800-207** (Zero Trust Architecture — independent per-resource authentication and authorization; private IP ≠ trust).
- **NIST SP 800-115** (Technical Guide to Information Security Testing and Assessment — evidence-based validation, scope authorization).
- **NIST SP 800-53 Rev. 5** (AC, AU, CM, IA, SC, SI families).
- **CISA KEV** (Known Exploited Vulnerabilities catalog) & **FIRST EPSS** (Exploit Prediction Scoring System — vulnerability-level score, NOT a host compromise probability).
- **OWASP** (Configuration hardening, API/management-plane security).
- **Linux Kernel Documentation** (`/proc/sys`, `/proc/modules`, `modprobe.d`, `modules_disabled`).
- **Microsoft Learn** (Win32 `WinVerifyTrust`, BitLocker, Defender, Credential Guard, SMB signing, AD/WinRM hardening).
- **Apple Platform Security** (SIP, Signed System Volume, AMFI, Mach-O code signing, hardened runtime, Gatekeeper, FileVault, TCC).
- **Network Device Vendor Docs** (RFC 9147/TLS management, SNMPv3 authPriv, VLAN segmentation, WPA3/802.1X, SMB3 encryption, immutable snapshots).

## Prioritized Gap Matrix

| Domain / Gap | Risk Addressed | Applicable Assets | Required Evidence | Remediation / Defensive Control | Verification Method |
|---|---|---|---|---|---|
| **Secret handling in config checks** | Credential leak via assessment reports | Linux/Windows/macOS hosts | Directive presence only (`configured`/`absent`) | Never emit raw secret values; central `SanitizeSnapshot` | Synthetic secret test across JSON/HTML/SARIF/terminal/TUI/SecureObs |
| **Partial binary signature assurance** | False PASS from truncated binary sampling | Windows & macOS | Complete `VerificationCoverage` (`verified/total/skipped/unavailable`) | Report `UNKNOWN(PARTIAL_EVIDENCE)` when incomplete & 0 failures | Partial-coverage fixture tests + native Mach-O tests |
| **Effective config precedence & modules** | False PASS from shadowed directives or `blacklist`-only | Linux | Drop-in/Include lexical merge, `Match` isolation, `/proc/modules` | Add `install <mod> /bin/false` or `modules_disabled=1` | Effective config & loaded-module unit tests |
| **Network device management exposure** | Unauthenticated/cleartext admin planes on routers/switches/printers/NAS | Network infrastructure & appliances | Authorized management API export or imported config | Restrict admin interfaces to isolated management VLAN, disable HTTP/Telnet/SNMPv1-v2c | Device capability assessment tests |
| **Flat network / missing segmentation** | Broad lateral reachability from IoT/unmanaged/guest devices | Cross-asset segments & VLANs | Multi-host reports + authorized topology/firewall rules | Segment IoT, guest, printer, NAS, and admin planes with explicit ACLs | Segmentation risk analyzer & counterfactual sim tests |
| **Cross-host trust & dual-homed risk** | Hypothetical compromise propagation across admin/storage links | Hosts, hypervisors, NAS, VMs | Verified cross-host relationships with provenance | Require independent per-resource authz (Zero Trust) & jump-host/MFA boundaries | Bounded cycle-safe compromise-impact tests |
| **Ransomware resilience (NAS/backups)** | Destructive modification of shares/snapshots | NAS, storage, hosts | Immutable snapshot & offline backup policy evidence | Enable WORM/immutable snapshots, restrict guest SMB, audit access | Device-specific NAS/storage control tests |
| **Vulnerability applicability** | Over-prioritizing unapplicable CVEs or ignoring KEV | Hosts & appliances | Verified version/firmware/backport + offline KEV/EPSS | Separate `confirmed_affected` vs `unknown_applicability` + versioned RPI | `internal/vuln` applicability & RPI tests |
| **Unmanaged/neighbor blind spots** | Shadow devices sharing sensitive subnets | Unmanaged/IoT/printers | Passive ARP/NDP neighbor cache & DHCP metadata | Classify honestly as `unverified`; enroll only via explicit authorization | Asset inventory & no-active-probe regression tests |
