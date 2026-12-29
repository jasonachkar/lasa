package assessment

// Windows Security Control Catalog (Part 1 of 2: Domains 1-8, 126 controls).
//
// Canonical Windows observation key taxonomy (win.<domain>.<metric>) across all 20 domains:
//   1.  win-platform    (win.boot.*)     - Secure Boot, TPM 2.0, VBS, HVCI, Credential Guard, DRTM, LSA PPL boot lock, Kernel DMA, TestSigning, Debug, ELAM, Fast Startup, OS lifecycle, Patch age, BitLocker pre-boot, SMM mitigation.
//   2.  win-accounts    (win.acct.*)     - Built-in Admin RID 500 name/state, Guest RID 501, Local Admins count, Password policy, Lockout policy, Blank password restriction, UAC posture, LAPS, Sensitive user rights assignments.
//   3.  win-auth        (win.auth.*)     - LmCompatibilityLevel, NoLMHash, NTLM restrictions, WDigest, LSA RunAsPPL, Kerberos AES, NTLM session security, LDAP signing/channel binding, Cached logons, DisableDomainCreds, RestrictedAdmin/RCG, CredSSP, Anonymous SAM/shares/SID/Everyone.
//   4.  win-defender    (win.def.*)      - WinDefend service, Real-Time Protection, Behavior Monitoring, Cloud Protection, Tamper Protection, IOAV, PUA, Network Protection, Controlled Folder Access, 7 core ASR rules, Exclusion hygiene, Signature freshness.
//   5.  win-firewall    (win.fw.*)       - Domain/Private/Public profiles, Inbound defaults, Outbound posture, Logging & size, Local rule merge, Broad inbound rules, Exposed SMB/RDP/WinRM/RPC/NetBIOS/SQL/LDAP ports, Multicast name resolution (LLMNR/mDNS/NBNS).
//   6.  win-remote      (win.rem.*)      - RDP disabled/NLA/TLS/High encryption/Prompt password/Drive & device redirection/Session timeouts, WinRM HTTP/Basic/Unencrypted/TrustedHosts, Windows OpenSSH Pubkey/Password/Admin ACL/Crypto.
//   7.  win-smb         (win.smb.*)      - SMBv1 server/client, SMB server/client signing, SMB encryption & reject unencrypted, Insecure guest logons, RestrictNullSessAccess, Writable shares, Anonymous named pipes/shares.
//   8.  win-services    (win.svc.*)      - Unquoted paths, Writable binaries & dirs, Weak service DACLs, LocalSystem non-standard paths, Recovery command tampering, Print Spooler on servers, RemoteRegistry, Legacy insecure services, Discovery services.
//   9.  win-persist     (win.pers.*)     - SYSTEM scheduled task binaries, Task XML ACLs, HKLM Run/RunOnce, Script autoruns, Winlogon Userinit/Shell/Notify, IFEO Debuggers, SilentProcessExit, AppInit_DLLs, LSA packages, WMI subscriptions, COM hijacks, Print Monitors, Netsh helpers.
//   10. win-filesystem  (win.fs.*)       - System32/Program Files/PATH ACLs, Registry Services/LSA & Autorun ACLs, Mark-of-the-Web, Symlink evaluation, NTFS 8dot3, Root C:\ ACLs, Pagefile clear, Temp/ProgramData drop zones, Everyone Full Control.
//   11. win-exec        (win.exec.*)     - WDAC, KMCI, AppLocker, SmartScreen Explorer/Edge, Exploit Protection DEP/ASLR/SEHOP/CFG, SafeDllSearchMode, CWDIllegalInDllSearch, Driver Signature Enforcement, Vulnerable Driver Blocklist, Unsigned privileged exes.
//   12. win-storage     (win.stor.*)     - BitLocker OS/fixed volumes, TPM protector, Recovery key backup, AutoRun, AutoPlay, Removable storage restriction, DMA lock-screen protection, Crash dump hardening, Hibernation/EFS hardening.
//   13. win-crypto      (win.tls.*)      - Schannel SSL 2.0/3.0, TLS 1.0/1.1/1.2/1.3, Weak ciphers, 3DES, MD5, DH minimum key bits, Root CA store hygiene, MachineKeys private key ACLs.
//   14. win-audit       (win.aud.*)      - Audit subcategory override, Logon/Logoff, Account Logon, Account Management, Privilege Use, Process Creation + CommandLine, Object Access, Policy Change, System Integrity, EventLog sizes, PowerShell v2/ScriptBlock/Module/Transcription/Language mode.
//   15. win-policy      (win.pol.*)      - GPO health, MDM/Intune compliance, Windows Update, Delivery Optimization, Telemetry, WER, Wi-Fi Sense, Cloud content, Lock screen, Enterprise privacy.
//   16. win-software    (win.pkg.*)      - OS build servicing, Critical/High MSRC CVEs, Pending security reboot, EOL .NET/runtimes, Unsigned Program Files, AlwaysInstallElevated, Store/Winget sources, WSH, HTA, Legacy IE.
//   17. win-workloads   (win.wkl.*)      - IIS, SQL Server, Active Directory DC (signing/NTDS/Spooler), ADCS ESC1-ESC8, DNS, DHCP, Docker Desktop TCP, OpenSSH ACLs, Nginx/Apache, PostgreSQL/Redis.
//   18. win-workstation (win.dsk.*)      - Edge/Chrome/Firefox managed policies, Site Isolation/Safe Browsing, Office internet macros/Protected View/DDE-ActiveX-OLE, Outlook attachments, Screen lock timeout, Clipboard history/sync, Last username hiding.
//   19. win-virt        (win.virt.*)     - Hyper-V host isolation/vTPM, Windows Sandbox policy, WSL interop/version/network, Windows Container Host Hyper-V isolation & ACLs.
//   20. win-integrity   (win.int.*)      - System32 signature verification, Hosts file, WinINET/WinHTTP proxy hijacking, AppCertDlls/KnownDLLs, Security log clear events, Orphaned privileged SIDs.

import (
	"fmt"
	"slices"
	"strconv"
	"strings"

	"github.com/jasonachkar/lasa/internal/domain"
)

// WindowsCatalog returns LASA's full, deterministically ordered library of 380
// original, evidence-backed Windows security controls across all 20 Windows
// security domains.
func WindowsCatalog() []ControlSpec {
	p1 := windowsCatalogPart1()
	p2 := windowsCatalogPart2()
	p3 := windowsCatalogPart3()
	p4 := windowsCatalogPart4()
	out := make([]ControlSpec, 0, len(p1)+len(p2)+len(p3)+len(p4))
	out = append(out, p1...)
	out = append(out, p2...)
	out = append(out, p3...)
	out = append(out, p4...)
	return out
}

// Windows baseline groups covering all 10 Windows baselines plus shared aliases
// ("general", "workstation", "server", "hardened").
var (
	winSupportedOS = []string{"windows"}

	winAllBaselines = []string{
		"windows-workstation", "windows-developer", "windows-enterprise",
		"windows-server", "windows-server-core", "windows-domain-controller",
		"windows-high-security", "windows-cloud-server", "windows-vm",
		"windows-container-host",
		"general", "workstation", "server", "hardened",
	}

	winEnterpriseServerBaselines = []string{
		"windows-enterprise", "windows-server", "windows-server-core",
		"windows-domain-controller", "windows-high-security", "windows-cloud-server",
		"windows-container-host",
		"server", "hardened",
	}

	winServerBaselines = []string{
		"windows-server", "windows-server-core", "windows-domain-controller",
		"windows-cloud-server", "windows-container-host", "windows-high-security",
		"server", "hardened",
	}

	winWorkstationBaselines = []string{
		"windows-workstation", "windows-developer", "windows-enterprise",
		"windows-high-security",
		"workstation", "hardened",
	}

	winManagedWorkstationBaselines = []string{
		"windows-workstation", "windows-enterprise", "windows-high-security",
		"workstation", "hardened",
	}

	winPhysicalHostBaselines = []string{
		"windows-workstation", "windows-developer", "windows-enterprise",
		"windows-server", "windows-server-core", "windows-domain-controller",
		"windows-high-security", "windows-container-host",
		"general", "workstation", "server", "hardened",
	}

	winDCBaselines = []string{
		"windows-domain-controller", "windows-high-security", "hardened",
	}

	winContainerHostBaselines = []string{
		"windows-container-host", "windows-high-security", "hardened",
	}

	winHighSecBaselines = []string{
		"windows-high-security", "hardened",
	}
)

// Windows applicability helpers.
func winAppAlways(_ *EvalContext) (bool, string) { return true, "" }

func winAppIfTrue(key, feature string) func(*EvalContext) (bool, string) {
	return func(c *EvalContext) (bool, string) {
		return checkBoolPresence(c, key, feature+" is not present or active on this Windows host")
	}
}

func winAppIfObserved(key, feature string) func(*EvalContext) (bool, string) {
	return func(c *EvalContext) (bool, string) {
		o, ok := c.read(key)
		if !ok {
			c.appUnknown = &evalOutcome{
				Status:     domain.ControlUnknown,
				Actual:     "not collected",
				Reason:     fmt.Sprintf("required applicability observation %q was not collected", key),
				ReasonCode: domain.ReasonMissingEvidence,
				Confidence: "low",
			}
			return true, ""
		}
		out, valid := validateObservation(c, key, o)
		if !valid {
			if out.Status == domain.ControlNotApplicable {
				c.appEvidence = out.Evidence
				return false, feature + " is not applicable on this Windows host"
			}
			c.appUnknown = &out
			return true, ""
		}
		v := strings.ToLower(strings.TrimSpace(o.Value))
		if v == "0" || v == "false" || v == "none" {
			c.appEvidence = obsEvidenceIDs(c, key, o)
			return false, feature + " is not applicable on this Windows host"
		}
		return true, ""
	}
}

// Windows evidence-backed evaluators that strictly require domain.Observed and
// non-empty values before returning PASS or FAIL. Missing, empty, unknown, or
// permission-denied evidence ALWAYS produces ControlUnknown (never PASS).
func winEvalObsStrict(key string, check func(val string, evIDs []string) evalOutcome) func(*EvalContext) evalOutcome {
	return func(ctx *EvalContext) evalOutcome {
		o, ok := ctx.read(key)
		if !ok {
			if ctx != nil && ctx.Conflicts != nil {
				if cids, conflicted := ctx.Conflicts[key]; conflicted && len(cids) > 0 {
					return evalOutcome{
						Status:     domain.ControlUnknown,
						Actual:     "conflicting evidence",
						Reason:     fmt.Sprintf("conflicting Windows evidence for %s", key),
						ReasonCode: domain.ReasonConflictingEvidence,
						Confidence: "low",
						Evidence:   append([]string(nil), cids...),
					}
				}
			}
			return evalOutcome{
				Status:     domain.ControlUnknown,
				Actual:     "not collected",
				Reason:     fmt.Sprintf("required Windows evidence not observed (%s)", key),
				ReasonCode: domain.ReasonMissingEvidence,
				Confidence: "low",
			}
		}
		if bad, valid := validateObservation(ctx, key, o); !valid {
			return bad
		}
		evIDs := obsEvidenceIDs(ctx, key, o)
		return check(strings.TrimSpace(o.Value), evIDs)
	}
}

func winEvalObs(key string, check func(val string) (bool, string)) func(*EvalContext) evalOutcome {
	return winEvalObsStrict(key, func(val string, evIDs []string) evalOutcome {
		pass, reason := check(val)
		st := domain.ControlFail
		if pass {
			st = domain.ControlPass
		}
		return evalOutcome{
			Status:     st,
			Actual:     val,
			Reason:     reason,
			Confidence: "high",
			Evidence:   evIDs,
		}
	})
}

func winEvalBool(key string, want bool) func(*EvalContext) evalOutcome {
	return compare(key, "=", winEvalBoolRule(key, want), strconv.FormatBool(want))
}

func winEvalBoolRule(key string, want bool) func(*EvalContext) evalOutcome {
	return winEvalObsStrict(key, func(val string, evIDs []string) evalOutcome {
		got, ok := parseStrictBool(val)
		if !ok {
			return evalOutcome{Status: domain.ControlUnknown, Actual: val, Reason: fmt.Sprintf("observed non-boolean %s=%q, expected %t", key, val, want), ReasonCode: domain.ReasonParseError, Confidence: "low", Evidence: evIDs}
		}
		if got == want {
			return evalOutcome{Status: domain.ControlPass, Actual: val, Reason: fmt.Sprintf("observed %s=%s", key, val), Confidence: "high", Evidence: evIDs}
		}
		return evalOutcome{Status: domain.ControlFail, Actual: val, Reason: fmt.Sprintf("observed %s=%s, expected %t", key, val, want), Confidence: "high", Evidence: evIDs}
	})
}

func winEvalZero(key string) func(*EvalContext) evalOutcome {
	return compare(key, "=", winEvalZeroRule(key), "0")
}

func winEvalZeroRule(key string) func(*EvalContext) evalOutcome {
	return winEvalObsStrict(key, func(val string, evIDs []string) evalOutcome {
		n, ok := parseStrictNonNegInt(val)
		if !ok {
			return evalOutcome{Status: domain.ControlUnknown, Actual: val, Reason: fmt.Sprintf("observed invalid count %s=%q (expected non-negative integer)", key, val), ReasonCode: domain.ReasonParseError, Confidence: "low", Evidence: evIDs}
		}
		if n == 0 {
			return evalOutcome{Status: domain.ControlPass, Actual: val, Reason: fmt.Sprintf("observed %s=0", key), Confidence: "high", Evidence: evIDs}
		}
		return evalOutcome{Status: domain.ControlFail, Actual: val, Reason: fmt.Sprintf("observed %s=%d, expected 0", key, n), Confidence: "high", Evidence: evIDs}
	})
}

func winEvalMinInt(key string, minVal int) func(*EvalContext) evalOutcome {
	return compare(key, ">=", winEvalMinIntRule(key, minVal), itoa(minVal))
}

func winEvalMinIntRule(key string, minVal int) func(*EvalContext) evalOutcome {
	return winEvalObsStrict(key, func(val string, evIDs []string) evalOutcome {
		n, ok := parseStrictInt(val)
		if !ok {
			return evalOutcome{Status: domain.ControlUnknown, Actual: val, Reason: fmt.Sprintf("observed non-integer %s=%q", key, val), ReasonCode: domain.ReasonParseError, Confidence: "low", Evidence: evIDs}
		}
		if n >= minVal {
			return evalOutcome{Status: domain.ControlPass, Actual: val, Reason: fmt.Sprintf("observed %s=%d (>= %d)", key, n, minVal), Confidence: "high", Evidence: evIDs}
		}
		return evalOutcome{Status: domain.ControlFail, Actual: val, Reason: fmt.Sprintf("observed %s=%d, expected >= %d", key, n, minVal), Confidence: "high", Evidence: evIDs}
	})
}

func winEvalMaxInt(key string, maxVal int) func(*EvalContext) evalOutcome {
	return compare(key, "<=", winEvalMaxIntRule(key, maxVal), itoa(maxVal))
}

func winEvalMaxIntRule(key string, maxVal int) func(*EvalContext) evalOutcome {
	return winEvalObsStrict(key, func(val string, evIDs []string) evalOutcome {
		n, ok := parseStrictInt(val)
		if !ok {
			return evalOutcome{Status: domain.ControlUnknown, Actual: val, Reason: fmt.Sprintf("observed non-integer %s=%q", key, val), ReasonCode: domain.ReasonParseError, Confidence: "low", Evidence: evIDs}
		}
		if n >= 0 && n <= maxVal {
			return evalOutcome{Status: domain.ControlPass, Actual: val, Reason: fmt.Sprintf("observed %s=%d (<= %d)", key, n, maxVal), Confidence: "high", Evidence: evIDs}
		}
		return evalOutcome{Status: domain.ControlFail, Actual: val, Reason: fmt.Sprintf("observed %s=%d, expected between 0 and %d", key, n, maxVal), Confidence: "high", Evidence: evIDs}
	})
}

func winEvalRangeInt(key string, minVal, maxVal int) func(*EvalContext) evalOutcome {
	return compare(key, "between", winEvalRangeIntRule(key, minVal, maxVal), itoa(minVal), itoa(maxVal))
}

func winEvalRangeIntRule(key string, minVal, maxVal int) func(*EvalContext) evalOutcome {
	return winEvalObsStrict(key, func(val string, evIDs []string) evalOutcome {
		n, ok := parseStrictInt(val)
		if !ok {
			return evalOutcome{Status: domain.ControlUnknown, Actual: val, Reason: fmt.Sprintf("observed non-integer %s=%q", key, val), ReasonCode: domain.ReasonParseError, Confidence: "low", Evidence: evIDs}
		}
		if n >= minVal && n <= maxVal {
			return evalOutcome{Status: domain.ControlPass, Actual: val, Reason: fmt.Sprintf("observed %s=%d (within %d..%d)", key, n, minVal, maxVal), Confidence: "high", Evidence: evIDs}
		}
		return evalOutcome{Status: domain.ControlFail, Actual: val, Reason: fmt.Sprintf("observed %s=%d, expected between %d and %d", key, n, minVal, maxVal), Confidence: "high", Evidence: evIDs}
	})
}

func winEvalEq(key, want string) func(*EvalContext) evalOutcome {
	return compare(key, "=", winEvalEqRule(key, want), want)
}

func winEvalEqRule(key, want string) func(*EvalContext) evalOutcome {
	_, wantIsInt := parseStrictInt(want)
	return winEvalObsStrict(key, func(val string, evIDs []string) evalOutcome {
		if wantIsInt {
			if _, ok := parseStrictInt(val); !ok {
				return evalOutcome{Status: domain.ControlUnknown, Actual: val, Reason: fmt.Sprintf("observed non-integer %s=%q, expected %s", key, val, want), ReasonCode: domain.ReasonParseError, Confidence: "low", Evidence: evIDs}
			}
		}
		if strings.EqualFold(val, want) {
			return evalOutcome{Status: domain.ControlPass, Actual: val, Reason: fmt.Sprintf("observed %s=%s", key, val), Confidence: "high", Evidence: evIDs}
		}
		return evalOutcome{Status: domain.ControlFail, Actual: val, Reason: fmt.Sprintf("observed %s=%s, expected %s", key, val, want), Confidence: "high", Evidence: evIDs}
	})
}

func winEvalOneOf(key string, allowed ...string) func(*EvalContext) evalOutcome {
	return compare(key, "one_of", winEvalOneOfRule(key, allowed...), allowed...)
}

func winEvalOneOfRule(key string, allowed ...string) func(*EvalContext) evalOutcome {
	return winEvalObs(key, func(val string) (bool, string) {
		for _, a := range allowed {
			if strings.EqualFold(val, a) {
				return true, fmt.Sprintf("observed %s=%s", key, val)
			}
		}
		return false, fmt.Sprintf("observed %s=%s, expected one of [%s]", key, val, strings.Join(allowed, ", "))
	})
}

func winEvalNotEq(key, forbidden string) func(*EvalContext) evalOutcome {
	return compare(key, "!=", winEvalNotEqRule(key, forbidden), forbidden)
}

func winEvalNotEqRule(key, forbidden string) func(*EvalContext) evalOutcome {
	return winEvalObs(key, func(val string) (bool, string) {
		if strings.EqualFold(val, forbidden) {
			return false, fmt.Sprintf("observed forbidden value %s=%s", key, val)
		}
		return true, fmt.Sprintf("observed %s=%s (not %s)", key, val, forbidden)
	})
}

func winEvalNoMatch(key string, forbidden ...string) func(*EvalContext) evalOutcome {
	return compare(key, "none_of", winEvalNoMatchRule(key, forbidden...), forbidden...)
}

func winEvalNoMatchRule(key string, forbidden ...string) func(*EvalContext) evalOutcome {
	return winEvalObs(key, func(val string) (bool, string) {
		low := strings.ToLower(val)
		for _, f := range forbidden {
			if strings.Contains(low, strings.ToLower(f)) {
				return false, fmt.Sprintf("observed disallowed token %q in %s=%s", f, key, val)
			}
		}
		return true, fmt.Sprintf("observed %s=%s without disallowed tokens", key, val)
	})
}

func windowsCatalogPart1() []ControlSpec {
	return []ControlSpec{
		// =====================================================================
		// 1. WINDOWS PLATFORM & BOOT INTEGRITY (win-platform: 16 controls)
		// =====================================================================
		{
			ID: "LASA-WIN-BOOT-001", Version: "1", Domain: "win-platform", Severity: "critical",
			Title:        "UEFI Secure Boot is enabled",
			Expected:     "win.boot.secure_boot_enabled = true",
			Explanation:  "UEFI Secure Boot cryptographically verifies firmware drivers, bootloaders, and OS kernel binaries before execution.",
			Impact:       "Without Secure Boot, bootkits and unsigned EFI binaries can persist beneath the Windows kernel and evade OS-level defenses.",
			Remediation:  "Enable UEFI mode and Secure Boot in system or virtual machine firmware settings.",
			Verification: "Confirm-SecureBootUEFI",
			References:   []string{"https://learn.microsoft.com/en-us/windows-hardware/design/device-experiences/oem-secure-boot", "https://attack.mitre.org/techniques/T1542/003/"},
			Limitations:  []string{"Requires UEFI firmware; legacy BIOS systems cannot enforce Secure Boot."},
			SupportedOS:  winSupportedOS, MandatoryIn: winAllBaselines, Applicable: winAppAlways,
			Evaluate: winEvalBool("win.boot.secure_boot_enabled", true),
		},
		{
			ID: "LASA-WIN-BOOT-002", Version: "1", Domain: "win-platform", Severity: "high",
			Title:        "Trusted Platform Module (TPM 2.0) is present and ready",
			Expected:     "win.boot.tpm_ready = true",
			Explanation:  "TPM 2.0 provides hardware-backed key isolation, measured boot attestation, BitLocker key sealing, and Windows Hello for Business protection.",
			Impact:       "Without an active TPM 2.0, disk encryption keys and platform integrity measurements lack hardware-rooted protection.",
			Remediation:  "Enable TPM 2.0 or vTPM in system firmware/hypervisor settings and initialize it via tpm.msc.",
			Verification: "Get-Tpm | Select-Object TpmPresent, TpmReady, ManufacturerVersion",
			References:   []string{"https://learn.microsoft.com/en-us/windows/security/hardware-security/tpm/trusted-platform-module-overview", "https://csrc.nist.gov/pubs/sp/800/193/final"},
			Limitations:  []string{"Virtual machines require hypervisor vTPM support to expose a TPM 2.0 device."},
			SupportedOS:  winSupportedOS, MandatoryIn: winPhysicalHostBaselines, Applicable: winAppAlways,
			Evaluate: winEvalBool("win.boot.tpm_ready", true),
		},
		{
			ID: "LASA-WIN-BOOT-003", Version: "1", Domain: "win-platform", Severity: "high",
			Title:        "Virtualization-Based Security (VBS) is running",
			Expected:     "win.boot.vbs_running = true",
			Explanation:  "VBS uses hardware virtualization extensions to create an isolated Virtual Trust Level 1 (VTL1) memory region separate from the normal Windows kernel.",
			Impact:       "Without VBS, kernel-level vulnerabilities can directly tamper with security enforcement and credential memory.",
			Remediation:  "Enable Virtualization-Based Security via Group Policy under Computer Configuration > Administrative Templates > System > Device Guard.",
			Verification: "Get-CimInstance -ClassName Win32_DeviceGuard -Namespace root\\Microsoft\\Windows\\DeviceGuard | Select-Object VirtualizationBasedSecurityStatus",
			References:   []string{"https://learn.microsoft.com/en-us/windows-hardware/design/device-experiences/oem-vbs"},
			Limitations:  []string{"Requires CPU virtualization extensions (Intel VT-x/AMD-V) and nested virtualization on VM guests."},
			SupportedOS:  winSupportedOS, MandatoryIn: winEnterpriseServerBaselines, Applicable: winAppAlways,
			Evaluate: winEvalBool("win.boot.vbs_running", true),
		},
		{
			ID: "LASA-WIN-BOOT-004", Version: "1", Domain: "win-platform", Severity: "high",
			Title:        "Hypervisor-Protected Code Integrity (HVCI / Memory Integrity) is running",
			Expected:     "win.boot.hvci_running = true",
			Explanation:  "HVCI enforces kernel-mode code integrity inside VBS VTL1, preventing unsigned or dynamically modified memory pages from executing in ring 0.",
			Impact:       "Without HVCI, kernel exploits or vulnerable drivers can allocate writable-executable kernel memory to inject arbitrary shellcode.",
			Remediation:  "Enable Memory Integrity in Windows Security > Device Security > Core Isolation or via Device Guard Group Policy with UEFI Lock.",
			Verification: "Get-CimInstance -ClassName Win32_DeviceGuard -Namespace root\\Microsoft\\Windows\\DeviceGuard | Select-Object SecurityServicesRunning",
			References:   []string{"https://learn.microsoft.com/en-us/windows/security/hardware-security/enable-virtualization-based-protection-of-code-integrity"},
			Limitations:  []string{"Incompatible legacy kernel drivers can block HVCI activation until updated or removed."},
			SupportedOS:  winSupportedOS, MandatoryIn: winEnterpriseServerBaselines, Applicable: winAppAlways,
			Evaluate: winEvalBool("win.boot.hvci_running", true),
		},
		{
			ID: "LASA-WIN-BOOT-005", Version: "1", Domain: "win-platform", Severity: "high",
			Title:        "Windows Defender Credential Guard is running",
			Expected:     "win.boot.credential_guard_running = true",
			Explanation:  "Credential Guard isolates NTLM hashes, Kerberos TGTs, and derived domain secrets inside VBS so privileged processes cannot read them from LSASS.",
			Impact:       "Without Credential Guard, local administrators or malware dumping LSASS can extract reusable domain credentials for lateral movement.",
			Remediation:  "Enable Credential Guard with UEFI Lock via Group Policy (Turn On Virtualization Based Security > Credential Guard Configuration).",
			Verification: "Get-CimInstance -ClassName Win32_DeviceGuard -Namespace root\\Microsoft\\Windows\\DeviceGuard | Select-Object SecurityServicesRunning",
			References:   []string{"https://learn.microsoft.com/en-us/windows/security/identity-protection/credential-guard/", "https://attack.mitre.org/techniques/T1003/001/"},
			Limitations:  []string{"Requires VBS support and compatible Windows Enterprise, Education, or Server editions."},
			SupportedOS:  winSupportedOS, MandatoryIn: winEnterpriseServerBaselines, Applicable: winAppAlways,
			Evaluate: winEvalBool("win.boot.credential_guard_running", true),
		},
		{
			ID: "LASA-WIN-BOOT-006", Version: "1", Domain: "win-platform", Severity: "high",
			Title:        "System Guard Secure Launch (DRTM) is enabled",
			Expected:     "win.boot.secure_launch_enabled = true",
			Explanation:  "System Guard Secure Launch uses Dynamic Root of Trust for Measurement (DRTM) to boot Windows into a verified state independent of firmware vulnerabilities.",
			Impact:       "Without DRTM, compromised system firmware can subvert early boot measurements and kernel initialization.",
			Remediation:  "Enable System Guard Secure Launch via Device Guard Group Policy on hardware supporting Intel TXT/Boot Guard or AMD SKINIT.",
			Verification: "Get-CimInstance -ClassName Win32_DeviceGuard -Namespace root\\Microsoft\\Windows\\DeviceGuard | Select-Object SecurityServicesRunning",
			References:   []string{"https://learn.microsoft.com/en-us/windows/security/hardware-security/system-guard-secure-launch-and-smm-protection"},
			Limitations:  []string{"Requires Secured-core PC or server hardware with DRTM chipset support."},
			SupportedOS:  winSupportedOS, MandatoryIn: winHighSecBaselines, Applicable: winAppAlways,
			Evaluate: winEvalBool("win.boot.secure_launch_enabled", true),
		},
		{
			ID: "LASA-WIN-BOOT-007", Version: "1", Domain: "win-platform", Severity: "high",
			Title:        "LSA Protection (RunAsPPL) boot-time UEFI lock is enabled",
			Expected:     "win.boot.lsa_ppl_boot_enabled = true",
			Explanation:  "Configuring RunAsPPL with UEFI lock prevents administrative tampering with LSA protection settings across reboots.",
			Impact:       "Without UEFI-locked LSA Protection, an attacker with registry write access can disable RunAsPPL and dump LSASS after a reboot.",
			Remediation:  "Set HKLM\\SYSTEM\\CurrentControlSet\\Control\\Lsa\\RunAsPPL = 1 (with UEFI lock via Group Policy/MDM where supported).",
			Verification: "Get-ItemProperty -Path HKLM:\\SYSTEM\\CurrentControlSet\\Control\\Lsa -Name RunAsPPL, RunAsPPLBoot",
			References:   []string{"https://learn.microsoft.com/en-us/windows-server/security/credentials-protection-and-management/configuring-additional-lsa-protection"},
			Limitations:  []string{"Non-Microsoft LSA plugins must be properly signed to load under Protected Process Light."},
			SupportedOS:  winSupportedOS, MandatoryIn: winEnterpriseServerBaselines, Applicable: winAppAlways,
			Evaluate: winEvalBool("win.boot.lsa_ppl_boot_enabled", true),
		},
		{
			ID: "LASA-WIN-BOOT-008", Version: "1", Domain: "win-platform", Severity: "medium",
			Title:        "Kernel DMA Protection is active",
			Expected:     "win.boot.kernel_dma_protection = true",
			Explanation:  "Kernel DMA Protection uses hardware IOMMU remapping to prevent hot-plugged Thunderbolt and external PCIe peripherals from reading host memory.",
			Impact:       "Without Kernel DMA Protection, physical access to external PCIe/Thunderbolt ports allows direct memory extraction including encryption keys.",
			Remediation:  "Enable IOMMU / Intel VT-d / AMD-Vi in UEFI firmware and verify Kernel DMA Protection status in msinfo32.",
			Verification: "(Get-CimInstance -ClassName Win32_ComputerSystem).HypervisorPresent; msinfo32 /report",
			References:   []string{"https://learn.microsoft.com/en-us/windows/security/hardware-security/kernel-dma-protection-for-thunderbolt"},
			Limitations:  []string{"Requires firmware ACPI DMAR/IVRS tables and external PCIe/Thunderbolt port DMA remapping support."},
			SupportedOS:  winSupportedOS, MandatoryIn: winManagedWorkstationBaselines, Applicable: winAppAlways,
			Evaluate: winEvalBool("win.boot.kernel_dma_protection", true),
		},
		{
			ID: "LASA-WIN-BOOT-009", Version: "1", Domain: "win-platform", Severity: "high",
			Title:        "Boot Configuration Data disables driver test signing mode",
			Expected:     "win.boot.testsigning_disabled = true",
			Explanation:  "Test signing mode permits loading self-signed kernel-mode drivers, bypassing Windows production driver signature verification.",
			Impact:       "With testsigning enabled, attackers can load malicious unsigned or self-signed kernel rootkits with ease.",
			Remediation:  "Run 'bcdedit /set testsigning off' from an elevated prompt and reboot.",
			Verification: "bcdedit /enum {current} | findstr /i testsigning",
			References:   []string{"https://learn.microsoft.com/en-us/windows-hardware/drivers/install/the-testsigning-boot-configuration-option", "https://attack.mitre.org/techniques/T1553/006/"},
			Limitations:  []string{"Requires elevated privileges to inspect live BCD store entries."},
			SupportedOS:  winSupportedOS, MandatoryIn: winAllBaselines, Applicable: winAppAlways,
			Evaluate: winEvalBool("win.boot.testsigning_disabled", true),
		},
		{
			ID: "LASA-WIN-BOOT-010", Version: "1", Domain: "win-platform", Severity: "high",
			Title:        "Boot Configuration Data disables kernel debugging",
			Expected:     "win.boot.debug_disabled = true",
			Explanation:  "Active kernel debugging weakens boot integrity, disables certain VBS protections, and exposes low-level kernel control interfaces.",
			Impact:       "Kernel debugging allows arbitrary ring-0 inspection and modification and degrades hardware-backed security boundaries.",
			Remediation:  "Run 'bcdedit /debug off' from an elevated prompt and reboot.",
			Verification: "bcdedit /enum {current} | findstr /i debug",
			References:   []string{"https://learn.microsoft.com/en-us/windows-hardware/drivers/devtest/bcdedit--debug"},
			Limitations:  []string{"Dedicated kernel driver development hosts should be isolated from production credentials."},
			SupportedOS:  winSupportedOS, MandatoryIn: winAllBaselines, Applicable: winAppAlways,
			Evaluate: winEvalBool("win.boot.debug_disabled", true),
		},
		{
			ID: "LASA-WIN-BOOT-011", Version: "1", Domain: "win-platform", Severity: "high",
			Title:        "Early Launch Anti-Malware (ELAM) boot-start driver policy blocks bad and unknown drivers",
			Expected:     "win.boot.elam_policy_hardened = true",
			Explanation:  "ELAM evaluates boot-start drivers before third-party kernel modules initialize, stopping malicious boot-time drivers.",
			Impact:       "Permissive ELAM driver initialization policies allow known-bad or unverified boot-start drivers to load into the kernel.",
			Remediation:  "Configure 'Boot-Start Driver Initialization Policy' to 'Good and unknown' or 'Good only' via Group Policy.",
			Verification: "Get-ItemProperty -Path HKLM:\\SYSTEM\\CurrentControlSet\\Policies\\EarlyLaunch -Name DriverLoadPolicy",
			References:   []string{"https://learn.microsoft.com/en-us/windows-hardware/drivers/install/early-launch-antimalware"},
			Limitations:  []string{"Setting 'Good only' requires verifying all legitimate storage and virtualization boot drivers are classified by ELAM."},
			SupportedOS:  winSupportedOS, MandatoryIn: winEnterpriseServerBaselines, Applicable: winAppAlways,
			Evaluate: winEvalBool("win.boot.elam_policy_hardened", true),
		},
		{
			ID: "LASA-WIN-BOOT-012", Version: "1", Domain: "win-platform", Severity: "medium",
			Title:        "Fast Startup (Hiberboot) is disabled",
			Expected:     "win.boot.fast_startup_disabled = true",
			Explanation:  "Fast Startup hibernates the kernel session across shutdowns, which can defer pending security updates, Group Policy refreshes, and kernel state resets.",
			Impact:       "Stale kernel sessions can delay patch activation and retain unrefreshed system security state across power cycles.",
			Remediation:  "Set HKLM\\SYSTEM\\CurrentControlSet\\Control\\Session Manager\\Power\\HiberbootEnabled = 0 via Group Policy.",
			Verification: "Get-ItemProperty -Path 'HKLM:\\SYSTEM\\CurrentControlSet\\Control\\Session Manager\\Power' -Name HiberbootEnabled",
			References:   []string{"https://learn.microsoft.com/en-us/windows/win32/power/system-power-states"},
			Limitations:  []string{"Applies primarily to client systems where Hiberboot is enabled by default."},
			SupportedOS:  winSupportedOS, MandatoryIn: winManagedWorkstationBaselines, Applicable: winAppAlways,
			Evaluate: winEvalBool("win.boot.fast_startup_disabled", true),
		},
		{
			ID: "LASA-WIN-BOOT-013", Version: "1", Domain: "win-platform", Severity: "high",
			Title:        "Windows operating system release is within Microsoft support lifecycle",
			Expected:     "win.boot.os_supported = true",
			Explanation:  "Running a supported Windows release ensures timely delivery of monthly security updates and vulnerability mitigations.",
			Impact:       "End-of-life Windows editions no longer receive security patches, leaving publicly known vulnerabilities permanently exploitable.",
			Remediation:  "Upgrade to a currently serviced Windows 11, Windows 10 ESU/LTSC, or Windows Server release.",
			Verification: "Get-ComputerInfo | Select-Object WindowsProductName, WindowsVersion, OsBuildNumber",
			References:   []string{"https://learn.microsoft.com/en-us/lifecycle/products/"},
			Limitations:  []string{"Lifecycle evaluation relies on the build-to-support table bundled with the scanner."},
			SupportedOS:  winSupportedOS, MandatoryIn: winAllBaselines, Applicable: winAppAlways,
			Evaluate: winEvalBool("win.boot.os_supported", true),
		},
		{
			ID: "LASA-WIN-BOOT-014", Version: "1", Domain: "win-platform", Severity: "high",
			Title:        "Latest Windows security update was installed within 35 days",
			Expected:     "win.boot.patch_age_days <= 35",
			Explanation:  "Microsoft publishes monthly Patch Tuesday cumulative security updates; patching within 35 days keeps systems current with monthly releases.",
			Impact:       "Delayed patching leaves systems exposed to actively exploited kernel, browser, and network service vulnerabilities.",
			Remediation:  "Install the latest Windows cumulative security update via Windows Update, WSUS, or Intune and reboot.",
			Verification: "Get-HotFix | Sort-Object InstalledOn -Descending | Select-Object -First 5",
			References:   []string{"https://msrc.microsoft.com/update-guide/"},
			Limitations:  []string{"Offline/air-gapped systems should sync WSUS catalogs regularly to maintain patch currency."},
			SupportedOS:  winSupportedOS, MandatoryIn: winAllBaselines, Applicable: winAppAlways,
			Evaluate: winEvalMaxInt("win.boot.patch_age_days", 35),
		},
		{
			ID: "LASA-WIN-BOOT-015", Version: "1", Domain: "win-platform", Severity: "medium",
			Title:        "BitLocker pre-boot authentication or TPM key protection is configured",
			Expected:     "win.boot.bitlocker_preboot_protected = true",
			Explanation:  "Pre-boot authentication (TPM+PIN or verified TPM platform validation profile) protects sealed disk keys against physical offline tampering.",
			Impact:       "Weak pre-boot key protection increases exposure to cold-boot or physical bus snooping attacks on portable endpoints.",
			Remediation:  "Enable 'Require additional authentication at startup' in BitLocker Group Policy and configure TPM or TPM+PIN protectors.",
			Verification: "manage-bde -protectors -get C:",
			References:   []string{"https://learn.microsoft.com/en-us/windows/security/operating-system-security/data-protection/bitlocker/"},
			Limitations:  []string{"Unattended servers typically use TPM-only sealing rather than interactive pre-boot PIN."},
			SupportedOS:  winSupportedOS, MandatoryIn: winManagedWorkstationBaselines, Applicable: winAppAlways,
			Evaluate: winEvalBool("win.boot.bitlocker_preboot_protected", true),
		},
		{
			ID: "LASA-WIN-BOOT-016", Version: "1", Domain: "win-platform", Severity: "medium",
			Title:        "Firmware SMM protection and hardware-enforced stack protection are enabled",
			Expected:     "win.boot.smm_mitigation_enabled = true",
			Explanation:  "System Management Mode (SMM) firmware protection and Kernel-mode Hardware-enforced Stack Protection (CET) guard against firmware and ROP kernel attacks.",
			Impact:       "Without SMM isolation and hardware shadow stacks, firmware or kernel control-flow hijacks face fewer architectural barriers.",
			Remediation:  "Use Secured-core hardware with updated BIOS/UEFI firmware and enable Kernel-mode Hardware-enforced Stack Protection in Core Isolation.",
			Verification: "Get-CimInstance -ClassName Win32_DeviceGuard -Namespace root\\Microsoft\\Windows\\DeviceGuard | Select-Object SecurityServicesRunning",
			References:   []string{"https://learn.microsoft.com/en-us/windows/security/hardware-security/system-guard-secure-launch-and-smm-protection"},
			Limitations:  []string{"Requires Intel CET or AMD Shadow Stack CPU support and compatible firmware."},
			SupportedOS:  winSupportedOS, MandatoryIn: winHighSecBaselines, Applicable: winAppAlways,
			Evaluate: winEvalBool("win.boot.smm_mitigation_enabled", true),
		},

		// =====================================================================
		// 2. ACCOUNTS, PASSWORDS, UAC & USER RIGHTS (win-accounts: 22 controls)
		// =====================================================================
		{
			ID: "LASA-WIN-ACCT-001", Version: "1", Domain: "win-accounts", Severity: "high",
			Title:        "Built-in Administrator account (RID 500) is renamed",
			Expected:     "win.acct.builtin_admin_name != Administrator",
			Explanation:  "Renaming the default RID 500 Administrator account complicates automated credential-stuffing and brute-force attacks targeting the default name.",
			Impact:       "Leaving the default 'Administrator' username makes local privileged account targeting predictable across hosts.",
			Remediation:  "Configure Security Policy 'Accounts: Rename administrator account' via Group Policy or Rename-LocalUser.",
			Verification: "Get-LocalUser | Where-Object { $_.SID.Value -like '*-500' } | Select-Object Name, Enabled",
			References:   []string{"https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/security-policy-settings/accounts-rename-administrator-account"},
			Limitations:  []string{"Attackers who enumerate SAM/SIDs locally can still identify RID 500; pair with LAPS and account disablement."},
			SupportedOS:  winSupportedOS, MandatoryIn: winAllBaselines, Applicable: winAppAlways,
			Evaluate: winEvalNotEq("win.acct.builtin_admin_name", "Administrator"),
		},
		{
			ID: "LASA-WIN-ACCT-002", Version: "1", Domain: "win-accounts", Severity: "high",
			Title:        "Built-in Administrator account (RID 500) is disabled",
			Expected:     "win.acct.builtin_admin_disabled = true",
			Explanation:  "Disabling the built-in RID 500 Administrator account eliminates an always-present local privileged target where dedicated LAPS or named accounts are used.",
			Impact:       "An enabled RID 500 account cannot be locked out by default lockout policies unless specifically configured, raising brute-force exposure.",
			Remediation:  "Disable the built-in Administrator account via 'Accounts: Administrator account status = Disabled' once an alternative LAPS-managed admin account exists.",
			Verification: "Get-LocalUser | Where-Object { $_.SID.Value -like '*-500' } | Select-Object Name, Enabled",
			References:   []string{"https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/security-policy-settings/accounts-administrator-account-status"},
			Limitations:  []string{"Ensure another administrative recovery account or LAPS-managed account is operational before disabling RID 500."},
			SupportedOS:  winSupportedOS, MandatoryIn: winEnterpriseServerBaselines, Applicable: winAppAlways,
			Evaluate: winEvalBool("win.acct.builtin_admin_disabled", true),
		},
		{
			ID: "LASA-WIN-ACCT-003", Version: "1", Domain: "win-accounts", Severity: "critical",
			Title:        "Built-in Guest account (RID 501) is disabled",
			Expected:     "win.acct.guest_disabled = true",
			Explanation:  "The built-in Guest account permits unauthenticated or low-accountability local and network access when enabled.",
			Impact:       "An active Guest account bypasses individual user authentication and weakens audit attribution.",
			Remediation:  "Set Security Policy 'Accounts: Guest account status' to Disabled or run 'Disable-LocalUser -Name Guest'.",
			Verification: "Get-LocalUser | Where-Object { $_.SID.Value -like '*-501' } | Select-Object Name, Enabled",
			References:   []string{"https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/security-policy-settings/accounts-guest-account-status"},
			Limitations:  []string{"Checks local SAM RID 501 state."},
			SupportedOS:  winSupportedOS, MandatoryIn: winAllBaselines, Applicable: winAppAlways,
			Evaluate: winEvalBool("win.acct.guest_disabled", true),
		},
		{
			ID: "LASA-WIN-ACCT-004", Version: "1", Domain: "win-accounts", Severity: "high",
			Title:        "Local Administrators group membership is minimized",
			Expected:     "win.acct.local_admin_count <= 3",
			Explanation:  "Limiting direct members of the local Administrators group enforces least privilege and constrains lateral movement.",
			Impact:       "Excessive local administrators increase the blast radius of endpoint compromise and credential harvesting.",
			Remediation:  "Remove unnecessary accounts from the local Administrators group and manage membership centrally with Restricted Groups or Group Policy Preferences.",
			Verification: "Get-LocalGroupMember -SID S-1-5-32-544",
			References:   []string{"https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/plan/security-best-practices/implementing-least-privilege-administrative-models"},
			Limitations:  []string{"Nested domain group expansion requires domain controller connectivity."},
			SupportedOS:  winSupportedOS, MandatoryIn: winAllBaselines, Applicable: winAppAlways,
			Evaluate: winEvalMaxInt("win.acct.local_admin_count", 3),
		},
		{
			ID: "LASA-WIN-ACCT-005", Version: "1", Domain: "win-accounts", Severity: "high",
			Title:        "Password complexity requirements are enabled",
			Expected:     "win.acct.password_complexity = true",
			Explanation:  "Password complexity prevents trivial single-character-class passwords and disallows embedding the user account name.",
			Impact:       "Weak local or domain passwords are rapidly recovered by offline hash cracking and online password spraying.",
			Remediation:  "Enable 'Password must meet complexity requirements' under Computer Configuration > Windows Settings > Security Settings > Account Policies > Password Policy.",
			Verification: "secedit /export /cfg %TEMP%\\secpol.cfg && findstr /i PasswordComplexity %TEMP%\\secpol.cfg",
			References:   []string{"https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/security-policy-settings/password-must-meet-complexity-requirements"},
			Limitations:  []string{"Passwordless FIDO2/Windows Hello for Business deployments provide stronger protection than passwords alone."},
			SupportedOS:  winSupportedOS, MandatoryIn: winAllBaselines, Applicable: winAppAlways,
			Evaluate: winEvalBool("win.acct.password_complexity", true),
		},
		{
			ID: "LASA-WIN-ACCT-006", Version: "1", Domain: "win-accounts", Severity: "high",
			Title:        "Minimum password length is at least 14 characters",
			Expected:     "win.acct.min_password_length >= 14",
			Explanation:  "Longer passwords substantially increase entropy against modern GPU-accelerated NTLM and Kerberos cracking.",
			Impact:       "Short passwords can be brute-forced offline in hours when hashes are exposed.",
			Remediation:  "Set 'Minimum password length' to 14 or more characters in Local/Domain Security Policy.",
			Verification: "net accounts",
			References:   []string{"https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/security-policy-settings/minimum-password-length", "https://pages.nist.gov/800-63-3/sp800-63b.html"},
			Limitations:  []string{"Fine-Grained Password Policies in Active Directory may apply stricter rules per group."},
			SupportedOS:  winSupportedOS, MandatoryIn: winAllBaselines, Applicable: winAppAlways,
			Evaluate: winEvalMinInt("win.acct.min_password_length", 14),
		},
		{
			ID: "LASA-WIN-ACCT-007", Version: "1", Domain: "win-accounts", Severity: "medium",
			Title:        "Maximum password age is bounded (1 to 365 days)",
			Expected:     "win.acct.max_password_age_days between 1 and 365",
			Explanation:  "Bounding maximum password age ensures forgotten local credentials do not persist indefinitely without rotation.",
			Impact:       "Non-expiring passwords allow compromised credentials to remain valid indefinitely unless manually revoked.",
			Remediation:  "Configure 'Maximum password age' between 1 and 365 days (or manage local admin rotation via Windows LAPS).",
			Verification: "net accounts",
			References:   []string{"https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/security-policy-settings/maximum-password-age"},
			Limitations:  []string{"NIST SP 800-63B favors long passwords, MFA, and compromise-triggered rotation over frequent forced rotation."},
			SupportedOS:  winSupportedOS, MandatoryIn: winEnterpriseServerBaselines, Applicable: winAppAlways,
			Evaluate: winEvalRangeInt("win.acct.max_password_age_days", 1, 365),
		},
		{
			ID: "LASA-WIN-ACCT-008", Version: "1", Domain: "win-accounts", Severity: "medium",
			Title:        "Minimum password age is at least 1 day",
			Expected:     "win.acct.min_password_age_days >= 1",
			Explanation:  "Enforcing a minimum password age prevents users from rapidly cycling through password history to reuse a previous password.",
			Impact:       "A minimum password age of 0 renders password history controls trivially bypassable.",
			Remediation:  "Set 'Minimum password age' to at least 1 day in Account Policies > Password Policy.",
			Verification: "net accounts",
			References:   []string{"https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/security-policy-settings/minimum-password-age"},
			Limitations:  []string{"Administrators can still reset passwords immediately during incident response."},
			SupportedOS:  winSupportedOS, MandatoryIn: winAllBaselines, Applicable: winAppAlways,
			Evaluate: winEvalMinInt("win.acct.min_password_age_days", 1),
		},
		{
			ID: "LASA-WIN-ACCT-009", Version: "1", Domain: "win-accounts", Severity: "medium",
			Title:        "Password history remembers at least 24 previous passwords",
			Expected:     "win.acct.password_history_size >= 24",
			Explanation:  "Enforcing password history prevents immediate reuse of previously rotated credentials.",
			Impact:       "Short or disabled password history lets users cycle back to exposed passwords.",
			Remediation:  "Set 'Enforce password history' to 24 passwords remembered in Account Policies > Password Policy.",
			Verification: "net accounts",
			References:   []string{"https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/security-policy-settings/enforce-password-history"},
			Limitations:  []string{"Applies to local SAM or domain password changes handled by Windows."},
			SupportedOS:  winSupportedOS, MandatoryIn: winAllBaselines, Applicable: winAppAlways,
			Evaluate: winEvalMinInt("win.acct.password_history_size", 24),
		},
		{
			ID: "LASA-WIN-ACCT-010", Version: "1", Domain: "win-accounts", Severity: "high",
			Title:        "Account lockout threshold is configured (1 to 10 invalid attempts)",
			Expected:     "win.acct.lockout_threshold between 1 and 10",
			Explanation:  "Limiting consecutive failed logon attempts throttles online brute-force and password-spraying attacks.",
			Impact:       "Without an account lockout threshold, attackers can execute unlimited online password guesses against local and network logon interfaces.",
			Remediation:  "Set 'Account lockout threshold' between 5 and 10 invalid logon attempts under Account Lockout Policy.",
			Verification: "net accounts",
			References:   []string{"https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/security-policy-settings/account-lockout-threshold", "https://attack.mitre.org/techniques/T1110/"},
			Limitations:  []string{"Thresholds below 5 may increase accidental lockouts on shared devices."},
			SupportedOS:  winSupportedOS, MandatoryIn: winAllBaselines, Applicable: winAppAlways,
			Evaluate: winEvalRangeInt("win.acct.lockout_threshold", 1, 10),
		},
		{
			ID: "LASA-WIN-ACCT-011", Version: "1", Domain: "win-accounts", Severity: "medium",
			Title:        "Account lockout duration is at least 15 minutes",
			Expected:     "win.acct.lockout_duration_mins >= 15",
			Explanation:  "A minimum 15-minute lockout duration slows automated password guessing while allowing recovery without permanent denial of service.",
			Impact:       "Very short lockout durations permit rapid repeated online brute-force cycles.",
			Remediation:  "Set 'Account lockout duration' to 15 minutes or greater in Account Lockout Policy.",
			Verification: "net accounts",
			References:   []string{"https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/security-policy-settings/account-lockout-duration"},
			Limitations:  []string{"Requires Account lockout threshold > 0 to take effect."},
			SupportedOS:  winSupportedOS, MandatoryIn: winAllBaselines, Applicable: winAppAlways,
			Evaluate: winEvalMinInt("win.acct.lockout_duration_mins", 15),
		},
		{
			ID: "LASA-WIN-ACCT-012", Version: "1", Domain: "win-accounts", Severity: "medium",
			Title:        "Account lockout observation window is at least 15 minutes",
			Expected:     "win.acct.lockout_window_mins >= 15",
			Explanation:  "Maintaining the bad-password counter for at least 15 minutes prevents slow-rate brute-force resets.",
			Impact:       "A short reset counter window lets attackers space guesses apart to stay under the lockout threshold.",
			Remediation:  "Set 'Reset account lockout counter after' to 15 minutes or greater in Account Lockout Policy.",
			Verification: "net accounts",
			References:   []string{"https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/security-policy-settings/reset-account-lockout-counter-after"},
			Limitations:  []string{"Must be less than or equal to Account lockout duration."},
			SupportedOS:  winSupportedOS, MandatoryIn: winAllBaselines, Applicable: winAppAlways,
			Evaluate: winEvalMinInt("win.acct.lockout_window_mins", 15),
		},
		{
			ID: "LASA-WIN-ACCT-013", Version: "1", Domain: "win-accounts", Severity: "critical",
			Title:        "Local accounts with blank passwords are restricted to console logon only",
			Expected:     "win.acct.limit_blank_password_use = true",
			Explanation:  "LimitBlankPasswordUse prevents any local account with an empty password from authenticating remotely over SMB, RDP, or WinRM.",
			Impact:       "Disabling LimitBlankPasswordUse allows remote unauthenticated network logon if any local account lacks a password.",
			Remediation:  "Set HKLM\\SYSTEM\\CurrentControlSet\\Control\\Lsa\\LimitBlankPasswordUse = 1 via Group Policy.",
			Verification: "Get-ItemProperty -Path HKLM:\\SYSTEM\\CurrentControlSet\\Control\\Lsa -Name LimitBlankPasswordUse",
			References:   []string{"https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/security-policy-settings/accounts-limit-local-account-use-of-blank-passwords-to-console-logon-only"},
			Limitations:  []string{"Does not substitute for ensuring every active local account has a strong password."},
			SupportedOS:  winSupportedOS, MandatoryIn: winAllBaselines, Applicable: winAppAlways,
			Evaluate: winEvalBool("win.acct.limit_blank_password_use", true),
		},
		{
			ID: "LASA-WIN-ACCT-014", Version: "1", Domain: "win-accounts", Severity: "critical",
			Title:        "User Account Control (UAC) Admin Approval Mode is enabled",
			Expected:     "win.acct.uac_enable_lua = true",
			Explanation:  "EnableLUA ensures administrators run standard applications with a filtered non-elevated token until explicit elevation occurs.",
			Impact:       "Disabling UAC causes every user process, browser, and document reader run by an administrator to execute with full administrative privileges.",
			Remediation:  "Set HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\System\\EnableLUA = 1 and reboot.",
			Verification: "Get-ItemProperty -Path HKLM:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\System -Name EnableLUA",
			References:   []string{"https://learn.microsoft.com/en-us/windows/security/application-security/application-control/user-account-control/settings-and-configuration", "https://attack.mitre.org/techniques/T1548/002/"},
			Limitations:  []string{"UAC is a defense-in-depth privilege separation control, not a hard security boundary for local admins."},
			SupportedOS:  winSupportedOS, MandatoryIn: winAllBaselines, Applicable: winAppAlways,
			Evaluate: winEvalBool("win.acct.uac_enable_lua", true),
		},
		{
			ID: "LASA-WIN-ACCT-015", Version: "1", Domain: "win-accounts", Severity: "high",
			Title:        "UAC prompts administrators for consent or credentials on the secure desktop",
			Expected:     "win.acct.uac_consent_prompt_admin in [1, 2]",
			Explanation:  "ConsentPromptBehaviorAdmin=1 (prompt for credentials on secure desktop) or 2 (prompt for consent on secure desktop) prevents silent elevation.",
			Impact:       "Setting ConsentPromptBehaviorAdmin to 0 (elevate without prompting) allows malware to obtain administrative privileges silently.",
			Remediation:  "Set HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\System\\ConsentPromptBehaviorAdmin to 2 (or 1 for credential re-entry).",
			Verification: "Get-ItemProperty -Path HKLM:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\System -Name ConsentPromptBehaviorAdmin",
			References:   []string{"https://learn.microsoft.com/en-us/windows/security/application-security/application-control/user-account-control/settings-and-configuration"},
			Limitations:  []string{"Requires EnableLUA = 1 to be active."},
			SupportedOS:  winSupportedOS, MandatoryIn: winAllBaselines, Applicable: winAppAlways,
			Evaluate: winEvalOneOf("win.acct.uac_consent_prompt_admin", "1", "2"),
		},
		{
			ID: "LASA-WIN-ACCT-016", Version: "1", Domain: "win-accounts", Severity: "high",
			Title:        "UAC switches to the secure desktop when prompting for elevation",
			Expected:     "win.acct.uac_prompt_secure_desktop = true",
			Explanation:  "PromptOnSecureDesktop isolates elevation prompts on the Winlogon desktop so non-elevated processes cannot spoof UI or inject synthetic clicks.",
			Impact:       "Disabling the secure desktop permits user-mode shatter/UI-automation attacks against UAC confirmation dialogs.",
			Remediation:  "Set HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\System\\PromptOnSecureDesktop = 1.",
			Verification: "Get-ItemProperty -Path HKLM:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\System -Name PromptOnSecureDesktop",
			References:   []string{"https://learn.microsoft.com/en-us/windows/security/application-security/application-control/user-account-control/settings-and-configuration"},
			Limitations:  []string{"Remote assistance tools may require elevated sessions to interact with secure desktop prompts."},
			SupportedOS:  winSupportedOS, MandatoryIn: winAllBaselines, Applicable: winAppAlways,
			Evaluate: winEvalBool("win.acct.uac_prompt_secure_desktop", true),
		},
		{
			ID: "LASA-WIN-ACCT-017", Version: "1", Domain: "win-accounts", Severity: "high",
			Title:        "UAC Admin Approval Mode is enforced for the built-in Administrator account",
			Expected:     "win.acct.uac_filter_admin_token = true",
			Explanation:  "FilterAdministratorToken places the built-in RID 500 Administrator account under split-token UAC elevation rather than running unconditionally elevated.",
			Impact:       "Without FilterAdministratorToken, interactive sessions under RID 500 run all user apps with unrestricted administrative tokens.",
			Remediation:  "Set HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\System\\FilterAdministratorToken = 1.",
			Verification: "Get-ItemProperty -Path HKLM:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\System -Name FilterAdministratorToken",
			References:   []string{"https://learn.microsoft.com/en-us/windows/security/application-security/application-control/user-account-control/settings-and-configuration"},
			Limitations:  []string{"Applies only when interactive logon occurs with the RID 500 account."},
			SupportedOS:  winSupportedOS, MandatoryIn: winAllBaselines, Applicable: winAppAlways,
			Evaluate: winEvalBool("win.acct.uac_filter_admin_token", true),
		},
		{
			ID: "LASA-WIN-ACCT-018", Version: "1", Domain: "win-accounts", Severity: "medium",
			Title:        "UAC validates cryptographic signatures on executables requesting elevation",
			Expected:     "win.acct.uac_validate_admin_signatures = true",
			Explanation:  "ValidateAdminCodeSignatures enforces PKI Authenticode signature validation before granting elevation to interactive applications.",
			Impact:       "Allowing unsigned executables to elevate increases exposure to trojanized installers and untrusted administrative tools.",
			Remediation:  "Set HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\System\\ValidateAdminCodeSignatures = 1 where signed tooling is standardized.",
			Verification: "Get-ItemProperty -Path HKLM:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\System -Name ValidateAdminCodeSignatures",
			References:   []string{"https://learn.microsoft.com/en-us/windows/security/application-security/application-control/user-account-control/settings-and-configuration"},
			Limitations:  []string{"Internal unsigned administrative scripts or utilities must be signed with an internal code-signing certificate first."},
			SupportedOS:  winSupportedOS, MandatoryIn: winHighSecBaselines, Applicable: winAppAlways,
			Evaluate: winEvalBool("win.acct.uac_validate_admin_signatures", true),
		},
		{
			ID: "LASA-WIN-ACCT-019", Version: "1", Domain: "win-accounts", Severity: "high",
			Title:        "Windows LAPS manages local administrator password rotation",
			Expected:     "win.acct.laps_enabled = true",
			Explanation:  "Windows LAPS automatically generates unique, rotated local administrator passwords backed up encrypted to Active Directory or Microsoft Entra ID.",
			Impact:       "Shared static local administrator passwords across endpoints enable pass-the-hash lateral movement across an entire fleet.",
			Remediation:  "Enable Windows LAPS via Group Policy or Intune and configure encrypted password backup and regular rotation intervals.",
			Verification: "Get-LapsPolicy",
			References:   []string{"https://learn.microsoft.com/en-us/windows-server/identity/laps/laps-overview", "https://attack.mitre.org/techniques/T1550/002/"},
			Limitations:  []string{"Requires domain-joined or Microsoft Entra-joined management infrastructure."},
			SupportedOS:  winSupportedOS, MandatoryIn: winEnterpriseServerBaselines, Applicable: winAppAlways,
			Evaluate: winEvalBool("win.acct.laps_enabled", true),
		},
		{
			ID: "LASA-WIN-ACCT-020", Version: "1", Domain: "win-accounts", Severity: "critical",
			Title:        "SeDebugPrivilege and SeTcbPrivilege are restricted to authorized system principals",
			Expected:     "win.acct.excessive_debug_tcb_principals = 0",
			Explanation:  "SeDebugPrivilege allows inspecting and modifying any process memory (including LSASS), and SeTcbPrivilege grants full operating system trust.",
			Impact:       "Granting SeDebugPrivilege or SeTcbPrivilege to non-administrative users enables immediate privilege escalation to SYSTEM.",
			Remediation:  "Restrict 'Debug programs' to Administrators (or empty on high-security hosts) and 'Act as part of the operating system' to no user accounts.",
			Verification: "secedit /export /cfg %TEMP%\\ur.cfg && findstr /i \"SeDebugPrivilege SeTcbPrivilege\" %TEMP%\\ur.cfg",
			References:   []string{"https://learn.microsoft.com/en-us/windows/security/threat-protection/security-policy-settings/user-rights-assignment", "https://attack.mitre.org/techniques/T1134/"},
			Limitations:  []string{"Inspecting Local Security Policy user rights assignments requires elevated privileges."},
			SupportedOS:  winSupportedOS, MandatoryIn: winAllBaselines, Applicable: winAppAlways,
			Evaluate: winEvalZero("win.acct.excessive_debug_tcb_principals"),
		},
		{
			ID: "LASA-WIN-ACCT-021", Version: "1", Domain: "win-accounts", Severity: "high",
			Title:        "SeImpersonatePrivilege and SeAssignPrimaryTokenPrivilege are restricted to approved principals",
			Expected:     "win.acct.excessive_impersonate_principals = 0",
			Explanation:  "Token impersonation privileges allow service accounts to elevate to SYSTEM via named pipe or COM token impersonation attacks.",
			Impact:       "Assigning SeImpersonatePrivilege or SeAssignPrimaryTokenPrivilege to untrusted accounts permits trivial local privilege escalation.",
			Remediation:  "Limit 'Impersonate a client after authentication' and 'Replace a process level token' strictly to Administrators, LOCAL SERVICE, NETWORK SERVICE, and SERVICE.",
			Verification: "secedit /export /cfg %TEMP%\\ur.cfg && findstr /i \"SeImpersonatePrivilege SeAssignPrimaryTokenPrivilege\" %TEMP%\\ur.cfg",
			References:   []string{"https://learn.microsoft.com/en-us/windows/security/threat-protection/security-policy-settings/impersonate-a-client-after-authentication", "https://attack.mitre.org/techniques/T1134/001/"},
			Limitations:  []string{"IIS Application Pools and SQL Server services require careful review before modifying default service SID grants."},
			SupportedOS:  winSupportedOS, MandatoryIn: winAllBaselines, Applicable: winAppAlways,
			Evaluate: winEvalZero("win.acct.excessive_impersonate_principals"),
		},
		{
			ID: "LASA-WIN-ACCT-022", Version: "1", Domain: "win-accounts", Severity: "high",
			Title:        "SeLoadDriver, SeBackup, SeRestore, and SeTakeOwnership rights are restricted to Administrators",
			Expected:     "win.acct.excessive_privileged_rights_count = 0",
			Explanation:  "Loading kernel drivers, bypassing NTFS ACLs for backup/restore, or taking object ownership all confer equivalent administrative control.",
			Impact:       "Non-administrative principals holding any of these rights can extract SAM/NTDS hives, overwrite system binaries, or load vulnerable drivers.",
			Remediation:  "Restrict SeLoadDriverPrivilege, SeBackupPrivilege, SeRestorePrivilege, and SeTakeOwnershipPrivilege exclusively to Administrators.",
			Verification: "secedit /export /cfg %TEMP%\\ur.cfg && findstr /i \"SeLoadDriverPrivilege SeBackupPrivilege SeRestorePrivilege SeTakeOwnershipPrivilege\" %TEMP%\\ur.cfg",
			References:   []string{"https://learn.microsoft.com/en-us/windows/security/threat-protection/security-policy-settings/user-rights-assignment"},
			Limitations:  []string{"Dedicated backup service accounts should be audited and isolated if explicitly exempted."},
			SupportedOS:  winSupportedOS, MandatoryIn: winAllBaselines, Applicable: winAppAlways,
			Evaluate: winEvalZero("win.acct.excessive_privileged_rights_count"),
		},

		// =====================================================================
		// 3. AUTHENTICATION, LSA, NTLM, KERBEROS & LDAP (win-auth: 18 controls)
		// =====================================================================
		{
			ID: "LASA-WIN-AUTH-001", Version: "1", Domain: "win-auth", Severity: "critical",
			Title:        "LAN Manager authentication level enforces NTLMv2 only and refuses LM and NTLMv1",
			Expected:     "win.auth.lm_compatibility_level >= 5",
			Explanation:  "LmCompatibilityLevel=5 forces clients to send NTLMv2 responses only and causes servers to refuse legacy LM and NTLMv1 authentication.",
			Impact:       "Accepting LM or NTLMv1 exposes credentials to rapid cryptographic key recovery and downgrade attacks.",
			Remediation:  "Set HKLM\\SYSTEM\\CurrentControlSet\\Control\\Lsa\\LmCompatibilityLevel = 5 via Group Policy.",
			Verification: "Get-ItemProperty -Path HKLM:\\SYSTEM\\CurrentControlSet\\Control\\Lsa -Name LmCompatibilityLevel",
			References:   []string{"https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/security-policy-settings/network-security-lan-manager-authentication-level", "https://attack.mitre.org/techniques/T1557/"},
			Limitations:  []string{"Legacy NAS appliances or printers that only support NTLMv1 may fail authentication until upgraded."},
			SupportedOS:  winSupportedOS, MandatoryIn: winAllBaselines, Applicable: winAppAlways,
			Evaluate: winEvalMinInt("win.auth.lm_compatibility_level", 5),
		},
		{
			ID: "LASA-WIN-AUTH-002", Version: "1", Domain: "win-auth", Severity: "critical",
			Title:        "LAN Manager password hashes are not stored on password change",
			Expected:     "win.auth.no_lm_hash = true",
			Explanation:  "NoLMHash prevents Windows from computing and storing weak DES-based LAN Manager password hashes alongside NT hashes.",
			Impact:       "Stored LM hashes split passwords into case-insensitive 7-character chunks that can be cracked in seconds.",
			Remediation:  "Set HKLM\\SYSTEM\\CurrentControlSet\\Control\\Lsa\\NoLMHash = 1 via Group Policy.",
			Verification: "Get-ItemProperty -Path HKLM:\\SYSTEM\\CurrentControlSet\\Control\\Lsa -Name NoLMHash",
			References:   []string{"https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/security-policy-settings/network-security-do-not-store-lan-manager-hash-value-on-next-password-change"},
			Limitations:  []string{"Existing accounts created before enabling NoLMHash must reset their passwords to purge old LM hashes."},
			SupportedOS:  winSupportedOS, MandatoryIn: winAllBaselines, Applicable: winAppAlways,
			Evaluate: winEvalBool("win.auth.no_lm_hash", true),
		},
		{
			ID: "LASA-WIN-AUTH-003", Version: "1", Domain: "win-auth", Severity: "high",
			Title:        "Outgoing NTLM traffic to remote servers is audited or denied",
			Expected:     "win.auth.restrict_sending_ntlm_traffic >= 1",
			Explanation:  "RestrictSendingNTLMTraffic=1 (Audit all) or 2 (Deny all) detects or blocks outbound NTLM coercion and relay attacks.",
			Impact:       "Unrestricted outbound NTLM allows malicious UNC paths or web servers to capture or relay NTLMv2 authentication material.",
			Remediation:  "Configure 'Network security: Restrict NTLM: Outgoing NTLM traffic to remote servers' to Audit all (1) or Deny all (2).",
			Verification: "Get-ItemProperty -Path HKLM:\\SYSTEM\\CurrentControlSet\\Control\\Lsa\\MSV1_0 -Name RestrictSendingNTLMTraffic",
			References:   []string{"https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/security-policy-settings/network-security-restrict-ntlm-outgoing-ntlm-traffic-to-remote-servers"},
			Limitations:  []string{"Start in Audit mode (1) before enforcing Deny all (2) to verify Kerberos coverage for internal applications."},
			SupportedOS:  winSupportedOS, MandatoryIn: winEnterpriseServerBaselines, Applicable: winAppAlways,
			Evaluate: winEvalMinInt("win.auth.restrict_sending_ntlm_traffic", 1),
		},
		{
			ID: "LASA-WIN-AUTH-004", Version: "1", Domain: "win-auth", Severity: "high",
			Title:        "Incoming NTLM traffic is restricted or audited",
			Expected:     "win.auth.restrict_receiving_ntlm_traffic >= 1",
			Explanation:  "RestrictReceivingNTLMTraffic restricts or audits inbound NTLM authentication in favor of Kerberos.",
			Impact:       "Unrestricted inbound NTLM leaves hosts susceptible to NTLM relay and pass-the-hash attacks.",
			Remediation:  "Configure 'Network security: Restrict NTLM: Incoming NTLM traffic' to Deny domain accounts (1) or Deny all accounts (2) after auditing.",
			Verification: "Get-ItemProperty -Path HKLM:\\SYSTEM\\CurrentControlSet\\Control\\Lsa\\MSV1_0 -Name RestrictReceivingNTLMTraffic",
			References:   []string{"https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/security-policy-settings/network-security-restrict-ntlm-incoming-ntlm-traffic"},
			Limitations:  []string{"Workgroup hosts without Kerberos typically retain local NTLM authentication with signing and NTLMv2."},
			SupportedOS:  winSupportedOS, MandatoryIn: winHighSecBaselines, Applicable: winAppAlways,
			Evaluate: winEvalMinInt("win.auth.restrict_receiving_ntlm_traffic", 1),
		},
		{
			ID: "LASA-WIN-AUTH-005", Version: "1", Domain: "win-auth", Severity: "critical",
			Title:        "WDigest cleartext credential caching in memory is disabled",
			Expected:     "win.auth.wdigest_use_logon_credential = 0",
			Explanation:  "Setting UseLogonCredential=0 prevents WDigest from storing plaintext user passwords inside LSASS process memory.",
			Impact:       "When UseLogonCredential=1, memory-dumping tools recover cleartext passwords directly from LSASS.",
			Remediation:  "Set HKLM\\SYSTEM\\CurrentControlSet\\Control\\SecurityProviders\\WDigest\\UseLogonCredential = 0.",
			Verification: "Get-ItemProperty -Path HKLM:\\SYSTEM\\CurrentControlSet\\Control\\SecurityProviders\\WDigest -Name UseLogonCredential",
			References:   []string{"https://learn.microsoft.com/en-us/troubleshoot/windows-server/windows-security/disable-wdigest-authentication", "https://attack.mitre.org/techniques/T1003/001/"},
			Limitations:  []string{"Explicitly configuring 0 protects against attackers toggling the key to 1 when monitored or enforced via GPO."},
			SupportedOS:  winSupportedOS, MandatoryIn: winAllBaselines, Applicable: winAppAlways,
			Evaluate: winEvalZero("win.auth.wdigest_use_logon_credential"),
		},
		{
			ID: "LASA-WIN-AUTH-006", Version: "1", Domain: "win-auth", Severity: "critical",
			Title:        "Local Security Authority (LSA) runs as Protected Process Light (RunAsPPL)",
			Expected:     "win.auth.lsa_run_as_ppl = true",
			Explanation:  "Running lsass.exe as Protected Process Light blocks non-protected administrative processes from opening memory-read handles or injecting DLLs into LSASS.",
			Impact:       "Without LSA PPL, standard user-mode credential dumpers can open lsass.exe and extract cached hashes and tickets.",
			Remediation:  "Enable Local Security Authority protection in Windows Security > Device Security > Core Isolation or set RunAsPPL = 1.",
			Verification: "Get-ItemProperty -Path HKLM:\\SYSTEM\\CurrentControlSet\\Control\\Lsa -Name RunAsPPL",
			References:   []string{"https://learn.microsoft.com/en-us/windows-server/security/credentials-protection-and-management/configuring-additional-lsa-protection", "https://attack.mitre.org/techniques/T1003/001/"},
			Limitations:  []string{"Kernel-mode drivers are not blocked by PPL alone; pair with HVCI and Vulnerable Driver Blocklist."},
			SupportedOS:  winSupportedOS, MandatoryIn: winAllBaselines, Applicable: winAppAlways,
			Evaluate: winEvalBool("win.auth.lsa_run_as_ppl", true),
		},
		{
			ID: "LASA-WIN-AUTH-007", Version: "1", Domain: "win-auth", Severity: "high",
			Title:        "Kerberos restricts encryption types to AES128/AES256 (DES and RC4 disabled)",
			Expected:     "win.auth.kerberos_aes_only = true",
			Explanation:  "Restricting Kerberos SupportedEncryptionTypes to AES128_HMAC_SHA1 and AES256_HMAC_SHA1 eliminates weak DES and RC4-HMAC ticket encryption.",
			Impact:       "Allowing RC4-HMAC simplifies offline Kerberoasting and AS-REP roasting ticket cracking.",
			Remediation:  "Configure 'Network security: Configure encryption types allowed for Kerberos' to enable AES128, AES256, and Future encryption types only.",
			Verification: "Get-ItemProperty -Path HKLM:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\System\\Kerberos\\Parameters -Name SupportedEncryptionTypes",
			References:   []string{"https://learn.microsoft.com/en-us/windows/security/threat-protection/security-policy-settings/network-security-configure-encryption-types-allowed-for-kerberos", "https://attack.mitre.org/techniques/T1558/003/"},
			Limitations:  []string{"Domain service accounts must have AES keys generated before disabling RC4 domain-wide."},
			SupportedOS:  winSupportedOS, MandatoryIn: winEnterpriseServerBaselines, Applicable: winAppAlways,
			Evaluate: winEvalBool("win.auth.kerberos_aes_only", true),
		},
		{
			ID: "LASA-WIN-AUTH-008", Version: "1", Domain: "win-auth", Severity: "high",
			Title:        "Minimum NTLM client and server session security requires NTLMv2 and 128-bit encryption",
			Expected:     "win.auth.ntlm_min_session_sec_hardened = true",
			Explanation:  "Setting NTLMMinClientSec and NTLMMinServerSec to 0x20080000 enforces NTLMv2 session security and 128-bit session key strength.",
			Impact:       "Permitting weak NTLM session security exposes authenticated RPC and SMB channels to downgrade and eavesdropping.",
			Remediation:  "Enable 'Require NTLMv2 session security' and 'Require 128-bit encryption' for both NTLM SSP-based clients and servers via Group Policy.",
			Verification: "Get-ItemProperty -Path HKLM:\\SYSTEM\\CurrentControlSet\\Control\\Lsa\\MSV1_0 -Name NtlmMinClientSec, NtlmMinServerSec",
			References:   []string{"https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/security-policy-settings/network-security-minimum-session-security-for-ntlm-ssp-based-including-secure-rpc-clients"},
			Limitations:  []string{"Applies to NTLM Security Support Provider sessions."},
			SupportedOS:  winSupportedOS, MandatoryIn: winAllBaselines, Applicable: winAppAlways,
			Evaluate: winEvalBool("win.auth.ntlm_min_session_sec_hardened", true),
		},
		{
			ID: "LASA-WIN-AUTH-009", Version: "1", Domain: "win-auth", Severity: "high",
			Title:        "LDAP client signing is required",
			Expected:     "win.auth.ldap_client_signing >= 2",
			Explanation:  "Requiring LDAP client signing (LDAPClientIntegrity=2) prevents active man-in-the-middle tampering of directory queries and responses.",
			Impact:       "Unsigned LDAP sessions allow network attackers to alter group membership or policy lookups in transit.",
			Remediation:  "Set 'Network security: LDAP client signing requirements' to Require signing (2) via Group Policy.",
			Verification: "Get-ItemProperty -Path HKLM:\\SYSTEM\\CurrentControlSet\\Services\\LDAP -Name LDAPClientIntegrity",
			References:   []string{"https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/security-policy-settings/network-security-ldap-client-signing-requirements"},
			Limitations:  []string{"Requires domain controllers and directory servers to support signed LDAP or LDAPS."},
			SupportedOS:  winSupportedOS, MandatoryIn: winEnterpriseServerBaselines, Applicable: winAppAlways,
			Evaluate: winEvalMinInt("win.auth.ldap_client_signing", 2),
		},
		{
			ID: "LASA-WIN-AUTH-010", Version: "1", Domain: "win-auth", Severity: "high",
			Title:        "LDAP server signing and LDAPS channel binding are enforced",
			Expected:     "win.auth.ldap_channel_binding_hardened = true",
			Explanation:  "Enforcing LDAP server signing and channel binding tokens (LdapEnforceChannelBinding=2) defeats NTLM-to-LDAP relay attacks.",
			Impact:       "Without LDAP signing and channel binding, attackers can relay SMB or HTTP NTLM authentication to modify Active Directory objects.",
			Remediation:  "Set LDAPServerIntegrity = 2 and LdapEnforceChannelBinding = 2 under HKLM\\SYSTEM\\CurrentControlSet\\Services\\NTDS\\Parameters on Domain Controllers.",
			Verification: "Get-ItemProperty -Path HKLM:\\SYSTEM\\CurrentControlSet\\Services\\NTDS\\Parameters -Name LDAPServerIntegrity, LdapEnforceChannelBinding",
			References:   []string{"https://support.microsoft.com/en-us/topic/2020-2023-and-2024-ldap-channel-binding-and-ldap-signing-requirements-for-windows-ef185fb8-00f7-167d-744c-f299a66fc00a"},
			Limitations:  []string{"Applies primarily to Active Directory Domain Controllers and AD LDS instances."},
			SupportedOS:  winSupportedOS, MandatoryIn: winDCBaselines, Applicable: winAppIfTrue("win.wkl.ad.is_dc", "Active Directory Domain Controller"),
			Evaluate: winEvalBool("win.auth.ldap_channel_binding_hardened", true),
		},
		{
			ID: "LASA-WIN-AUTH-011", Version: "1", Domain: "win-auth", Severity: "medium",
			Title:        "Cached domain logon credentials are limited to 4 or fewer",
			Expected:     "win.auth.cached_logons_count between 0 and 4",
			Explanation:  "Reducing CachedLogonsCount limits the number of DCC2/MSCache2 password verifiers stored in the registry for offline domain authentication.",
			Impact:       "Large logon caches retain offline-crackable domain hashes of past users and administrators who previously logged on to the host.",
			Remediation:  "Set 'Interactive logon: Number of previous logons to cache' to 4 or fewer (0 to 2 on servers) via Group Policy.",
			Verification: "Get-ItemProperty -Path 'HKLM:\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Winlogon' -Name CachedLogonsCount",
			References:   []string{"https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/security-policy-settings/interactive-logon-number-of-previous-logons-to-cache-in-case-domain-controller-is-not-available", "https://attack.mitre.org/techniques/T1003/005/"},
			Limitations:  []string{"Mobile laptops working offline require CachedLogonsCount >= 1 to sign in away from domain controllers."},
			SupportedOS:  winSupportedOS, MandatoryIn: winEnterpriseServerBaselines, Applicable: winAppAlways,
			Evaluate: winEvalRangeInt("win.auth.cached_logons_count", 0, 4),
		},
		{
			ID: "LASA-WIN-AUTH-012", Version: "1", Domain: "win-auth", Severity: "high",
			Title:        "Storage of passwords and credentials for network authentication is disabled",
			Expected:     "win.auth.disable_domain_creds = true",
			Explanation:  "DisableDomainCreds prevents Credential Manager from persistently saving domain passwords and network credentials for automatic reuse.",
			Impact:       "Saved Credential Manager secrets can be decrypted under the user's DPAPI context after endpoint compromise.",
			Remediation:  "Set HKLM\\SYSTEM\\CurrentControlSet\\Control\\Lsa\\DisableDomainCreds = 1 via Group Policy.",
			Verification: "Get-ItemProperty -Path HKLM:\\SYSTEM\\CurrentControlSet\\Control\\Lsa -Name DisableDomainCreds",
			References:   []string{"https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/security-policy-settings/network-access-do-not-allow-storage-of-passwords-and-credentials-for-network-authentication", "https://attack.mitre.org/techniques/T1555/004/"},
			Limitations:  []string{"Scheduled tasks storing explicit run-as credentials may be affected if not converted to gMSAs."},
			SupportedOS:  winSupportedOS, MandatoryIn: winEnterpriseServerBaselines, Applicable: winAppAlways,
			Evaluate: winEvalBool("win.auth.disable_domain_creds", true),
		},
		{
			ID: "LASA-WIN-AUTH-013", Version: "1", Domain: "win-auth", Severity: "high",
			Title:        "Remote credential delegation is restricted via RestrictedAdmin or Remote Credential Guard",
			Expected:     "win.auth.restricted_admin_or_rcg = true",
			Explanation:  "Restricting outbound credential delegation prevents administrative RDP or WinRM sessions from exposing reusable plaintext credentials on remote hosts.",
			Impact:       "Unrestricted credential delegation lets a compromised remote server harvest administrative credentials from incoming management sessions.",
			Remediation:  "Configure 'Restrict delegation of credentials to remote servers' via Group Policy and use Remote Credential Guard for RDP administration.",
			Verification: "Get-ItemProperty -Path HKLM:\\SOFTWARE\\Policies\\Microsoft\\Windows\\CredentialsDelegation -Name RestrictedRemoteAdministration",
			References:   []string{"https://learn.microsoft.com/en-us/windows/security/identity-protection/remote-credential-guard"},
			Limitations:  []string{"Remote Credential Guard requires Kerberos connectivity to a domain controller."},
			SupportedOS:  winSupportedOS, MandatoryIn: winEnterpriseServerBaselines, Applicable: winAppAlways,
			Evaluate: winEvalBool("win.auth.restricted_admin_or_rcg", true),
		},
		{
			ID: "LASA-WIN-AUTH-014", Version: "1", Domain: "win-auth", Severity: "high",
			Title:        "CredSSP Encryption Oracle Remediation blocks vulnerable clients",
			Expected:     "win.auth.credssp_oracle_remediation between 0 and 1",
			Explanation:  "Setting AllowEncryptionOracle to 0 (Force Updated Clients) or 1 (Mitigated) prevents CVE-2018-0886 CredSSP credential-stealing attacks over RDP and WinRM.",
			Impact:       "Setting AllowEncryptionOracle to 2 (Vulnerable) allows man-in-the-middle attackers to execute code using delegated CredSSP credentials.",
			Remediation:  "Configure 'Encryption Oracle Remediation' to Force Updated Clients (0) or Mitigated (1) via Group Policy.",
			Verification: "Get-ItemProperty -Path HKLM:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\System\\CredSSP\\Parameters -Name AllowEncryptionOracle",
			References:   []string{"https://support.microsoft.com/en-us/topic/credssp-updates-for-cve-2018-0886-52c01122-4f4c-0035-5a32-119b2c1a036c"},
			Limitations:  []string{"Force Updated Clients (0) requires all connecting RDP/WinRM clients to be patched."},
			SupportedOS:  winSupportedOS, MandatoryIn: winAllBaselines, Applicable: winAppAlways,
			Evaluate: winEvalRangeInt("win.auth.credssp_oracle_remediation", 0, 1),
		},
		{
			ID: "LASA-WIN-AUTH-015", Version: "1", Domain: "win-auth", Severity: "critical",
			Title:        "Anonymous enumeration of SAM accounts is prohibited",
			Expected:     "win.auth.restrict_anonymous_sam = true",
			Explanation:  "RestrictAnonymousSAM=1 prevents unauthenticated remote users from listing local user accounts and group names.",
			Impact:       "Anonymous SAM enumeration reveals valid usernames for targeted password spraying and social engineering.",
			Remediation:  "Set HKLM\\SYSTEM\\CurrentControlSet\\Control\\Lsa\\RestrictAnonymousSAM = 1 via Group Policy.",
			Verification: "Get-ItemProperty -Path HKLM:\\SYSTEM\\CurrentControlSet\\Control\\Lsa -Name RestrictAnonymousSAM",
			References:   []string{"https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/security-policy-settings/network-access-do-not-allow-anonymous-enumeration-of-sam-accounts"},
			Limitations:  []string{"Does not restrict authenticated domain users from querying Active Directory unless separately restricted."},
			SupportedOS:  winSupportedOS, MandatoryIn: winAllBaselines, Applicable: winAppAlways,
			Evaluate: winEvalBool("win.auth.restrict_anonymous_sam", true),
		},
		{
			ID: "LASA-WIN-AUTH-016", Version: "1", Domain: "win-auth", Severity: "high",
			Title:        "Anonymous enumeration of SAM accounts and shares is prohibited",
			Expected:     "win.auth.restrict_anonymous = true",
			Explanation:  "RestrictAnonymous=1 blocks unauthenticated enumeration of both SAM accounts and network shares.",
			Impact:       "Permitting anonymous share enumeration exposes host layout, file shares, and attack surface to unauthenticated scanners.",
			Remediation:  "Set HKLM\\SYSTEM\\CurrentControlSet\\Control\\Lsa\\RestrictAnonymous = 1 via Group Policy.",
			Verification: "Get-ItemProperty -Path HKLM:\\SYSTEM\\CurrentControlSet\\Control\\Lsa -Name RestrictAnonymous",
			References:   []string{"https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/security-policy-settings/network-access-do-not-allow-anonymous-enumeration-of-sam-accounts-and-shares"},
			Limitations:  []string{"Legacy trusts with pre-Windows 2000 domains may require compatibility testing."},
			SupportedOS:  winSupportedOS, MandatoryIn: winAllBaselines, Applicable: winAppAlways,
			Evaluate: winEvalBool("win.auth.restrict_anonymous", true),
		},
		{
			ID: "LASA-WIN-AUTH-017", Version: "1", Domain: "win-auth", Severity: "high",
			Title:        "Anonymous SID/Name translation is disabled",
			Expected:     "win.auth.anonymous_sid_translation_disabled = true",
			Explanation:  "Disabling anonymous SID-to-Name translation prevents unauthenticated callers from resolving well-known RIDs (such as renamed RID 500) to usernames.",
			Impact:       "Attackers can discover renamed Administrator accounts and enumerate local accounts remotely without credentials.",
			Remediation:  "Set 'Network access: Allow anonymous SID/Name translation' to Disabled via Group Policy.",
			Verification: "secedit /export /cfg %TEMP%\\sec.cfg && findstr /i LSAAnonymousNameLookup %TEMP%\\sec.cfg",
			References:   []string{"https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/security-policy-settings/network-access-allow-anonymous-sidname-translation"},
			Limitations:  []string{"Requires elevated access to inspect Security Policy settings."},
			SupportedOS:  winSupportedOS, MandatoryIn: winAllBaselines, Applicable: winAppAlways,
			Evaluate: winEvalBool("win.auth.anonymous_sid_translation_disabled", true),
		},
		{
			ID: "LASA-WIN-AUTH-018", Version: "1", Domain: "win-auth", Severity: "high",
			Title:        "Everyone permissions do not apply to anonymous users",
			Expected:     "win.auth.everyone_includes_anonymous_disabled = true",
			Explanation:  "EveryoneIncludesAnonymous=0 ensures anonymous network tokens do not inherit permissions granted to the Everyone security group.",
			Impact:       "Including anonymous sessions in Everyone opens registry keys, shares, and files granted to Everyone to unauthenticated network access.",
			Remediation:  "Set HKLM\\SYSTEM\\CurrentControlSet\\Control\\Lsa\\EveryoneIncludesAnonymous = 0 via Group Policy.",
			Verification: "Get-ItemProperty -Path HKLM:\\SYSTEM\\CurrentControlSet\\Control\\Lsa -Name EveryoneIncludesAnonymous",
			References:   []string{"https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/security-policy-settings/network-access-let-everyone-permissions-apply-to-anonymous-users"},
			Limitations:  []string{"Applies to anonymous null sessions across local security evaluations."},
			SupportedOS:  winSupportedOS, MandatoryIn: winAllBaselines, Applicable: winAppAlways,
			Evaluate: winEvalBool("win.auth.everyone_includes_anonymous_disabled", true),
		},

		// =====================================================================
		// 4. MICROSOFT DEFENDER & ATTACK SURFACE REDUCTION (win-defender: 18 controls)
		// =====================================================================
		{
			ID: "LASA-WIN-DEF-001", Version: "1", Domain: "win-defender", Severity: "critical",
			Title:        "Microsoft Defender Antivirus service is active",
			Expected:     "win.def.service_running = true",
			Explanation:  "Verifies that the WinDefend service and antimalware protection engine are running rather than disabled or stopped.",
			Impact:       "A stopped antimalware service leaves the endpoint unprotected against commodity malware, ransomware, and script-based threats.",
			Remediation:  "Ensure Microsoft Defender Antivirus (WinDefend) is running and not disabled by policy (unless replaced by a verified EDR with passive mode documented).",
			Verification: "Get-MpComputerStatus | Select-Object AMServiceEnabled, AntivirusEnabled",
			References:   []string{"https://learn.microsoft.com/en-us/defender-endpoint/microsoft-defender-antivirus-windows"},
			Limitations:  []string{"Hosts running an authorized third-party AV/EDR may place Defender in passive mode and should document an explicit baseline exception."},
			SupportedOS:  winSupportedOS, MandatoryIn: winAllBaselines, Applicable: winAppAlways,
			Evaluate: winEvalBool("win.def.service_running", true),
		},
		{
			ID: "LASA-WIN-DEF-002", Version: "1", Domain: "win-defender", Severity: "critical",
			Title:        "Microsoft Defender Real-Time Protection is enabled",
			Expected:     "win.def.realtime_protection = true",
			Explanation:  "Real-Time Protection intercepts file execution, script loading, and disk writes on access before malicious payloads execute.",
			Impact:       "Disabling Real-Time Protection allows malware to drop and execute unhindered until a scheduled scan occurs.",
			Remediation:  "Enable Real-Time Protection via 'Turn off real-time protection = Disabled' Group Policy or Set-MpPreference -DisableRealtimeMonitoring $false.",
			Verification: "Get-MpComputerStatus | Select-Object RealTimeProtectionEnabled",
			References:   []string{"https://learn.microsoft.com/en-us/defender-endpoint/configure-real-time-protection-microsoft-defender-antivirus"},
			Limitations:  []string{"Requires active Defender Antivirus mode."},
			SupportedOS:  winSupportedOS, MandatoryIn: winAllBaselines, Applicable: winAppAlways,
			Evaluate: winEvalBool("win.def.realtime_protection", true),
		},
		{
			ID: "LASA-WIN-DEF-003", Version: "1", Domain: "win-defender", Severity: "high",
			Title:        "Microsoft Defender Behavior Monitoring is enabled",
			Expected:     "win.def.behavior_monitoring = true",
			Explanation:  "Behavior Monitoring analyzes suspicious process behavior patterns, injection attempts, and living-off-the-land techniques in real time.",
			Impact:       "Without behavior monitoring, novel or polymorphic payloads without static signatures are far less likely to be blocked.",
			Remediation:  "Set 'Turn on behavior monitoring' to Enabled via Group Policy or Set-MpPreference -DisableBehaviorMonitoring $false.",
			Verification: "Get-MpComputerStatus | Select-Object BehaviorMonitorEnabled",
			References:   []string{"https://learn.microsoft.com/en-us/defender-endpoint/configure-real-time-protection-microsoft-defender-antivirus"},
			Limitations:  []string{"Requires Real-Time Protection to be active."},
			SupportedOS:  winSupportedOS, MandatoryIn: winAllBaselines, Applicable: winAppAlways,
			Evaluate: winEvalBool("win.def.behavior_monitoring", true),
		},
		{
			ID: "LASA-WIN-DEF-004", Version: "1", Domain: "win-defender", Severity: "high",
			Title:        "Microsoft Defender Cloud-Delivered Protection (MAPS) is enabled",
			Expected:     "win.def.cloud_protection = true",
			Explanation:  "Cloud-Delivered Protection queries near-instantaneous threat intelligence for first-seen binaries and suspicious telemetry.",
			Impact:       "Disabling cloud protection limits detection to local signature files and weakens zero-day ransomware blocking.",
			Remediation:  "Configure 'Join Microsoft MAPS' to Advanced or Basic via Group Policy and enable Block at First Sight.",
			Verification: "Get-MpPreference | Select-Object MAPSReporting, SubmitSamplesConsent",
			References:   []string{"https://learn.microsoft.com/en-us/defender-endpoint/enable-cloud-protection-microsoft-defender-antivirus"},
			Limitations:  []string{"Air-gapped environments without outbound internet access cannot use cloud lookups and should document an exception."},
			SupportedOS:  winSupportedOS, MandatoryIn: winWorkstationBaselines, Applicable: winAppAlways,
			Evaluate: winEvalBool("win.def.cloud_protection", true),
		},
		{
			ID: "LASA-WIN-DEF-005", Version: "1", Domain: "win-defender", Severity: "high",
			Title:        "Microsoft Defender Tamper Protection is enabled",
			Expected:     "win.def.tamper_protection = true",
			Explanation:  "Tamper Protection locks critical Defender registry keys and preferences so even local administrators or ransomware cannot disable protections via PowerShell or registry edits.",
			Impact:       "Without Tamper Protection, malware with elevated privileges routinely disables real-time scanning and adds C:\\ exclusions before encrypting files.",
			Remediation:  "Enable Tamper Protection in Windows Security > Virus & threat protection settings or centrally via Microsoft Defender for Endpoint / Intune.",
			Verification: "Get-MpComputerStatus | Select-Object IsTamperProtected, TamperProtectionSource",
			References:   []string{"https://learn.microsoft.com/en-us/defender-endpoint/prevent-changes-to-security-settings-with-tamper-protection", "https://attack.mitre.org/techniques/T1562/001/"},
			Limitations:  []string{"Enterprise centralized management requires Microsoft Intune or Defender for Endpoint."},
			SupportedOS:  winSupportedOS, MandatoryIn: winAllBaselines, Applicable: winAppAlways,
			Evaluate: winEvalBool("win.def.tamper_protection", true),
		},
		{
			ID: "LASA-WIN-DEF-006", Version: "1", Domain: "win-defender", Severity: "high",
			Title:        "Defender scans all downloaded files and attachments (IOAV)",
			Expected:     "win.def.ioav_protection = true",
			Explanation:  "IOAV (Internet Explorer / Attachment Manager Antivirus) scanning inspects files downloaded from the internet and email clients immediately upon save.",
			Impact:       "Disabling IOAV scanning lets malicious downloads bypass immediate inspection at entry.",
			Remediation:  "Ensure 'Scan all downloaded files and attachments' is Enabled (DisableIOAVProtection = $false).",
			Verification: "Get-MpComputerStatus | Select-Object IoavProtectionEnabled",
			References:   []string{"https://learn.microsoft.com/en-us/defender-endpoint/configure-real-time-protection-microsoft-defender-antivirus"},
			Limitations:  []string{"Applies to browsers and clients that invoke the Windows Attachment Execution Services API."},
			SupportedOS:  winSupportedOS, MandatoryIn: winAllBaselines, Applicable: winAppAlways,
			Evaluate: winEvalBool("win.def.ioav_protection", true),
		},
		{
			ID: "LASA-WIN-DEF-007", Version: "1", Domain: "win-defender", Severity: "medium",
			Title:        "Potentially Unwanted Application (PUA) protection is enabled",
			Expected:     "win.def.pua_protection = true",
			Explanation:  "PUA protection blocks adware, cryptominers, bundleware, and dual-use remote access tools that degrade host security.",
			Impact:       "Unchecked PUAs frequently introduce insecure browser extensions, covert proxies, or secondary malware loaders.",
			Remediation:  "Enable PUA protection via Set-MpPreference -PUAProtection Enabled or Group Policy.",
			Verification: "Get-MpPreference | Select-Object PUAProtection",
			References:   []string{"https://learn.microsoft.com/en-us/defender-endpoint/detect-block-potentially-unwanted-apps-microsoft-defender-antivirus"},
			Limitations:  []string{"Security testing tools may trigger PUA alerts and require narrow, audited path/hash exclusions on lab hosts."},
			SupportedOS:  winSupportedOS, MandatoryIn: winWorkstationBaselines, Applicable: winAppAlways,
			Evaluate: winEvalBool("win.def.pua_protection", true),
		},
		{
			ID: "LASA-WIN-DEF-008", Version: "1", Domain: "win-defender", Severity: "high",
			Title:        "Defender Network Protection is enabled in Block mode",
			Expected:     "win.def.network_protection_block = true",
			Explanation:  "Network Protection blocks outbound HTTP/HTTPS/TCP connections from any process to known phishing, exploit-hosting, and command-and-control domains/IPs.",
			Impact:       "Without Network Protection, non-browser processes and scripts can connect freely to known malicious C2 infrastructure.",
			Remediation:  "Run 'Set-MpPreference -EnableNetworkProtection Enabled' or configure via Group Policy / Intune.",
			Verification: "Get-MpPreference | Select-Object EnableNetworkProtection",
			References:   []string{"https://learn.microsoft.com/en-us/defender-endpoint/network-protection"},
			Limitations:  []string{"Requires SmartScreen / Defender cloud connectivity for reputation lookups."},
			SupportedOS:  winSupportedOS, MandatoryIn: winEnterpriseServerBaselines, Applicable: winAppAlways,
			Evaluate: winEvalBool("win.def.network_protection_block", true),
		},
		{
			ID: "LASA-WIN-DEF-009", Version: "1", Domain: "win-defender", Severity: "medium",
			Title:        "Controlled Folder Access is enabled for ransomware protection",
			Expected:     "win.def.controlled_folder_access = true",
			Explanation:  "Controlled Folder Access restricts write access to protected user and data directories to trusted, allowlisted applications only.",
			Impact:       "Without folder write restrictions, untrusted processes can rapidly encrypt local documents and backups.",
			Remediation:  "Enable Controlled Folder Access via Group Policy or Set-MpPreference -EnableControlledFolderAccess Enabled after auditing legitimate apps.",
			Verification: "Get-MpPreference | Select-Object EnableControlledFolderAccess",
			References:   []string{"https://learn.microsoft.com/en-us/defender-endpoint/controlled-folders"},
			Limitations:  []string{"Developer build toolchains may require allowlisting before enforcing Block mode."},
			SupportedOS:  winSupportedOS, MandatoryIn: winHighSecBaselines, Applicable: winAppAlways,
			Evaluate: winEvalBool("win.def.controlled_folder_access", true),
		},
		{
			ID: "LASA-WIN-DEF-010", Version: "1", Domain: "win-defender", Severity: "high",
			Title:        "ASR rule blocks Office applications from creating child processes",
			Expected:     "win.def.asr_office_child_process = block",
			Explanation:  "Attack Surface Reduction rule D4F940AB-401B-4EFC-AADC-AD5F3C50688A prevents Word, Excel, PowerPoint, and Access from spawning shells or script hosts.",
			Impact:       "Malicious Office documents commonly spawn cmd.exe, powershell.exe, or mshta.exe to establish initial footholds.",
			Remediation:  "Configure ASR rule D4F940AB-401B-4EFC-AADC-AD5F3C50688A in Block mode (1) via Group Policy or Intune.",
			Verification: "Get-MpPreference | Select-Object AttackSurfaceReductionRules_Ids, AttackSurfaceReductionRules_Actions",
			References:   []string{"https://learn.microsoft.com/en-us/defender-endpoint/attack-surface-reduction-rules-reference", "https://attack.mitre.org/techniques/T1566/001/"},
			Limitations:  []string{"ASR rules require Defender Antivirus Real-Time Protection and cloud protection."},
			SupportedOS:  winSupportedOS, MandatoryIn: winManagedWorkstationBaselines, Applicable: winAppAlways,
			Evaluate: winEvalEq("win.def.asr_office_child_process", "block"),
		},
		{
			ID: "LASA-WIN-DEF-011", Version: "1", Domain: "win-defender", Severity: "critical",
			Title:        "ASR rule blocks credential stealing from the Windows LSASS subsystem",
			Expected:     "win.def.asr_lsass_credential_theft = block",
			Explanation:  "ASR rule 9E6C4E1F-7D60-472F-BA1A-A39EF669E4B2 blocks untrusted processes from reading LSASS memory to harvest credentials.",
			Impact:       "Without LSASS access blocking, post-exploitation tools can dump hashes and Kerberos tickets from memory.",
			Remediation:  "Configure ASR rule 9E6C4E1F-7D60-472F-BA1A-A39EF669E4B2 in Block mode (1) via Group Policy or Intune.",
			Verification: "Get-MpPreference | Select-Object AttackSurfaceReductionRules_Ids, AttackSurfaceReductionRules_Actions",
			References:   []string{"https://learn.microsoft.com/en-us/defender-endpoint/attack-surface-reduction-rules-reference", "https://attack.mitre.org/techniques/T1003/001/"},
			Limitations:  []string{"Complement with Credential Guard and LSA RunAsPPL for layered defense."},
			SupportedOS:  winSupportedOS, MandatoryIn: winEnterpriseServerBaselines, Applicable: winAppAlways,
			Evaluate: winEvalEq("win.def.asr_lsass_credential_theft", "block"),
		},
		{
			ID: "LASA-WIN-DEF-012", Version: "1", Domain: "win-defender", Severity: "high",
			Title:        "ASR rule blocks execution of potentially obfuscated scripts",
			Expected:     "win.def.asr_obfuscated_scripts = block",
			Explanation:  "ASR rule 5BEB7EFE-FD9A-4556-801D-275E5FFC04CC detects and blocks heavily obfuscated PowerShell, VBScript, and JScript payloads.",
			Impact:       "Attackers rely on script obfuscation to evade static signatures and execute fileless loaders.",
			Remediation:  "Configure ASR rule 5BEB7EFE-FD9A-4556-801D-275E5FFC04CC in Block mode (1) via Group Policy or Intune.",
			Verification: "Get-MpPreference | Select-Object AttackSurfaceReductionRules_Ids, AttackSurfaceReductionRules_Actions",
			References:   []string{"https://learn.microsoft.com/en-us/defender-endpoint/attack-surface-reduction-rules-reference", "https://attack.mitre.org/techniques/T1027/"},
			Limitations:  []string{"Test in Audit mode (2) first if legacy enterprise automation uses minified or encoded scripts."},
			SupportedOS:  winSupportedOS, MandatoryIn: winEnterpriseServerBaselines, Applicable: winAppAlways,
			Evaluate: winEvalEq("win.def.asr_obfuscated_scripts", "block"),
		},
		{
			ID: "LASA-WIN-DEF-013", Version: "1", Domain: "win-defender", Severity: "high",
			Title:        "ASR rule blocks executable content from email clients and webmail",
			Expected:     "win.def.asr_email_executables = block",
			Explanation:  "ASR rule BE9BA2D9-53EA-4CDC-84E5-9B1EEEE46550 stops executables and scripts launched directly from Outlook or webmail attachments.",
			Impact:       "Phishing emails frequently deliver script or binary payloads directly to users' mailboxes.",
			Remediation:  "Configure ASR rule BE9BA2D9-53EA-4CDC-84E5-9B1EEEE46550 in Block mode (1) via Group Policy or Intune.",
			Verification: "Get-MpPreference | Select-Object AttackSurfaceReductionRules_Ids, AttackSurfaceReductionRules_Actions",
			References:   []string{"https://learn.microsoft.com/en-us/defender-endpoint/attack-surface-reduction-rules-reference"},
			Limitations:  []string{"Applies to supported email clients and web browsers."},
			SupportedOS:  winSupportedOS, MandatoryIn: winManagedWorkstationBaselines, Applicable: winAppAlways,
			Evaluate: winEvalEq("win.def.asr_email_executables", "block"),
		},
		{
			ID: "LASA-WIN-DEF-014", Version: "1", Domain: "win-defender", Severity: "high",
			Title:        "ASR rule blocks Win32 API calls from Office macros",
			Expected:     "win.def.asr_office_win32_api = block",
			Explanation:  "ASR rule 92E97FA1-2EDF-4476-BDD6-9DD0B4DDDC7B prevents VBA macros from invoking native Win32 APIs used for shellcode injection and memory manipulation.",
			Impact:       "Malicious macros use Win32 APIs such as VirtualAlloc and CreateThread to execute payloads in-memory without spawning child processes.",
			Remediation:  "Configure ASR rule 92E97FA1-2EDF-4476-BDD6-9DD0B4DDDC7B in Block mode (1) via Group Policy or Intune.",
			Verification: "Get-MpPreference | Select-Object AttackSurfaceReductionRules_Ids, AttackSurfaceReductionRules_Actions",
			References:   []string{"https://learn.microsoft.com/en-us/defender-endpoint/attack-surface-reduction-rules-reference"},
			Limitations:  []string{"Specialized finance/engineering spreadsheets using native Win32 VBA declarations require auditing before enforcement."},
			SupportedOS:  winSupportedOS, MandatoryIn: winManagedWorkstationBaselines, Applicable: winAppAlways,
			Evaluate: winEvalEq("win.def.asr_office_win32_api", "block"),
		},
		{
			ID: "LASA-WIN-DEF-015", Version: "1", Domain: "win-defender", Severity: "high",
			Title:        "ASR rule blocks process creations originating from PSExec and WMI commands",
			Expected:     "win.def.asr_psexec_wmi = block",
			Explanation:  "ASR rule D1E49AAC-8F56-4280-B9BA-993A6D77406C blocks lateral movement techniques that remotely spawn processes via PSExec or WMI.",
			Impact:       "Attackers routinely pivot across Windows networks using WMI Win32_Process.Create and PSExec service creation.",
			Remediation:  "Configure ASR rule D1E49AAC-8F56-4280-B9BA-993A6D77406C in Block mode (1) with narrow exclusions only for authorized management servers if needed.",
			Verification: "Get-MpPreference | Select-Object AttackSurfaceReductionRules_Ids, AttackSurfaceReductionRules_Actions",
			References:   []string{"https://learn.microsoft.com/en-us/defender-endpoint/attack-surface-reduction-rules-reference", "https://attack.mitre.org/techniques/T1047/"},
			Limitations:  []string{"Legacy Configuration Manager / SCCM remote WMI workflows may require scoped exclusions."},
			SupportedOS:  winSupportedOS, MandatoryIn: winEnterpriseServerBaselines, Applicable: winAppAlways,
			Evaluate: winEvalEq("win.def.asr_psexec_wmi", "block"),
		},
		{
			ID: "LASA-WIN-DEF-016", Version: "1", Domain: "win-defender", Severity: "high",
			Title:        "ASR rule blocks abuse of exploited vulnerable signed drivers",
			Expected:     "win.def.asr_vulnerable_drivers = block",
			Explanation:  "ASR rule 56A863A9-875E-4185-98A7-B882C64B5CE5 prevents Bring-Your-Own-Vulnerable-Driver (BYOVD) attacks from writing known vulnerable signed drivers to disk.",
			Impact:       "Ransomware and EDR killers abuse legitimately signed vulnerable drivers to gain ring-0 arbitrary read/write and terminate security agents.",
			Remediation:  "Configure ASR rule 56A863A9-875E-4185-98A7-B882C64B5CE5 in Block mode (1) via Group Policy or Intune.",
			Verification: "Get-MpPreference | Select-Object AttackSurfaceReductionRules_Ids, AttackSurfaceReductionRules_Actions",
			References:   []string{"https://learn.microsoft.com/en-us/defender-endpoint/attack-surface-reduction-rules-reference", "https://attack.mitre.org/techniques/T1068/"},
			Limitations:  []string{"Pair with HVCI and Microsoft Vulnerable Driver Blocklist for kernel-level enforcement."},
			SupportedOS:  winSupportedOS, MandatoryIn: winAllBaselines, Applicable: winAppAlways,
			Evaluate: winEvalEq("win.def.asr_vulnerable_drivers", "block"),
		},
		{
			ID: "LASA-WIN-DEF-017", Version: "1", Domain: "win-defender", Severity: "high",
			Title:        "Microsoft Defender has no overly broad path, folder, or executable exclusions",
			Expected:     "win.def.broad_exclusions_count = 0",
			Explanation:  "Broad exclusions such as C:\\, C:\\Users, Temp, AppData, or .exe/.dll/.ps1 extensions create blind spots actively abused by attackers.",
			Impact:       "Attackers query Defender exclusions or drop payloads into excluded directories to bypass antivirus detection completely.",
			Remediation:  "Remove broad Defender path and extension exclusions and enable 'Hide Exclusions From Local Users'.",
			Verification: "Get-MpPreference | Select-Object ExclusionPath, ExclusionExtension, ExclusionProcess",
			References:   []string{"https://learn.microsoft.com/en-us/defender-endpoint/configure-exclusions-microsoft-defender-antivirus", "https://attack.mitre.org/techniques/T1562/001/"},
			Limitations:  []string{"Inspecting Defender exclusions requires elevated privileges on hardened Windows hosts."},
			SupportedOS:  winSupportedOS, MandatoryIn: winAllBaselines, Applicable: winAppAlways,
			Evaluate: winEvalZero("win.def.broad_exclusions_count"),
		},
		{
			ID: "LASA-WIN-DEF-018", Version: "1", Domain: "win-defender", Severity: "high",
			Title:        "Microsoft Defender antivirus signature definitions are up to date (<= 3 days old)",
			Expected:     "win.def.signature_age_days <= 3",
			Explanation:  "Current security intelligence updates ensure newly identified malware families and exploit signatures are detected promptly.",
			Impact:       "Stale antivirus definitions miss recent malware campaigns and ransomware variants.",
			Remediation:  "Run Update-MpSignature and verify automatic security intelligence update connectivity.",
			Verification: "Get-MpComputerStatus | Select-Object AntivirusSignatureLastUpdated, AntivirusSignatureAge",
			References:   []string{"https://learn.microsoft.com/en-us/defender-endpoint/manage-protection-updates-microsoft-defender-antivirus"},
			Limitations:  []string{"Offline networks require internal UNC/WSUS security intelligence update distribution."},
			SupportedOS:  winSupportedOS, MandatoryIn: winAllBaselines, Applicable: winAppAlways,
			Evaluate: winEvalMaxInt("win.def.signature_age_days", 3),
		},

		// =====================================================================
		// 5. WINDOWS DEFENDER FIREWALL & NETWORK EXPOSURE (win-firewall: 16 controls)
		// =====================================================================
		{
			ID: "LASA-WIN-FW-001", Version: "1", Domain: "win-firewall", Severity: "critical",
			Title:        "Windows Defender Firewall is enabled on the Domain profile",
			Expected:     "win.fw.domain_enabled = true",
			Explanation:  "Enabling host-based firewalling on the Domain profile restricts lateral movement even inside corporate networks.",
			Impact:       "Disabling the Domain firewall exposes all listening RPC, SMB, WinRM, and application ports to any compromised internal peer.",
			Remediation:  "Enable Windows Defender Firewall for the Domain profile via Group Policy or Set-NetFirewallProfile -Profile Domain -Enabled True.",
			Verification: "Get-NetFirewallProfile -Name Domain | Select-Object Name, Enabled",
			References:   []string{"https://learn.microsoft.com/en-us/windows/security/operating-system-security/network-security/windows-firewall/"},
			Limitations:  []string{"Assesses native Windows Defender Firewall state; third-party host firewalls are evaluated separately."},
			SupportedOS:  winSupportedOS, MandatoryIn: winAllBaselines, Applicable: winAppAlways,
			Evaluate: winEvalBool("win.fw.domain_enabled", true),
		},
		{
			ID: "LASA-WIN-FW-002", Version: "1", Domain: "win-firewall", Severity: "critical",
			Title:        "Windows Defender Firewall is enabled on the Private profile",
			Expected:     "win.fw.private_enabled = true",
			Explanation:  "Enabling the Private firewall profile protects endpoints connected to home, branch, or unmanaged private networks.",
			Impact:       "Without an active Private profile firewall, local network peers can directly reach host management and file-sharing services.",
			Remediation:  "Enable Windows Defender Firewall for the Private profile via Group Policy or Set-NetFirewallProfile -Profile Private -Enabled True.",
			Verification: "Get-NetFirewallProfile -Name Private | Select-Object Name, Enabled",
			References:   []string{"https://learn.microsoft.com/en-us/windows/security/operating-system-security/network-security/windows-firewall/"},
			Limitations:  []string{"Applies to all network adapters classified under the Private network location."},
			SupportedOS:  winSupportedOS, MandatoryIn: winAllBaselines, Applicable: winAppAlways,
			Evaluate: winEvalBool("win.fw.private_enabled", true),
		},
		{
			ID: "LASA-WIN-FW-003", Version: "1", Domain: "win-firewall", Severity: "critical",
			Title:        "Windows Defender Firewall is enabled on the Public profile",
			Expected:     "win.fw.public_enabled = true",
			Explanation:  "The Public profile protects hosts on untrusted Wi-Fi, cloud, or internet-exposed interfaces.",
			Impact:       "Disabling the Public profile firewall immediately exposes local services to untrusted networks.",
			Remediation:  "Enable Windows Defender Firewall for the Public profile via Group Policy or Set-NetFirewallProfile -Profile Public -Enabled True.",
			Verification: "Get-NetFirewallProfile -Name Public | Select-Object Name, Enabled",
			References:   []string{"https://learn.microsoft.com/en-us/windows/security/operating-system-security/network-security/windows-firewall/"},
			Limitations:  []string{"Required even on cloud VMs with security groups for defense-in-depth."},
			SupportedOS:  winSupportedOS, MandatoryIn: winAllBaselines, Applicable: winAppAlways,
			Evaluate: winEvalBool("win.fw.public_enabled", true),
		},
		{
			ID: "LASA-WIN-FW-004", Version: "1", Domain: "win-firewall", Severity: "high",
			Title:        "Firewall Domain profile default inbound action is Block",
			Expected:     "win.fw.domain_inbound_default = block",
			Explanation:  "Default-deny inbound filtering on the Domain profile ensures only explicitly permitted services accept incoming connections.",
			Impact:       "Default-allow inbound rules permit newly installed or ephemeral listening services to accept arbitrary internal network traffic.",
			Remediation:  "Set DefaultInboundAction to Block on the Domain profile via Group Policy or Set-NetFirewallProfile -Profile Domain -DefaultInboundAction Block.",
			Verification: "Get-NetFirewallProfile -Name Domain | Select-Object DefaultInboundAction",
			References:   []string{"https://learn.microsoft.com/en-us/windows/security/operating-system-security/network-security/windows-firewall/best-practices-configuring"},
			Limitations:  []string{"Explicitly allowed inbound rules override the default block action and are audited separately."},
			SupportedOS:  winSupportedOS, MandatoryIn: winAllBaselines, Applicable: winAppAlways,
			Evaluate: winEvalEq("win.fw.domain_inbound_default", "block"),
		},
		{
			ID: "LASA-WIN-FW-005", Version: "1", Domain: "win-firewall", Severity: "high",
			Title:        "Firewall Private profile default inbound action is Block",
			Expected:     "win.fw.private_inbound_default = block",
			Explanation:  "Default-deny inbound filtering on the Private profile blocks unsolicited inbound connections from local subnet devices.",
			Impact:       "Default-allow inbound behavior on private networks exposes workstations to compromised IoT or peer devices.",
			Remediation:  "Set DefaultInboundAction to Block on the Private profile via Group Policy or Set-NetFirewallProfile -Profile Private -DefaultInboundAction Block.",
			Verification: "Get-NetFirewallProfile -Name Private | Select-Object DefaultInboundAction",
			References:   []string{"https://learn.microsoft.com/en-us/windows/security/operating-system-security/network-security/windows-firewall/best-practices-configuring"},
			Limitations:  []string{"Explicitly allowed rules remain evaluated in priority order."},
			SupportedOS:  winSupportedOS, MandatoryIn: winAllBaselines, Applicable: winAppAlways,
			Evaluate: winEvalEq("win.fw.private_inbound_default", "block"),
		},
		{
			ID: "LASA-WIN-FW-006", Version: "1", Domain: "win-firewall", Severity: "high",
			Title:        "Firewall Public profile default inbound action is Block",
			Expected:     "win.fw.public_inbound_default = block",
			Explanation:  "Default-deny inbound filtering on the Public profile is essential for hosts exposed to untrusted networks.",
			Impact:       "Default-allow inbound traffic on Public interfaces exposes every listening socket to external exploitation.",
			Remediation:  "Set DefaultInboundAction to Block on the Public profile via Group Policy or Set-NetFirewallProfile -Profile Public -DefaultInboundAction Block.",
			Verification: "Get-NetFirewallProfile -Name Public | Select-Object DefaultInboundAction",
			References:   []string{"https://learn.microsoft.com/en-us/windows/security/operating-system-security/network-security/windows-firewall/best-practices-configuring"},
			Limitations:  []string{"Verify no broad inbound allow rules negate the default-block posture."},
			SupportedOS:  winSupportedOS, MandatoryIn: winAllBaselines, Applicable: winAppAlways,
			Evaluate: winEvalEq("win.fw.public_inbound_default", "block"),
		},
		{
			ID: "LASA-WIN-FW-007", Version: "1", Domain: "win-firewall", Severity: "medium",
			Title:        "Firewall outbound filtering restricts unauthorized egress on high-security hosts",
			Expected:     "win.fw.outbound_restricted = true",
			Explanation:  "Restricting outbound connections on high-assurance hosts limits command-and-control beaconing and unauthorized data exfiltration.",
			Impact:       "Unrestricted egress allows compromised processes to establish reverse shells and exfiltrate data over arbitrary ports.",
			Remediation:  "Configure DefaultOutboundAction = Block with explicit allowlists for authorized services and proxies on high-security profiles.",
			Verification: "Get-NetFirewallProfile | Select-Object Name, DefaultOutboundAction",
			References:   []string{"https://learn.microsoft.com/en-us/windows/security/operating-system-security/network-security/windows-firewall/best-practices-configuring"},
			Limitations:  []string{"Requires maintaining explicit outbound allow rules for Windows Update, DNS, AD, and management agents."},
			SupportedOS:  winSupportedOS, MandatoryIn: winHighSecBaselines, Applicable: winAppAlways,
			Evaluate: winEvalBool("win.fw.outbound_restricted", true),
		},
		{
			ID: "LASA-WIN-FW-008", Version: "1", Domain: "win-firewall", Severity: "medium",
			Title:        "Windows Defender Firewall logs dropped packets",
			Expected:     "win.fw.log_dropped_enabled = true",
			Explanation:  "Logging dropped packets provides visibility into port scans, lateral movement probes, and blocked connection attempts.",
			Impact:       "Without firewall drop logging, defenders lose crucial network telemetry during incident triage.",
			Remediation:  "Set LogBlocked = True across Domain, Private, and Public profiles via Group Policy or Set-NetFirewallProfile.",
			Verification: "Get-NetFirewallProfile | Select-Object Name, LogBlocked, LogFileName",
			References:   []string{"https://learn.microsoft.com/en-us/windows/security/operating-system-security/network-security/windows-firewall/configure-the-windows-firewall-log"},
			Limitations:  []string{"High-traffic servers should forward firewall logs to SIEM and size local logs appropriately."},
			SupportedOS:  winSupportedOS, MandatoryIn: winEnterpriseServerBaselines, Applicable: winAppAlways,
			Evaluate: winEvalBool("win.fw.log_dropped_enabled", true),
		},
		{
			ID: "LASA-WIN-FW-009", Version: "1", Domain: "win-firewall", Severity: "low",
			Title:        "Windows Defender Firewall log size limit is at least 16384 KB",
			Expected:     "win.fw.log_max_size_kb >= 16384",
			Explanation:  "A minimum 16 MB log cap prevents rapid log wraparound during scans or lateral movement bursts.",
			Impact:       "Small default firewall logs overwrite evidence within minutes on active networks.",
			Remediation:  "Set LogMaxSizeKilobytes to 16384 or greater across all firewall profiles.",
			Verification: "Get-NetFirewallProfile | Select-Object Name, LogMaxSizeKilobytes",
			References:   []string{"https://learn.microsoft.com/en-us/windows/security/operating-system-security/network-security/windows-firewall/configure-the-windows-firewall-log"},
			Limitations:  []string{"Applies to native pfirewall.log files."},
			SupportedOS:  winSupportedOS, MandatoryIn: winEnterpriseServerBaselines, Applicable: winAppAlways,
			Evaluate: winEvalMinInt("win.fw.log_max_size_kb", 16384),
		},
		{
			ID: "LASA-WIN-FW-010", Version: "1", Domain: "win-firewall", Severity: "medium",
			Title:        "Public firewall profile disallows merging local firewall rules",
			Expected:     "win.fw.public_local_rule_merge_disabled = true",
			Explanation:  "Disabling AllowLocalFirewallRules on the Public profile ensures local applications or administrators cannot poke holes in centrally enforced Public firewall policy.",
			Impact:       "Allowing local rule merges lets installed software or attackers add persistent Public inbound exceptions.",
			Remediation:  "Set 'Apply local firewall rules' to No on the Public profile via Group Policy.",
			Verification: "Get-NetFirewallProfile -Name Public | Select-Object AllowLocalFirewallRules",
			References:   []string{"https://learn.microsoft.com/en-us/windows/security/operating-system-security/network-security/windows-firewall/best-practices-configuring"},
			Limitations:  []string{"Effective when firewall policy is delivered through Group Policy or MDM."},
			SupportedOS:  winSupportedOS, MandatoryIn: winEnterpriseServerBaselines, Applicable: winAppAlways,
			Evaluate: winEvalBool("win.fw.public_local_rule_merge_disabled", true),
		},
		{
			ID: "LASA-WIN-FW-011", Version: "1", Domain: "win-firewall", Severity: "high",
			Title:        "No overly broad inbound any-port/any-address firewall allow rules exist",
			Expected:     "win.fw.broad_inbound_allow_count = 0",
			Explanation:  "Inbound allow rules with LocalPort=Any and RemoteAddress=Any bypass default-deny firewall protection.",
			Impact:       "Permissive wildcard rules expose every listening service on the host to arbitrary remote callers.",
			Remediation:  "Remove or scope overly broad inbound allow rules to specific ports, programs, and trusted remote subnets.",
			Verification: "Get-NetFirewallRule -Direction Inbound -Action Allow -Enabled True | Get-NetFirewallPortFilter",
			References:   []string{"https://learn.microsoft.com/en-us/windows/security/operating-system-security/network-security/windows-firewall/best-practices-configuring"},
			Limitations:  []string{"Evaluates active enabled inbound rules in the effective Windows Firewall store."},
			SupportedOS:  winSupportedOS, MandatoryIn: winAllBaselines, Applicable: winAppAlways,
			Evaluate: winEvalZero("win.fw.broad_inbound_allow_count"),
		},
		{
			ID: "LASA-WIN-FW-012", Version: "1", Domain: "win-firewall", Severity: "critical",
			Title:        "SMB (TCP 445) is not exposed to untrusted or unrestricted remote addresses",
			Expected:     "win.fw.exposed_smb_count = 0",
			Explanation:  "Exposing TCP 445 on Public profiles or unrestricted any-source rules enables credential relay, ransomware worm propagation, and share enumeration.",
			Impact:       "Unrestricted SMB exposure is a primary vector for ransomware lateral movement and remote exploitation.",
			Remediation:  "Disable File and Printer Sharing inbound rules on Public profiles and restrict Server SMB access to trusted management/client subnets.",
			Verification: "Get-NetFirewallRule -Direction Inbound -Action Allow -Enabled True | Where-Object { ($_ | Get-NetFirewallPortFilter).LocalPort -contains '445' }",
			References:   []string{"https://learn.microsoft.com/en-us/windows-server/storage/file-server/smb-security", "https://attack.mitre.org/techniques/T1021/002/"},
			Limitations:  []string{"Domain controllers and file servers require scoped internal subnet allow rules rather than unrestricted Public exposure."},
			SupportedOS:  winSupportedOS, MandatoryIn: winAllBaselines, Applicable: winAppAlways,
			Evaluate: winEvalZero("win.fw.exposed_smb_count"),
		},
		{
			ID: "LASA-WIN-FW-013", Version: "1", Domain: "win-firewall", Severity: "high",
			Title:        "RDP (TCP/UDP 3389) is not exposed to unrestricted remote addresses",
			Expected:     "win.fw.exposed_rdp_count = 0",
			Explanation:  "Restricting inbound RDP firewall rules to jump hosts, VPN gateways, or management subnets prevents internet-wide brute-force and exploit exposure.",
			Impact:       "Unrestricted RDP exposure is one of the leading initial access vectors for ransomware intrusions.",
			Remediation:  "Disable RDP inbound rules where unused, or restrict RemoteAddress to dedicated bastion/VPN subnets.",
			Verification: "Get-NetFirewallRule -Direction Inbound -Action Allow -Enabled True | Where-Object { ($_ | Get-NetFirewallPortFilter).LocalPort -contains '3389' }",
			References:   []string{"https://learn.microsoft.com/en-us/windows-server/remote/remote-desktop-services/clients/remote-desktop-allow-access", "https://attack.mitre.org/techniques/T1021/001/"},
			Limitations:  []string{"Does not inspect upstream cloud security groups or perimeter firewalls."},
			SupportedOS:  winSupportedOS, MandatoryIn: winAllBaselines, Applicable: winAppAlways,
			Evaluate: winEvalZero("win.fw.exposed_rdp_count"),
		},
		{
			ID: "LASA-WIN-FW-014", Version: "1", Domain: "win-firewall", Severity: "high",
			Title:        "WinRM (5985/5986) and RPC Endpoint Mapper (135) are not exposed to unrestricted remote addresses",
			Expected:     "win.fw.exposed_winrm_rpc_count = 0",
			Explanation:  "Remote management protocols (WinRM and DCOM/RPC) should only accept inbound connections from authorized administrative subnets.",
			Impact:       "Unrestricted WinRM and RPC access enables remote command execution and WMI/DCOM lateral movement.",
			Remediation:  "Scope WinRM and RPC inbound firewall rules to management subnets and disable WinRM on endpoints that do not require it.",
			Verification: "Get-NetFirewallPortFilter | Where-Object { $_.LocalPort -in @('135','5985','5986') }",
			References:   []string{"https://learn.microsoft.com/en-us/windows/win32/winrm/installation-and-configuration-for-windows-remote-management", "https://attack.mitre.org/techniques/T1021/006/"},
			Limitations:  []string{"Active Directory domain controllers require internal RPC access from domain members."},
			SupportedOS:  winSupportedOS, MandatoryIn: winAllBaselines, Applicable: winAppAlways,
			Evaluate: winEvalZero("win.fw.exposed_winrm_rpc_count"),
		},
		{
			ID: "LASA-WIN-FW-015", Version: "1", Domain: "win-firewall", Severity: "high",
			Title:        "NetBIOS (137-139), SQL Server (1433), and cleartext LDAP (389) are not exposed unrestricted",
			Expected:     "win.fw.exposed_legacy_db_ports_count = 0",
			Explanation:  "Legacy NetBIOS, database listeners, and unencrypted LDAP ports should never be exposed to unrestricted remote addresses.",
			Impact:       "Exposed NetBIOS and database ports leak host metadata and allow direct remote brute-force or protocol attacks.",
			Remediation:  "Disable NetBIOS over TCP/IP where unused and scope database or directory firewall rules strictly to authorized application tiers.",
			Verification: "Get-NetTCPConnection -State Listen | Where-Object { $_.LocalPort -in @(139,389,1433) }",
			References:   []string{"https://learn.microsoft.com/en-us/sql/sql-server/install/configure-the-windows-firewall-to-allow-sql-server-access"},
			Limitations:  []string{"Evaluates active listeners combined with unrestricted inbound firewall rules."},
			SupportedOS:  winSupportedOS, MandatoryIn: winAllBaselines, Applicable: winAppAlways,
			Evaluate: winEvalZero("win.fw.exposed_legacy_db_ports_count"),
		},
		{
			ID: "LASA-WIN-FW-016", Version: "1", Domain: "win-firewall", Severity: "high",
			Title:        "Multicast name resolution (LLMNR, mDNS, and NetBIOS-NS) is disabled",
			Expected:     "win.fw.multicast_name_resolution_disabled = true",
			Explanation:  "Disabling LLMNR, mDNS, and NetBIOS Name Service eliminates broadcast/multicast name poisoning attacks (such as Responder) on local subnets.",
			Impact:       "When DNS lookups fail, LLMNR/NBNS fallback lets any rogue host on the LAN spoof names and capture NTLMv2 hashes.",
			Remediation:  "Enable 'Turn off multicast name resolution' (EnableMulticast=0), disable mDNS (EnableMDNS=0), and disable NetBIOS over TCP/IP on adapters.",
			Verification: "Get-ItemProperty -Path HKLM:\\SOFTWARE\\Policies\\Microsoft\\Windows NT\\DNSClient -Name EnableMulticast",
			References:   []string{"https://attack.mitre.org/techniques/T1557/001/", "https://learn.microsoft.com/en-us/windows-server/networking/dns/dns-top"},
			Limitations:  []string{"Legacy workgroup environments without DNS may rely on local name discovery."},
			SupportedOS:  winSupportedOS, MandatoryIn: winEnterpriseServerBaselines, Applicable: winAppAlways,
			Evaluate: winEvalBool("win.fw.multicast_name_resolution_disabled", true),
		},

		// =====================================================================
		// 6. REMOTE ACCESS: RDP, WINRM & OPENSSH (win-remote: 16 controls)
		// =====================================================================
		{
			ID: "LASA-WIN-REM-001", Version: "1", Domain: "win-remote", Severity: "high",
			Title:        "Remote Desktop Protocol (RDP) is disabled on workstations where unnecessary",
			Expected:     "win.rem.rdp_disabled = true",
			Explanation:  "Keeping fDenyTSConnections=1 on general workstations eliminates an interactive remote access surface that is rarely required.",
			Impact:       "Enabled RDP on end-user workstations facilitates lateral movement using stolen credentials.",
			Remediation:  "Set HKLM\\SYSTEM\\CurrentControlSet\\Control\\Terminal Server\\fDenyTSConnections = 1 via Group Policy.",
			Verification: "Get-ItemProperty -Path 'HKLM:\\SYSTEM\\CurrentControlSet\\Control\\Terminal Server' -Name fDenyTSConnections",
			References:   []string{"https://learn.microsoft.com/en-us/windows-server/remote/remote-desktop-services/clients/remote-desktop-allow-access", "https://attack.mitre.org/techniques/T1021/001/"},
			Limitations:  []string{"Servers and dedicated remote developer VMs that intentionally use RDP should apply NLA, TLS, and firewall scoping instead."},
			SupportedOS:  winSupportedOS, MandatoryIn: winManagedWorkstationBaselines, Applicable: winAppAlways,
			Evaluate: winEvalBool("win.rem.rdp_disabled", true),
		},
		{
			ID: "LASA-WIN-REM-002", Version: "1", Domain: "win-remote", Severity: "critical",
			Title:        "RDP requires Network Level Authentication (NLA)",
			Expected:     "win.rem.rdp_nla_required = true",
			Explanation:  "NLA (UserAuthentication=1) authenticates users before establishing a full RDP desktop session and login screen.",
			Impact:       "Without NLA, unauthenticated remote attackers can reach pre-auth RDP attack surfaces and exhaust server session resources.",
			Remediation:  "Enable 'Require user authentication for remote connections by using Network Level Authentication' (UserAuthentication = 1).",
			Verification: "Get-ItemProperty -Path 'HKLM:\\SYSTEM\\CurrentControlSet\\Control\\Terminal Server\\WinStations\\RDP-Tcp' -Name UserAuthentication",
			References:   []string{"https://learn.microsoft.com/en-us/windows-server/remote/remote-desktop-services/clients/remote-desktop-allow-access"},
			Limitations:  []string{"Hardening RDP registry settings is recommended even when RDP is disabled for defense-in-depth."},
			SupportedOS:  winSupportedOS, MandatoryIn: winAllBaselines, Applicable: winAppAlways,
			Evaluate: winEvalBool("win.rem.rdp_nla_required", true),
		},
		{
			ID: "LASA-WIN-REM-003", Version: "1", Domain: "win-remote", Severity: "high",
			Title:        "RDP enforces TLS (SSL) transport security layer",
			Expected:     "win.rem.rdp_security_layer_tls = true",
			Explanation:  "Setting SecurityLayer=2 requires TLS encryption and server authentication instead of legacy native RDP security.",
			Impact:       "Legacy RDP security lacks strong server identity verification and is vulnerable to active man-in-the-middle interception.",
			Remediation:  "Set 'Require use of specific security layer for remote (RDP) connections' to SSL (2) via Group Policy.",
			Verification: "Get-ItemProperty -Path 'HKLM:\\SYSTEM\\CurrentControlSet\\Control\\Terminal Server\\WinStations\\RDP-Tcp' -Name SecurityLayer",
			References:   []string{"https://learn.microsoft.com/en-us/troubleshoot/windows-server/remote/configure-rdp-security-layer"},
			Limitations:  []string{"Ensure a valid machine certificate is bound to RDP-Tcp for trusted TLS validation."},
			SupportedOS:  winSupportedOS, MandatoryIn: winAllBaselines, Applicable: winAppAlways,
			Evaluate: winEvalBool("win.rem.rdp_security_layer_tls", true),
		},
		{
			ID: "LASA-WIN-REM-004", Version: "1", Domain: "win-remote", Severity: "high",
			Title:        "RDP client connection encryption level is set to High",
			Expected:     "win.rem.rdp_encryption_high = true",
			Explanation:  "MinEncryptionLevel=3 ensures bidirectional 128-bit or stronger encryption for all RDP session traffic.",
			Impact:       "Lower encryption levels permit weak cipher negotiation on legacy clients.",
			Remediation:  "Set 'Set client connection encryption level' to High Level (3) via Group Policy.",
			Verification: "Get-ItemProperty -Path 'HKLM:\\SYSTEM\\CurrentControlSet\\Control\\Terminal Server\\WinStations\\RDP-Tcp' -Name MinEncryptionLevel",
			References:   []string{"https://learn.microsoft.com/en-us/windows-server/remote/remote-desktop-services/rds-security"},
			Limitations:  []string{"Applies alongside TLS transport security."},
			SupportedOS:  winSupportedOS, MandatoryIn: winAllBaselines, Applicable: winAppAlways,
			Evaluate: winEvalBool("win.rem.rdp_encryption_high", true),
		},
		{
			ID: "LASA-WIN-REM-005", Version: "1", Domain: "win-remote", Severity: "high",
			Title:        "RDP always prompts for password upon connection",
			Expected:     "win.rem.rdp_prompt_password = true",
			Explanation:  "Setting fPromptForPassword=1 prevents automatic silent logon using saved credentials in .rdp files.",
			Impact:       "Saved RDP passwords allow anyone with access to a client profile or .rdp file to authenticate automatically.",
			Remediation:  "Enable 'Always prompt for password upon connection' via Group Policy.",
			Verification: "Get-ItemProperty -Path 'HKLM:\\SOFTWARE\\Policies\\Microsoft\\Windows NT\\Terminal Services' -Name fPromptForPassword",
			References:   []string{"https://learn.microsoft.com/en-us/windows-server/remote/remote-desktop-services/rds-security"},
			Limitations:  []string{"Smart card or Remote Credential Guard workflows should be verified when enforcing password prompts."},
			SupportedOS:  winSupportedOS, MandatoryIn: winEnterpriseServerBaselines, Applicable: winAppAlways,
			Evaluate: winEvalBool("win.rem.rdp_prompt_password", true),
		},
		{
			ID: "LASA-WIN-REM-006", Version: "1", Domain: "win-remote", Severity: "medium",
			Title:        "RDP disables client drive redirection",
			Expected:     "win.rem.rdp_drive_redir_disabled = true",
			Explanation:  "Disabling fDisableCdm prevents remote sessions from mounting local client drives (\\\\tsclient\\c), blocking bidirectional malware transfer and data exfiltration.",
			Impact:       "Compromised remote servers can read or encrypt files on an administrator's local workstation via redirected drives.",
			Remediation:  "Enable 'Do not allow drive redirection' (fDisableCdm = 1) via Group Policy.",
			Verification: "Get-ItemProperty -Path 'HKLM:\\SOFTWARE\\Policies\\Microsoft\\Windows NT\\Terminal Services' -Name fDisableCdm",
			References:   []string{"https://learn.microsoft.com/en-us/windows-server/remote/remote-desktop-services/rds-security"},
			Limitations:  []string{"Use dedicated audited file transfer workflows instead of RDP drive sharing."},
			SupportedOS:  winSupportedOS, MandatoryIn: winEnterpriseServerBaselines, Applicable: winAppAlways,
			Evaluate: winEvalBool("win.rem.rdp_drive_redir_disabled", true),
		},
		{
			ID: "LASA-WIN-REM-007", Version: "1", Domain: "win-remote", Severity: "medium",
			Title:        "RDP disables clipboard, COM port, and LPT port redirection",
			Expected:     "win.rem.rdp_device_redir_disabled = true",
			Explanation:  "Disabling clipboard and serial/parallel device redirection prevents covert data leakage and clipboard snooping across security zones.",
			Impact:       "A compromised remote host can silently read sensitive passwords or tokens copied to the administrator's local clipboard.",
			Remediation:  "Set fDisableClip=1, fDisableCcm=1, and fDisableLpt=1 via Terminal Services Group Policy.",
			Verification: "Get-ItemProperty -Path 'HKLM:\\SOFTWARE\\Policies\\Microsoft\\Windows NT\\Terminal Services' -Name fDisableClip, fDisableCcm, fDisableLpt",
			References:   []string{"https://learn.microsoft.com/en-us/windows-server/remote/remote-desktop-services/rds-security"},
			Limitations:  []string{"Some administrative jump-host workflows may require scoped exceptions for one-way clipboard paste."},
			SupportedOS:  winSupportedOS, MandatoryIn: winHighSecBaselines, Applicable: winAppAlways,
			Evaluate: winEvalBool("win.rem.rdp_device_redir_disabled", true),
		},
		{
			ID: "LASA-WIN-REM-008", Version: "1", Domain: "win-remote", Severity: "medium",
			Title:        "RDP enforces idle and disconnected session timeouts",
			Expected:     "win.rem.rdp_session_timeouts_configured = true",
			Explanation:  "Terminating idle and disconnected RDP sessions removes lingering authenticated sessions and cached tokens from memory.",
			Impact:       "Indefinitely disconnected administrative sessions remain hijackable by local attackers or memory dumpers.",
			Remediation:  "Configure 'Set time limit for active but idle Remote Desktop Services sessions' (<= 15 min) and 'Set time limit for disconnected sessions' (<= 1 min).",
			Verification: "Get-ItemProperty -Path 'HKLM:\\SOFTWARE\\Policies\\Microsoft\\Windows NT\\Terminal Services' -Name MaxIdleTime, MaxDisconnectionTime",
			References:   []string{"https://learn.microsoft.com/en-us/windows-server/remote/remote-desktop-services/rds-security"},
			Limitations:  []string{"Long-running server tasks should run as managed services or scheduled tasks rather than interactive RDP sessions."},
			SupportedOS:  winSupportedOS, MandatoryIn: winEnterpriseServerBaselines, Applicable: winAppAlways,
			Evaluate: winEvalBool("win.rem.rdp_session_timeouts_configured", true),
		},
		{
			ID: "LASA-WIN-REM-009", Version: "1", Domain: "win-remote", Severity: "high",
			Title:        "WinRM cleartext HTTP listener (port 5985) is disabled",
			Expected:     "win.rem.winrm_http_disabled = true",
			Explanation:  "Preferring HTTPS (port 5986) or disabling WinRM where unused prevents unencrypted transport fallback and strengthens server authentication.",
			Impact:       "HTTP WinRM listeners lack TLS certificate verification and rely solely on message-level encryption if not misconfigured.",
			Remediation:  "Remove HTTP WinRM listeners and configure an HTTPS listener bound to a trusted machine certificate if WinRM is required.",
			Verification: "winrm enumerate winrm/config/listener",
			References:   []string{"https://learn.microsoft.com/en-us/windows/win32/winrm/installation-and-configuration-for-windows-remote-management"},
			Limitations:  []string{"Kerberos-authenticated WinRM encrypts SOAP payloads even over HTTP, but HTTPS adds TLS server verification."},
			SupportedOS:  winSupportedOS, MandatoryIn: winHighSecBaselines, Applicable: winAppAlways,
			Evaluate: winEvalBool("win.rem.winrm_http_disabled", true),
		},
		{
			ID: "LASA-WIN-REM-010", Version: "1", Domain: "win-remote", Severity: "critical",
			Title:        "WinRM Basic authentication is disabled for client and service",
			Expected:     "win.rem.winrm_basic_disabled = true",
			Explanation:  "WinRM Basic authentication transmits Base64-encoded cleartext credentials in HTTP headers.",
			Impact:       "Enabled Basic authentication exposes user passwords directly over the network or to misconfigured HTTP endpoints.",
			Remediation:  "Set AllowBasic = 0 for both WinRM Client and WinRM Service via Group Policy.",
			Verification: "Get-ItemProperty -Path HKLM:\\SOFTWARE\\Policies\\Microsoft\\Windows\\WinRM\\Service, HKLM:\\SOFTWARE\\Policies\\Microsoft\\Windows\\WinRM\\Client -Name AllowBasic",
			References:   []string{"https://learn.microsoft.com/en-us/windows/win32/winrm/authentication-for-remote-connections"},
			Limitations:  []string{"Evaluates both policy and live WinRM service/client configuration."},
			SupportedOS:  winSupportedOS, MandatoryIn: winAllBaselines, Applicable: winAppAlways,
			Evaluate: winEvalBool("win.rem.winrm_basic_disabled", true),
		},
		{
			ID: "LASA-WIN-REM-011", Version: "1", Domain: "win-remote", Severity: "critical",
			Title:        "WinRM unencrypted traffic is disallowed for client and service",
			Expected:     "win.rem.winrm_unencrypted_disabled = true",
			Explanation:  "AllowUnencrypted=0 ensures all WinRM remote PowerShell and management traffic is encrypted.",
			Impact:       "Unencrypted WinRM exposes command output, scripts, and secrets to passive network eavesdropping.",
			Remediation:  "Set AllowUnencrypted = 0 for both WinRM Client and WinRM Service via Group Policy.",
			Verification: "Get-ItemProperty -Path HKLM:\\SOFTWARE\\Policies\\Microsoft\\Windows\\WinRM\\Service, HKLM:\\SOFTWARE\\Policies\\Microsoft\\Windows\\WinRM\\Client -Name AllowUnencrypted",
			References:   []string{"https://learn.microsoft.com/en-us/windows/win32/winrm/installation-and-configuration-for-windows-remote-management"},
			Limitations:  []string{"Applies to both local WinRM config and GPO-enforced settings."},
			SupportedOS:  winSupportedOS, MandatoryIn: winAllBaselines, Applicable: winAppAlways,
			Evaluate: winEvalBool("win.rem.winrm_unencrypted_disabled", true),
		},
		{
			ID: "LASA-WIN-REM-012", Version: "1", Domain: "win-remote", Severity: "high",
			Title:        "WinRM Client TrustedHosts does not allow wildcard '*'",
			Expected:     "win.rem.winrm_trusted_hosts does not contain '*'",
			Explanation:  "Setting TrustedHosts to '*' disables mutual authentication and trusts arbitrary remote endpoints for NTLM credential submission.",
			Impact:       "Wildcard TrustedHosts enables man-in-the-middle spoofing of remote management targets.",
			Remediation:  "Clear TrustedHosts or restrict it to explicit hostnames/IPs, preferring Kerberos or HTTPS certificate validation.",
			Verification: "Get-Item WSMan:\\localhost\\Client\\TrustedHosts",
			References:   []string{"https://learn.microsoft.com/en-us/powershell/module/microsoft.wsman.management/about/about_wsman_provider"},
			Limitations:  []string{"Collectors emit 'none' when TrustedHosts is empty so missing evidence never falsely passes."},
			SupportedOS:  winSupportedOS, MandatoryIn: winAllBaselines, Applicable: winAppAlways,
			Evaluate: winEvalNoMatch("win.rem.winrm_trusted_hosts", "*"),
		},
		{
			ID: "LASA-WIN-REM-013", Version: "1", Domain: "win-remote", Severity: "high",
			Title:        "Windows OpenSSH Server enables public key authentication",
			Expected:     "win.rem.openssh_pubkey_auth = true",
			Explanation:  "Public key authentication provides phishing- and brute-force-resistant remote SSH administration on Windows.",
			Impact:       "Disabling public key authentication forces reliance on weaker password authentication.",
			Remediation:  "Set 'PubkeyAuthentication yes' in C:\\ProgramData\\ssh\\sshd_config and restart sshd.",
			Verification: "Select-String -Path C:\\ProgramData\\ssh\\sshd_config -Pattern 'PubkeyAuthentication'",
			References:   []string{"https://learn.microsoft.com/en-us/windows-server/administration/openssh/openssh_server_configuration"},
			Limitations:  []string{"Applicable only when Windows OpenSSH Server is installed."},
			SupportedOS:  winSupportedOS, MandatoryIn: winAllBaselines, Applicable: winAppIfTrue("win.rem.openssh_present", "Windows OpenSSH Server"),
			Evaluate: winEvalBool("win.rem.openssh_pubkey_auth", true),
		},
		{
			ID: "LASA-WIN-REM-014", Version: "1", Domain: "win-remote", Severity: "high",
			Title:        "Windows OpenSSH Server disables password authentication",
			Expected:     "win.rem.openssh_password_auth_disabled = true",
			Explanation:  "Disabling PasswordAuthentication on OpenSSH Server eliminates online SSH password brute-force attacks.",
			Impact:       "Enabled SSH password authentication exposes Windows accounts to automated dictionary and spraying attacks.",
			Remediation:  "Set 'PasswordAuthentication no' in C:\\ProgramData\\ssh\\sshd_config after provisioning SSH keys and restart sshd.",
			Verification: "Select-String -Path C:\\ProgramData\\ssh\\sshd_config -Pattern 'PasswordAuthentication'",
			References:   []string{"https://learn.microsoft.com/en-us/windows-server/administration/openssh/openssh_server_configuration"},
			Limitations:  []string{"Applicable only when Windows OpenSSH Server is installed."},
			SupportedOS:  winSupportedOS, MandatoryIn: winEnterpriseServerBaselines, Applicable: winAppIfTrue("win.rem.openssh_present", "Windows OpenSSH Server"),
			Evaluate: winEvalBool("win.rem.openssh_password_auth_disabled", true),
		},
		{
			ID: "LASA-WIN-REM-015", Version: "1", Domain: "win-remote", Severity: "high",
			Title:        "Windows OpenSSH Server enforces strict administrators_authorized_keys ACLs",
			Expected:     "win.rem.openssh_admin_acl_hardened = true",
			Explanation:  "Windows OpenSSH uses C:\\ProgramData\\ssh\\administrators_authorized_keys for Administrators; weak ACLs allow non-admins to inject SSH keys.",
			Impact:       "Writable administrators_authorized_keys permits immediate local privilege escalation to Administrator via localhost SSH.",
			Remediation:  "Restrict administrators_authorized_keys ACLs strictly to SYSTEM and Administrators only (disable inheritance).",
			Verification: "icacls C:\\ProgramData\\ssh\\administrators_authorized_keys",
			References:   []string{"https://learn.microsoft.com/en-us/windows-server/administration/openssh/openssh_keymanagement"},
			Limitations:  []string{"Applicable only when Windows OpenSSH Server is installed."},
			SupportedOS:  winSupportedOS, MandatoryIn: winAllBaselines, Applicable: winAppIfTrue("win.rem.openssh_present", "Windows OpenSSH Server"),
			Evaluate: winEvalBool("win.rem.openssh_admin_acl_hardened", true),
		},
		{
			ID: "LASA-WIN-REM-016", Version: "1", Domain: "win-remote", Severity: "medium",
			Title:        "Windows OpenSSH Server disables weak ciphers, MACs, and key exchange algorithms",
			Expected:     "win.rem.openssh_strong_crypto = true",
			Explanation:  "Restricting sshd_config to AEAD/CTR ciphers, SHA-2 MACs, and strong KEX algorithms prevents cryptographic downgrade attacks.",
			Impact:       "Legacy CBC ciphers, SHA-1 MACs, or weak DH groups weaken confidentiality and integrity of administrative SSH sessions.",
			Remediation:  "Configure strong Ciphers, MACs, and KexAlgorithms in C:\\ProgramData\\ssh\\sshd_config and restart sshd.",
			Verification: "sshd -T | Select-String -Pattern '^(ciphers|macs|kexalgorithms) '",
			References:   []string{"https://learn.microsoft.com/en-us/windows-server/administration/openssh/openssh_server_configuration"},
			Limitations:  []string{"Applicable only when Windows OpenSSH Server is installed."},
			SupportedOS:  winSupportedOS, MandatoryIn: winEnterpriseServerBaselines, Applicable: winAppIfTrue("win.rem.openssh_present", "Windows OpenSSH Server"),
			Evaluate: winEvalBool("win.rem.openssh_strong_crypto", true),
		},

		// =====================================================================
		// 7. SMB PROTOCOL & FILE SHARE SECURITY (win-smb: 10 controls)
		// =====================================================================
		{
			ID: "LASA-WIN-SMB-001", Version: "1", Domain: "win-smb", Severity: "critical",
			Title:        "SMBv1 server protocol is disabled",
			Expected:     "win.smb.v1_server_disabled = true",
			Explanation:  "SMBv1 is a deprecated protocol lacking modern cryptographic protections and historically targeted by wormable exploits such as EternalBlue.",
			Impact:       "Enabled SMBv1 exposes the host to unauthenticated remote code execution and protocol downgrade attacks.",
			Remediation:  "Run 'Set-SmbServerConfiguration -EnableSMB1Protocol $false -Force' and remove the SMB1Protocol Windows feature.",
			Verification: "Get-SmbServerConfiguration | Select-Object EnableSMB1Protocol",
			References:   []string{"https://learn.microsoft.com/en-us/windows-server/storage/file-server/troubleshoot/detect-enable-and-disable-smbv1-v2-v3"},
			Limitations:  []string{"Requires verifying no legacy industrial devices depend on SMBv1 before removal."},
			SupportedOS:  winSupportedOS, MandatoryIn: winAllBaselines, Applicable: winAppAlways,
			Evaluate: winEvalBool("win.smb.v1_server_disabled", true),
		},
		{
			ID: "LASA-WIN-SMB-002", Version: "1", Domain: "win-smb", Severity: "critical",
			Title:        "SMBv1 client driver (mrxsmb10) is disabled",
			Expected:     "win.smb.v1_client_disabled = true",
			Explanation:  "Disabling the mrxsmb10 client driver prevents outbound connections from negotiating insecure SMBv1 sessions.",
			Impact:       "An active SMBv1 client can be coerced into connecting to rogue SMBv1 servers that strip signing and capture credentials.",
			Remediation:  "Disable the SMB 1.0/CIFS Client feature and set HKLM\\SYSTEM\\CurrentControlSet\\Services\\mrxsmb10\\Start = 4.",
			Verification: "Get-ItemProperty -Path HKLM:\\SYSTEM\\CurrentControlSet\\Services\\mrxsmb10 -Name Start",
			References:   []string{"https://learn.microsoft.com/en-us/windows-server/storage/file-server/troubleshoot/detect-enable-and-disable-smbv1-v2-v3"},
			Limitations:  []string{"Reboot is required after disabling mrxsmb10."},
			SupportedOS:  winSupportedOS, MandatoryIn: winAllBaselines, Applicable: winAppAlways,
			Evaluate: winEvalBool("win.smb.v1_client_disabled", true),
		},
		{
			ID: "LASA-WIN-SMB-003", Version: "1", Domain: "win-smb", Severity: "critical",
			Title:        "SMB server requires cryptographic packet signing",
			Expected:     "win.smb.server_signing_required = true",
			Explanation:  "Mandatory SMB server signing verifies the integrity of every SMB packet and prevents NTLM-to-SMB relay attacks.",
			Impact:       "Without required SMB signing, attackers on the LAN can relay captured NTLM authentications to achieve remote administrative execution.",
			Remediation:  "Enable 'Microsoft network server: Digitally sign communications (always)' (RequireSecuritySignature = 1).",
			Verification: "Get-SmbServerConfiguration | Select-Object RequireSecuritySignature",
			References:   []string{"https://learn.microsoft.com/en-us/windows-server/storage/file-server/smb-signing", "https://attack.mitre.org/techniques/T1557/"},
			Limitations:  []string{"Legacy SMB clients that do not support signing will fail to connect once enforced."},
			SupportedOS:  winSupportedOS, MandatoryIn: winAllBaselines, Applicable: winAppAlways,
			Evaluate: winEvalBool("win.smb.server_signing_required", true),
		},
		{
			ID: "LASA-WIN-SMB-004", Version: "1", Domain: "win-smb", Severity: "high",
			Title:        "SMB client requires cryptographic packet signing",
			Expected:     "win.smb.client_signing_required = true",
			Explanation:  "Mandatory SMB client signing ensures outbound SMB connections verify server authenticity and resist active tampering.",
			Impact:       "Without client-side signing enforcement, MITM attackers can inject malicious binaries or scripts into unsigned file transfers.",
			Remediation:  "Enable 'Microsoft network client: Digitally sign communications (always)' (RequireSecuritySignature = 1).",
			Verification: "Get-SmbClientConfiguration | Select-Object RequireSecuritySignature",
			References:   []string{"https://learn.microsoft.com/en-us/windows-server/storage/file-server/smb-signing"},
			Limitations:  []string{"Verify third-party Samba/NAS servers support SMB2/3 signing before enabling globally."},
			SupportedOS:  winSupportedOS, MandatoryIn: winAllBaselines, Applicable: winAppAlways,
			Evaluate: winEvalBool("win.smb.client_signing_required", true),
		},
		{
			ID: "LASA-WIN-SMB-005", Version: "1", Domain: "win-smb", Severity: "high",
			Title:        "SMB server encryption is enabled",
			Expected:     "win.smb.server_encryption_enabled = true",
			Explanation:  "SMB 3.x encryption provides end-to-end AES-GCM/CCM confidentiality for file share traffic across internal and cloud networks.",
			Impact:       "Unencrypted SMB traffic exposes transferred documents, backups, and scripts to passive network sniffing.",
			Remediation:  "Run 'Set-SmbServerConfiguration -EncryptData $true -Force' or enable encryption per sensitive share.",
			Verification: "Get-SmbServerConfiguration | Select-Object EncryptData",
			References:   []string{"https://learn.microsoft.com/en-us/windows-server/storage/file-server/smb-security"},
			Limitations:  []string{"Requires SMB 3.0+ clients."},
			SupportedOS:  winSupportedOS, MandatoryIn: winServerBaselines, Applicable: winAppAlways,
			Evaluate: winEvalBool("win.smb.server_encryption_enabled", true),
		},
		{
			ID: "LASA-WIN-SMB-006", Version: "1", Domain: "win-smb", Severity: "high",
			Title:        "SMB server rejects unencrypted access when encryption is enabled",
			Expected:     "win.smb.reject_unencrypted_access = true",
			Explanation:  "RejectUnencryptedAccess=$true prevents SMB clients from downgrading encrypted shares to cleartext connections.",
			Impact:       "Allowing unencrypted fallback permits legacy or downgraded clients to bypass share encryption.",
			Remediation:  "Run 'Set-SmbServerConfiguration -RejectUnencryptedAccess $true -Force'.",
			Verification: "Get-SmbServerConfiguration | Select-Object RejectUnencryptedAccess",
			References:   []string{"https://learn.microsoft.com/en-us/windows-server/storage/file-server/smb-security"},
			Limitations:  []string{"Legacy SMB 2.x clients cannot connect to shares requiring encryption."},
			SupportedOS:  winSupportedOS, MandatoryIn: winHighSecBaselines, Applicable: winAppAlways,
			Evaluate: winEvalBool("win.smb.reject_unencrypted_access", true),
		},
		{
			ID: "LASA-WIN-SMB-007", Version: "1", Domain: "win-smb", Severity: "critical",
			Title:        "Insecure guest SMB logons are disabled",
			Expected:     "win.smb.insecure_guest_disabled = true",
			Explanation:  "Disabling AllowInsecureGuestAuth prevents the SMB client from falling back to unauthenticated guest sessions that lack signing and encryption.",
			Impact:       "Allowing insecure guest logons lets rogue SMB servers serve trojanized files without authentication or integrity verification.",
			Remediation:  "Set HKLM\\SYSTEM\\CurrentControlSet\\Services\\LanmanWorkstation\\Parameters\\AllowInsecureGuestAuth = 0 via Group Policy.",
			Verification: "Get-SmbClientConfiguration | Select-Object EnableInsecureGuestLogons",
			References:   []string{"https://learn.microsoft.com/en-us/windows-server/storage/file-server/enable-insecure-guest-logons-smb2-and-smb3"},
			Limitations:  []string{"Unauthenticated consumer NAS shares will require proper user credentials."},
			SupportedOS:  winSupportedOS, MandatoryIn: winAllBaselines, Applicable: winAppAlways,
			Evaluate: winEvalBool("win.smb.insecure_guest_disabled", true),
		},
		{
			ID: "LASA-WIN-SMB-008", Version: "1", Domain: "win-smb", Severity: "high",
			Title:        "Null session access to SMB shares is restricted",
			Expected:     "win.smb.restrict_null_sess_access = true",
			Explanation:  "RestrictNullSessAccess=1 blocks unauthenticated null sessions from accessing shares and named pipes unless explicitly exempted.",
			Impact:       "Permitting null session access lets unauthenticated remote users enumerate shares and probe IPC$ pipes.",
			Remediation:  "Set HKLM\\SYSTEM\\CurrentControlSet\\Services\\LanManServer\\Parameters\\RestrictNullSessAccess = 1 via Group Policy.",
			Verification: "Get-ItemProperty -Path HKLM:\\SYSTEM\\CurrentControlSet\\Services\\LanManServer\\Parameters -Name RestrictNullSessAccess",
			References:   []string{"https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/security-policy-settings/network-access-restrict-anonymous-access-to-named-pipes-and-shares"},
			Limitations:  []string{"Pair with empty NullSessionPipes and NullSessionShares lists."},
			SupportedOS:  winSupportedOS, MandatoryIn: winAllBaselines, Applicable: winAppAlways,
			Evaluate: winEvalBool("win.smb.restrict_null_sess_access", true),
		},
		{
			ID: "LASA-WIN-SMB-009", Version: "1", Domain: "win-smb", Severity: "high",
			Title:        "No non-default SMB shares grant write access to Everyone or Authenticated Users",
			Expected:     "win.smb.insecure_writable_shares_count = 0",
			Explanation:  "World-writable file shares allow any domain user or compromised workstation to plant malicious files, LNK payloads, or ransomware.",
			Impact:       "Broadly writable shares accelerate malware propagation and facilitate credential harvesting via SCF/LNK watering holes.",
			Remediation:  "Restrict share and NTFS write permissions to specific security groups rather than Everyone or Authenticated Users.",
			Verification: "Get-SmbShare | Where-Object { -not $_.Special } | Get-SmbShareAccess",
			References:   []string{"https://learn.microsoft.com/en-us/windows-server/storage/file-server/smb-security"},
			Limitations:  []string{"Evaluates share-level permissions combined with underlying NTFS directory ACLs."},
			SupportedOS:  winSupportedOS, MandatoryIn: winAllBaselines, Applicable: winAppAlways,
			Evaluate: winEvalZero("win.smb.insecure_writable_shares_count"),
		},
		{
			ID: "LASA-WIN-SMB-010", Version: "1", Domain: "win-smb", Severity: "high",
			Title:        "No anonymous named pipes or anonymous shares are exposed",
			Expected:     "win.smb.anonymous_pipes_shares_count = 0",
			Explanation:  "Keeping NullSessionPipes and NullSessionShares empty prevents unauthenticated access to SMB endpoints and administrative shares.",
			Impact:       "Exposed anonymous pipes and shares expand remote reconnaissance and legacy RPC attack surface.",
			Remediation:  "Clear 'Network access: Named Pipes that can be accessed anonymously' and 'Network access: Shares that can be accessed anonymously' via Group Policy.",
			Verification: "Get-ItemProperty -Path HKLM:\\SYSTEM\\CurrentControlSet\\Services\\LanManServer\\Parameters -Name NullSessionPipes, NullSessionShares",
			References:   []string{"https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/security-policy-settings/network-access-named-pipes-that-can-be-accessed-anonymously"},
			Limitations:  []string{"Domain controllers may require specific default Netlogon/LSARPC pipes for domain operations."},
			SupportedOS:  winSupportedOS, MandatoryIn: winAllBaselines, Applicable: winAppAlways,
			Evaluate: winEvalZero("win.smb.anonymous_pipes_shares_count"),
		},

		// =====================================================================
		// 8. WINDOWS SERVICES & PRIVILEGE ESCALATION HYGIENE (win-services: 10 controls)
		// =====================================================================
		{
			ID: "LASA-WIN-SVC-001", Version: "1", Domain: "win-services", Severity: "high",
			Title:        "No Windows services have unquoted executable paths containing spaces",
			Expected:     "win.svc.unquoted_paths_count = 0",
			Explanation:  "Unquoted service ImagePath strings with spaces outside System32 allow Windows CreateProcess path-resolution hijacking if an intermediate directory is writable.",
			Impact:       "Attackers can drop a binary along the unquoted path to execute arbitrary code as LocalSystem on service startup.",
			Remediation:  "Enclose affected service ImagePath values in double quotes under HKLM\\SYSTEM\\CurrentControlSet\\Services\\<ServiceName>.",
			Verification: "Get-CimInstance Win32_Service | Where-Object { $_.PathName -and $_.PathName -notmatch '^\".*\"' -and $_.PathName -match ' ' }",
			References:   []string{"https://attack.mitre.org/techniques/T1574/009/", "https://cwe.mitre.org/data/definitions/428.html"},
			Limitations:  []string{"Exploitability depends on intermediate directory permissions, but quoting paths eliminates the bug class entirely."},
			SupportedOS:  winSupportedOS, MandatoryIn: winAllBaselines, Applicable: winAppAlways,
			Evaluate: winEvalZero("win.svc.unquoted_paths_count"),
		},
		{
			ID: "LASA-WIN-SVC-002", Version: "1", Domain: "win-services", Severity: "critical",
			Title:        "No Windows service binaries are writable by non-administrators",
			Expected:     "win.svc.writable_binaries_count = 0",
			Explanation:  "Service executables running under privileged accounts must only be modifiable by SYSTEM, TrustedInstaller, or Administrators.",
			Impact:       "A non-admin-writable service binary yields direct, reliable local privilege escalation to SYSTEM.",
			Remediation:  "Remove Write, Modify, and FullControl ACL grants for Users, Authenticated Users, and Everyone on affected service binaries.",
			Verification: "icacls <ServiceBinaryPath>",
			References:   []string{"https://attack.mitre.org/techniques/T1574/010/", "https://cwe.mitre.org/data/definitions/732.html"},
			Limitations:  []string{"Requires read access to service registry keys and executable file DACLs."},
			SupportedOS:  winSupportedOS, MandatoryIn: winAllBaselines, Applicable: winAppAlways,
			Evaluate: winEvalZero("win.svc.writable_binaries_count"),
		},
		{
			ID: "LASA-WIN-SVC-003", Version: "1", Domain: "win-services", Severity: "critical",
			Title:        "No Windows service binary directories allow non-admin file creation",
			Expected:     "win.svc.writable_binary_dirs_count = 0",
			Explanation:  "Writable service directories allow non-administrators to plant malicious DLLs for DLL search-order hijacking even when the service EXE itself is read-only.",
			Impact:       "DLL hijacking in a service directory executes attacker code under the service's elevated context.",
			Remediation:  "Harden directory ACLs for all service executable folders so only Administrators and SYSTEM can write files.",
			Verification: "icacls <ServiceBinaryDirectory>",
			References:   []string{"https://attack.mitre.org/techniques/T1574/001/", "https://cwe.mitre.org/data/definitions/427.html"},
			Limitations:  []string{"Inspects parent directories of registered service ImagePath binaries."},
			SupportedOS:  winSupportedOS, MandatoryIn: winAllBaselines, Applicable: winAppAlways,
			Evaluate: winEvalZero("win.svc.writable_binary_dirs_count"),
		},
		{
			ID: "LASA-WIN-SVC-004", Version: "1", Domain: "win-services", Severity: "critical",
			Title:        "No Windows services have weak DACLs granting non-admins configuration rights",
			Expected:     "win.svc.weak_dacls_count = 0",
			Explanation:  "Service DACLs granting SERVICE_CHANGE_CONFIG, WRITE_DAC, or WRITE_OWNER to non-administrators allow redirecting binPath to arbitrary commands.",
			Impact:       "Weak service permissions provide trivial privilege escalation to LocalSystem via 'sc config'.",
			Remediation:  "Reset weak service SDDL descriptors using 'sc sdset' so only SYSTEM and Administrators hold modification rights.",
			Verification: "sc sdshow <ServiceName>",
			References:   []string{"https://attack.mitre.org/techniques/T1574/011/", "https://learn.microsoft.com/en-us/windows/win32/services/service-security-and-access-rights"},
			Limitations:  []string{"Inspecting all service security descriptors requires elevated privileges."},
			SupportedOS:  winSupportedOS, MandatoryIn: winAllBaselines, Applicable: winAppAlways,
			Evaluate: winEvalZero("win.svc.weak_dacls_count"),
		},
		{
			ID: "LASA-WIN-SVC-005", Version: "1", Domain: "win-services", Severity: "high",
			Title:        "No LocalSystem services execute binaries from user-controlled or non-standard paths",
			Expected:     "win.svc.system_nonstandard_paths_count = 0",
			Explanation:  "Legitimate SYSTEM services reside under Windows\\System32 or Program Files rather than C:\\Users, Temp, or ProgramData.",
			Impact:       "SYSTEM services launching from user or temporary folders are strong indicators of insecure packaging or persistent malware.",
			Remediation:  "Investigate and remove unauthorized services or relocate legitimate services to protected Program Files directories.",
			Verification: "Get-CimInstance Win32_Service | Where-Object { $_.StartName -match 'LocalSystem' } | Select-Object Name, PathName",
			References:   []string{"https://attack.mitre.org/techniques/T1543/003/"},
			Limitations:  []string{"Some third-party agents install under ProgramData and require verification of ACLs and signatures."},
			SupportedOS:  winSupportedOS, MandatoryIn: winAllBaselines, Applicable: winAppAlways,
			Evaluate: winEvalZero("win.svc.system_nonstandard_paths_count"),
		},
		{
			ID: "LASA-WIN-SVC-006", Version: "1", Domain: "win-services", Severity: "high",
			Title:        "No Windows services have tampered or writable failure recovery commands",
			Expected:     "win.svc.suspicious_recovery_cmds_count = 0",
			Explanation:  "Service FailureCommand actions execute as LocalSystem when a service crashes and can be abused for covert persistence or privilege escalation.",
			Impact:       "Malicious or writable FailureCommand binaries run with SYSTEM privileges whenever the target service restarts.",
			Remediation:  "Inspect and remove unauthorized FailureCommand entries using 'sc failure' and verify executable permissions.",
			Verification: "Get-ChildItem HKLM:\\SYSTEM\\CurrentControlSet\\Services | Get-ItemProperty | Where-Object { $_.FailureCommand } | Select-Object PSChildName, FailureCommand",
			References:   []string{"https://attack.mitre.org/techniques/T1543/003/"},
			Limitations:  []string{"Legitimate recovery scripts must reside in admin-only directories and be code-signed."},
			SupportedOS:  winSupportedOS, MandatoryIn: winAllBaselines, Applicable: winAppAlways,
			Evaluate: winEvalZero("win.svc.suspicious_recovery_cmds_count"),
		},
		{
			ID: "LASA-WIN-SVC-007", Version: "1", Domain: "win-services", Severity: "high",
			Title:        "Print Spooler service is disabled on Servers and Domain Controllers",
			Expected:     "win.svc.print_spooler_disabled = true",
			Explanation:  "Disabling the Spooler service on servers without printing duties eliminates remote authentication coercion (PrinterBug) and spooler RCE exposure.",
			Impact:       "An active Print Spooler on Domain Controllers or servers enables remote Kerberos/NTLM coercion and local/remote privilege escalation.",
			Remediation:  "Stop and disable the Spooler service ('Stop-Service Spooler; Set-Service Spooler -StartupType Disabled').",
			Verification: "Get-Service -Name Spooler | Select-Object Name, Status, StartType",
			References:   []string{"https://learn.microsoft.com/en-us/defender-for-identity/security-assessment-print-spooler", "https://attack.mitre.org/techniques/T1187/"},
			Limitations:  []string{"Dedicated print servers require Print Spooler and should isolate print workloads with Point and Print restrictions."},
			SupportedOS:  winSupportedOS, MandatoryIn: winServerBaselines, Applicable: winAppIfTrue("win.platform.is_server", "Windows Server role"),
			Evaluate: winEvalBool("win.svc.print_spooler_disabled", true),
		},
		{
			ID: "LASA-WIN-SVC-008", Version: "1", Domain: "win-services", Severity: "high",
			Title:        "Remote Registry service is disabled",
			Expected:     "win.svc.remote_registry_disabled = true",
			Explanation:  "Disabling RemoteRegistry prevents remote administrative or attacker modification and extraction of local registry hives over SMB.",
			Impact:       "An active Remote Registry service aids remote reconnaissance, SAM/LSA key inspection, and persistence deployment.",
			Remediation:  "Set the RemoteRegistry service startup type to Disabled via Group Policy.",
			Verification: "Get-Service -Name RemoteRegistry | Select-Object Name, Status, StartType",
			References:   []string{"https://learn.microsoft.com/en-us/windows-server/security/windows-services/security-guidelines-for-disabling-system-services-in-windows-server"},
			Limitations:  []string{"Some legacy asset inventory scanners use Remote Registry and should migrate to modern agents or WinRM over HTTPS."},
			SupportedOS:  winSupportedOS, MandatoryIn: winAllBaselines, Applicable: winAppAlways,
			Evaluate: winEvalBool("win.svc.remote_registry_disabled", true),
		},
		{
			ID: "LASA-WIN-SVC-009", Version: "1", Domain: "win-services", Severity: "high",
			Title:        "Legacy insecure network services (Telnet, SNMP, TFTP, Simple TCP/IP) are absent or disabled",
			Expected:     "win.svc.legacy_insecure_services_count = 0",
			Explanation:  "Cleartext and unauthenticated legacy protocols (TlntSvr, SNMP, TFTP, SimpTcp) expand attack surface without modern security guarantees.",
			Impact:       "Enabled legacy services expose plaintext credentials, community strings, and unauthenticated file transfer endpoints.",
			Remediation:  "Uninstall Telnet, TFTP, Simple TCP/IP, and SNMP v1/v2c features or disable their services.",
			Verification: "Get-Service -Name TlntSvr, SNMP, SimpTcp -ErrorAction SilentlyContinue",
			References:   []string{"https://learn.microsoft.com/en-us/windows-server/security/windows-services/security-guidelines-for-disabling-system-services-in-windows-server"},
			Limitations:  []string{"SNMP monitoring environments should migrate to SNMPv3 or authenticated telemetry agents."},
			SupportedOS:  winSupportedOS, MandatoryIn: winAllBaselines, Applicable: winAppAlways,
			Evaluate: winEvalZero("win.svc.legacy_insecure_services_count"),
		},
		{
			ID: "LASA-WIN-SVC-010", Version: "1", Domain: "win-services", Severity: "medium",
			Title:        "Unnecessary discovery services (SSDP, UPnP, Peer Name Resolution) are disabled",
			Expected:     "win.svc.unnecessary_discovery_services_count = 0",
			Explanation:  "Disabling SSDPSRV, upnphost, and PNRPsvc reduces unnecessary multicast/broadcast listeners on enterprise workstations and servers.",
			Impact:       "Active UPnP and SSDP discovery listeners have a history of memory corruption flaws and local network spoofing abuse.",
			Remediation:  "Set SSDPSRV, upnphost, and PNRPsvc services to Disabled via Group Policy.",
			Verification: "Get-Service -Name SSDPSRV, upnphost, PNRPsvc -ErrorAction SilentlyContinue | Select-Object Name, Status, StartType",
			References:   []string{"https://learn.microsoft.com/en-us/windows-server/security/windows-services/security-guidelines-for-disabling-system-services-in-windows-server"},
			Limitations:  []string{"Home workstations casting to local UPnP media devices may require SSDP."},
			SupportedOS:  winSupportedOS, MandatoryIn: winEnterpriseServerBaselines, Applicable: winAppAlways,
			Evaluate: winEvalZero("win.svc.unnecessary_discovery_services_count"),
		},
	}
}

// winEvalItems adds one resource outcome for each file the collector recorded
// under key+".item.". The count evaluator still decides the verdict.
func winEvalItems(key string, evaluate func(*EvalContext) evalOutcome) func(*EvalContext) evalOutcome {
	return func(ctx *EvalContext) evalOutcome {
		out := evaluate(ctx)
		prefix := key + ".item."
		var names []string
		for name := range ctx.Obs {
			if strings.HasPrefix(name, prefix) {
				names = append(names, name)
			}
		}
		slices.Sort(names)
		for _, name := range names {
			o, _ := ctx.read(name)
			file := strings.TrimPrefix(name, prefix)
			ro := domain.ResourceOutcome{ResourceID: "file:" + o.Source, ResourceType: "file", ResourceName: file, Actual: o.Value, Evidence: []string{o.ID}}
			switch {
			case o.State == domain.Observed && o.Value == "signed":
				ro.Status = domain.ControlPass
			case o.State == domain.Observed && o.Value == "unsigned":
				ro.Status, ro.Reason = domain.ControlFail, "signature verification failed"
			default:
				ro.Status, ro.Reason = domain.ControlUnknown, "not verified"
			}
			out.ResourceOutcomes = append(out.ResourceOutcomes, ro)
			out.Evidence = append(out.Evidence, o.ID)
		}
		if n := len(out.ResourceOutcomes); n > 0 {
			out.ResourceCoverage = &domain.ResourceCoverage{Discovered: n, Applicable: n, Evaluated: n}
		}
		return out
	}
}
