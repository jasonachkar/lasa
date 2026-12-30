package windows

import (
	"context"
	"crypto/x509"
	"encoding/binary"
	"strings"
	"time"

	"github.com/jasonachkar/lasa/internal/authz/winacl"
	"github.com/jasonachkar/lasa/internal/collector"
	"github.com/jasonachkar/lasa/internal/domain"
	winplat "github.com/jasonachkar/lasa/internal/platform/windows"
)

const (
	// Windows removable disk setup class ID (public Microsoft Win32 constant).
	winRemovableDiskClass = "{53f5630d-b6bf-11d0-94f2-00a0c91efb8b}"
	// Windows Group Policy core registry extension ID (public Microsoft constant).
	winGPORegistryExt = "{00000000-0000-0000-0000-000000000000}"
	// Serialized CryptoAPI certificate property ID for X.509 DER payload (CERT_CERT_PROP_ID = 32).
	certPropIDDER uint32 = 32
)

// WorkstationPolicyStorageCollector collects read-only Windows desktop/browser/
// Office policies, filesystem hardening & ACLs, execution protection, BitLocker
// & removable/DMA/hibernation storage policies, TLS root certs & MachineKeys
// ACLs, domain GPO / MDM / Wi-Fi Sense posture, and software/runtime servicing.
type WorkstationPolicyStorageCollector struct {
	Provider winplat.SystemProvider
	HostID   string
	Now      func() time.Time
}

func (c WorkstationPolicyStorageCollector) ID() string { return "win-workstation-policy-storage" }

func (c WorkstationPolicyStorageCollector) Descriptor() collector.Descriptor {
	return collector.Descriptor{
		ID:       c.ID(),
		Version:  "1",
		Features: []string{"win-desktop", "win-filesystem", "win-execution", "win-storage", "win-tls", "win-policy", "win-packages"},
	}
}

func (c WorkstationPolicyStorageCollector) now() time.Time {
	if c.Now != nil {
		return c.Now().UTC()
	}
	return time.Now().UTC()
}

func (c WorkstationPolicyStorageCollector) Collect(ctx context.Context) (b domain.Batch) {
	b = collector.Begin(c.ID(), "Windows desktop, policy, storage, TLS, and runtime posture")
	defer collector.Finish(&b)

	if c.Provider == nil {
		b.Coverage.Inconclusive++
		return b
	}
	if cancelled(ctx) {
		b.Coverage.Skipped++
		return b
	}

	now := c.now()
	host := c.HostID
	if host == "" {
		host = "windows-host"
	}

	c.collectDesktopBrowsersAndOffice(&b, host, now)
	c.collectFilesystemHardening(&b, host, now)
	c.collectExecutionHardening(&b, host, now)
	c.collectStorageAndBitLocker(&b, host, now)
	c.collectTLSCertsAndMachineKeys(ctx, &b, host, now)
	c.collectPolicyGPOAndMDM(ctx, &b, host, now)
	c.collectPackagesAndRuntimes(&b, host, now)
	return b
}

func (c WorkstationPolicyStorageCollector) collectDesktopBrowsersAndOffice(b *domain.Batch, host string, now time.Time) {
	apps, appsErr := c.Provider.ListInstalledApps()
	hasApp := func(substrs ...string) bool {
		for _, a := range apps {
			name := strings.ToLower(a.Name)
			for _, sub := range substrs {
				if strings.Contains(name, sub) {
					return true
				}
			}
		}
		return false
	}

	// Microsoft Edge.
	_, edgeRegErr := c.Provider.EnumSubkeys(winplat.HKLM, `SOFTWARE\Microsoft\Edge`)
	_, edgePolErr := c.Provider.EnumValues(winplat.HKLM, `SOFTWARE\Policies\Microsoft\Edge`)
	edgePresent := edgeRegErr == nil || edgePolErr == nil || hasApp("microsoft edge")
	if edgePresent {
		recordObs(b, obsBool(host, "win.dsk.edge_present", true, `HKLM\SOFTWARE\Microsoft\Edge`, c.ID(), now))
		const edgePol = `SOFTWARE\Policies\Microsoft\Edge`
		ss, ssSrc, ssErr := readRegDWORD(c.Provider, [][3]string{{winplat.HKLM, edgePol, "SmartScreenEnabled"}})
		sp, _, spErr := readRegDWORD(c.Provider, [][3]string{{winplat.HKLM, edgePol, "SitePerProcess"}})
		if ssErr == nil && spErr == nil {
			recordObs(b, obsBool(host, "win.dsk.edge_policies_hardened", ss == 1 && sp == 1, ssSrc, c.ID(), now))
		} else if ssErr == nil {
			recordObs(b, obsBool(host, "win.dsk.edge_policies_hardened", ss == 1, ssSrc, c.ID(), now))
		} else {
			recordObs(b, obsUnknown(host, "win.dsk.edge_policies_hardened", regSource(winplat.HKLM, edgePol, ""), c.ID(), "Edge policy keys absent", ssErr, now))
		}
	} else if appsErr == nil {
		recordObs(b, obsBool(host, "win.dsk.edge_present", false, `Uninstall`, c.ID(), now))
		recordObs(b, obsNA(host, "win.dsk.edge_policies_hardened", "edge_absent", `Uninstall`, c.ID(), now))
	} else {
		recordObs(b, obsUnknown(host, "win.dsk.edge_present", `HKLM\SOFTWARE\Microsoft\Edge`, c.ID(), "installed apps unavailable", appsErr, now))
		recordObs(b, obsUnknown(host, "win.dsk.edge_policies_hardened", `HKLM\SOFTWARE\Policies\Microsoft\Edge`, c.ID(), "Edge presence unknown", appsErr, now))
	}

	// Chrome / Firefox.
	_, chromeRegErr := c.Provider.EnumSubkeys(winplat.HKLM, `SOFTWARE\Google\Chrome`)
	_, ffRegErr := c.Provider.EnumSubkeys(winplat.HKLM, `SOFTWARE\Mozilla\Mozilla Firefox`)
	altPresent := chromeRegErr == nil || ffRegErr == nil || hasApp("google chrome", "mozilla firefox")
	const chromePol = `SOFTWARE\Policies\Google\Chrome`
	const ffPol = `SOFTWARE\Policies\Mozilla\Firefox`
	if altPresent {
		recordObs(b, obsBool(host, "win.dsk.alt_browser_present", true, `HKLM\SOFTWARE\Google\Chrome`, c.ID(), now))
		sb, sbSrc, sbErr := readRegDWORD(c.Provider, [][3]string{{winplat.HKLM, chromePol, "SafeBrowsingProtectionLevel"}})
		ffTel, ffSrc, ffErr := readRegDWORD(c.Provider, [][3]string{{winplat.HKLM, ffPol, "DisableTelemetry"}})
		switch {
		case sbErr == nil:
			recordObs(b, obsBool(host, "win.dsk.alt_browser_policies_hardened", sb >= 1, sbSrc, c.ID(), now))
		case ffErr == nil:
			recordObs(b, obsBool(host, "win.dsk.alt_browser_policies_hardened", ffTel == 1, ffSrc, c.ID(), now))
		default:
			recordObs(b, obsUnknown(host, "win.dsk.alt_browser_policies_hardened", regSource(winplat.HKLM, chromePol, ""), c.ID(), "Chrome/Firefox policy keys absent", sbErr, now))
		}
	} else if appsErr == nil {
		recordObs(b, obsBool(host, "win.dsk.alt_browser_present", false, `Uninstall`, c.ID(), now))
		recordObs(b, obsNA(host, "win.dsk.alt_browser_policies_hardened", "alt_browser_absent", `Uninstall`, c.ID(), now))
	} else {
		recordObs(b, obsUnknown(host, "win.dsk.alt_browser_present", `Uninstall`, c.ID(), "installed apps unavailable", appsErr, now))
		recordObs(b, obsUnknown(host, "win.dsk.alt_browser_policies_hardened", regSource(winplat.HKLM, chromePol, ""), c.ID(), "alt browser presence unknown", appsErr, now))
	}

	// Browser Site Isolation + Safe Browsing combined check.
	eSS, eSrc, eErr := readRegDWORD(c.Provider, [][3]string{{winplat.HKLM, `SOFTWARE\Policies\Microsoft\Edge`, "SmartScreenEnabled"}})
	eIso, _, eIsoErr := readRegDWORD(c.Provider, [][3]string{{winplat.HKLM, `SOFTWARE\Policies\Microsoft\Edge`, "SitePerProcess"}})
	cSB, cSrc, cErr := readRegDWORD(c.Provider, [][3]string{{winplat.HKLM, chromePol, "SafeBrowsingProtectionLevel"}})
	cIso, _, cIsoErr := readRegDWORD(c.Provider, [][3]string{{winplat.HKLM, chromePol, "SitePerProcess"}})
	switch {
	case eErr == nil && eIsoErr == nil:
		ok := eSS == 1 && eIso == 1
		if cErr == nil && cSB == 0 {
			ok = false
		}
		if cIsoErr == nil && cIso == 0 {
			ok = false
		}
		recordObs(b, obsBool(host, "win.dsk.browser_isolation_safebrowsing", ok, eSrc, c.ID(), now))
	case cErr == nil && cIsoErr == nil:
		recordObs(b, obsBool(host, "win.dsk.browser_isolation_safebrowsing", cSB >= 1 && cIso == 1, cSrc, c.ID(), now))
	default:
		recordObs(b, obsUnknown(host, "win.dsk.browser_isolation_safebrowsing", regSource(winplat.HKLM, `SOFTWARE\Policies\Microsoft\Edge`, "SitePerProcess"), c.ID(),
			"Browser Site Isolation / Safe Browsing policies not observed", eErr, now))
	}

	// Microsoft Office & Outlook.
	_, offRegErr := c.Provider.EnumSubkeys(winplat.HKLM, `SOFTWARE\Microsoft\Office`)
	officePresent := offRegErr == nil || hasApp("microsoft office", "microsoft 365")
	if !officePresent {
		if appsErr == nil {
			recordObs(b, obsBool(host, "win.dsk.office_present", false, `Uninstall`, c.ID(), now))
			for _, k := range []string{
				"win.dsk.office_block_internet_macros",
				"win.dsk.office_protected_view",
				"win.dsk.office_dde_activex_ole_hardened",
				"win.dsk.outlook_attachments_hardened",
			} {
				recordObs(b, obsNA(host, k, "office_absent", `Uninstall`, c.ID(), now))
			}
		} else {
			recordObs(b, obsUnknown(host, "win.dsk.office_present", `HKLM\SOFTWARE\Microsoft\Office`, c.ID(), "Office inventory unavailable", appsErr, now))
			for _, k := range []string{
				"win.dsk.office_block_internet_macros",
				"win.dsk.office_protected_view",
				"win.dsk.office_dde_activex_ole_hardened",
				"win.dsk.outlook_attachments_hardened",
			} {
				recordObs(b, obsUnknown(host, k, `HKLM\SOFTWARE\Microsoft\Office`, c.ID(), "Office presence unknown", appsErr, now))
			}
		}
		return
	}

	recordObs(b, obsBool(host, "win.dsk.office_present", true, `HKLM\SOFTWARE\Microsoft\Office`, c.ID(), now))
	const wordSec = `Software\Policies\Microsoft\Office\16.0\word\security`
	const excelSec = `Software\Policies\Microsoft\Office\16.0\excel\security`
	const commonSec = `Software\Policies\Microsoft\Office\16.0\common\security`
	const outlookMail = `Software\Policies\Microsoft\Office\16.0\outlook\options\mail`

	if v, src, err := readRegDWORD(c.Provider, [][3]string{
		{winplat.HKCU, wordSec, "blockcontentexecutionfrominternet"},
		{winplat.HKLM, wordSec, "blockcontentexecutionfrominternet"},
		{winplat.HKCU, excelSec, "blockcontentexecutionfrominternet"},
	}); err == nil {
		recordObs(b, obsBool(host, "win.dsk.office_block_internet_macros", v == 1, src, c.ID(), now))
	} else {
		recordObs(b, obsUnknown(host, "win.dsk.office_block_internet_macros", src, c.ID(), "Office internet macro policy absent", err, now))
	}

	if v, src, err := readRegDWORD(c.Provider, [][3]string{
		{winplat.HKCU, wordSec + `\protectedview`, "disableinternetfilesinpv"},
		{winplat.HKLM, wordSec + `\protectedview`, "disableinternetfilesinpv"},
	}); err == nil {
		recordObs(b, obsBool(host, "win.dsk.office_protected_view", v == 0, src, c.ID(), now))
	} else {
		recordObs(b, obsUnknown(host, "win.dsk.office_protected_view", src, c.ID(), "Office Protected View policy absent", err, now))
	}

	if v, src, err := readRegDWORD(c.Provider, [][3]string{
		{winplat.HKCU, commonSec, "disableallactivex"},
		{winplat.HKLM, commonSec, "disableallactivex"},
	}); err == nil {
		recordObs(b, obsBool(host, "win.dsk.office_dde_activex_ole_hardened", v == 1, src, c.ID(), now))
	} else {
		recordObs(b, obsUnknown(host, "win.dsk.office_dde_activex_ole_hardened", src, c.ID(), "Office ActiveX/DDE/OLE policy absent", err, now))
	}

	if v, src, err := readRegDWORD(c.Provider, [][3]string{
		{winplat.HKCU, outlookMail, "blockextcontent"},
		{winplat.HKLM, outlookMail, "blockextcontent"},
	}); err == nil {
		recordObs(b, obsBool(host, "win.dsk.outlook_attachments_hardened", v == 1, src, c.ID(), now))
	} else {
		recordObs(b, obsUnknown(host, "win.dsk.outlook_attachments_hardened", src, c.ID(), "Outlook attachment/external content policy absent", err, now))
	}
}

func (c WorkstationPolicyStorageCollector) collectFilesystemHardening(b *domain.Batch, host string, now time.Time) {
	const fsKey = `SYSTEM\CurrentControlSet\Control\FileSystem`
	r2l, src1, err1 := readRegDWORD(c.Provider, [][3]string{{winplat.HKLM, fsKey, "SymlinkRemoteToLocalEvaluation"}})
	r2r, _, err2 := readRegDWORD(c.Provider, [][3]string{{winplat.HKLM, fsKey, "SymlinkRemoteToRemoteEvaluation"}})
	if err1 == nil && err2 == nil {
		recordObs(b, obsBool(host, "win.fs.symlink_eval_hardened", r2l == 0 && r2r == 0, src1, c.ID(), now))
	} else {
		recordObs(b, obsUnknown(host, "win.fs.symlink_eval_hardened", src1, c.ID(), "NTFS symlink evaluation policy unreadable", err1, now))
	}

	if direct, _, ok := evalPathNonAdminModify(c.Provider, `C:\`, true); ok {
		recordObs(b, obsBool(host, "win.fs.root_drive_acls_hardened", !direct, `C:\`, c.ID(), now))
	} else {
		recordObs(b, obsUnknown(host, "win.fs.root_drive_acls_hardened", `C:\`, c.ID(), "system drive root ACL unreadable", nil, now))
	}

	dropZones := []string{`C:\Windows\Temp`, `C:\ProgramData`}
	inspected := 0
	unrestricted := 0
	for _, dz := range dropZones {
		if direct, _, ok := evalPathNonAdminModify(c.Provider, dz, true); ok {
			inspected++
			if direct {
				unrestricted++
			}
		}
	}
	if inspected == 0 {
		recordObs(b, obsUnknown(host, "win.fs.unrestricted_temp_drop_zones_count", `C:\Windows\Temp; C:\ProgramData`, c.ID(), "temp/ProgramData ACLs unreadable", nil, now))
	} else {
		recordObs(b, obsInt(host, "win.fs.unrestricted_temp_drop_zones_count", unrestricted, `C:\Windows\Temp; C:\ProgramData`, c.ID(), now))
	}
}

func (c WorkstationPolicyStorageCollector) collectExecutionHardening(b *domain.Batch, host string, now time.Time) {
	const kernelKey = `SYSTEM\CurrentControlSet\Control\Session Manager\kernel`
	mitVal, errMit := c.Provider.ReadValue(winplat.HKLM, kernelKey, "MitigationOptions")
	sehop, srcSehop, errSehop := readRegDWORD(c.Provider, [][3]string{{winplat.HKLM, kernelKey, "DisableExceptionChainValidation"}})
	if errMit == nil || errSehop == nil {
		mitSet := errMit == nil && (mitVal.QWORD != 0 || hasNonZeroBytes(mitVal.Bytes))
		sehopOK := errSehop != nil || sehop == 0
		if errMit == nil && errSehop == nil {
			recordObs(b, obsBool(host, "win.exec.exploit_protection_hardened", mitSet && sehopOK, regSource(winplat.HKLM, kernelKey, "MitigationOptions"), c.ID(), now))
		} else if errSehop == nil && !sehopOK {
			recordObs(b, obsBool(host, "win.exec.exploit_protection_hardened", false, srcSehop, c.ID(), now))
		} else if errMit == nil && mitSet && !isAccessDenied(errSehop) {
			recordObs(b, obsBool(host, "win.exec.exploit_protection_hardened", true, regSource(winplat.HKLM, kernelKey, "MitigationOptions"), c.ID(), now))
		} else {
			uErr := errMit
			if uErr == nil {
				uErr = errSehop
			}
			recordObs(b, obsUnknown(host, "win.exec.exploit_protection_hardened", regSource(winplat.HKLM, kernelKey, "MitigationOptions"), c.ID(), "Exploit Protection MitigationOptions incomplete", uErr, now))
		}
	} else {
		recordObs(b, obsUnknown(host, "win.exec.exploit_protection_hardened", regSource(winplat.HKLM, kernelKey, "MitigationOptions"), c.ID(), "Exploit Protection registry keys unreadable", errMit, now))
	}

	// Driver Signature Enforcement from SystemStartOptions (checks NOINTEGRITYCHECKS / TESTSIGNING).
	if startOpts, src, err := readRegString(c.Provider, [][3]string{
		{winplat.HKLM, `SYSTEM\CurrentControlSet\Control`, "SystemStartOptions"},
	}); err == nil {
		upper := strings.ToUpper(startOpts)
		weak := strings.Contains(upper, "NOINTEGRITYCHECKS") || strings.Contains(upper, "TESTSIGNING") || strings.Contains(upper, "DISABLE_INTEGRITY_CHECKS")
		recordObs(b, obsBool(host, "win.exec.driver_signature_enforced", !weak, src, c.ID(), now))
	} else {
		recordObs(b, obsUnknown(host, "win.exec.driver_signature_enforced", src, c.ID(), "SystemStartOptions unreadable", err, now))
	}

	// Use native WinVerifyTrust offline Authenticode/catalog verification when available.
	// Completeness rule: a verified unsigned binary establishes FAIL; a partial or
	// truncated scan with zero failures MUST return Unknown rather than PASS.
	if ext, ok := c.Provider.(winplat.ExtendedNativeProvider); ok {
		if svcs, svcErr := c.Provider.ListServices(); svcErr == nil {
			const maxPrivChecks = 32
			vc := domain.VerificationCoverage{}
			var lastErr error
			for _, s := range svcs {
				acct := strings.ToLower(s.Account)
				if !strings.HasPrefix(acct, "localsystem") && !strings.Contains(acct, `nt authority\`) {
					continue
				}
				exe := extractServiceExecutablePath(s.BinaryPath)
				if exe == "" {
					vc.TotalApplicable++
					vc.Skipped++
					continue
				}
				vc.TotalApplicable++
				vc.Discovered++
				if vc.Verified+vc.Unavailable >= maxPrivChecks {
					vc.Skipped++
					vc.Truncated = true
					continue
				}
				st, err := ext.VerifyFileSignature(exe)
				if err != nil {
					vc.Unavailable++
					if lastErr == nil {
						lastErr = err
					}
					continue
				}
				failed, incomplete := classifySignatureEvidence(st)
				if incomplete {
					vc.Unavailable++
					if lastErr == nil {
						lastErr = errIncompleteSignature
					}
					continue
				}
				vc.Verified++
				if failed {
					vc.Failed++
				}
			}
			vc.ComputeComplete()
			lim := vc.LimitationString("privileged services")
			if vc.Failed > 0 {
				o := obsInt(host, "win.exec.unsigned_privileged_exes_count", vc.Failed, `WinVerifyTrust/PrivilegedServices`, c.ID(), now)
				if !vc.CoverageComplete {
					o.Completeness = "partial"
				}
				o.Limitations = append(o.Limitations, lim)
				recordObs(b, o)
				return
			}
			if vc.CoverageComplete {
				o := obsInt(host, "win.exec.unsigned_privileged_exes_count", 0, `WinVerifyTrust/PrivilegedServices`, c.ID(), now)
				o.Completeness = "complete"
				o.Limitations = append(o.Limitations, lim)
				recordObs(b, o)
				return
			}
			if vc.TotalApplicable == 0 {
				recordObs(b, obsNA(host, "win.exec.unsigned_privileged_exes_count", "no_privileged_services_discovered", `WinVerifyTrust/PrivilegedServices`, c.ID(), now))
				return
			}
			o := obsUnknown(host, "win.exec.unsigned_privileged_exes_count", `WinVerifyTrust/PrivilegedServices`, c.ID(),
				"Incomplete privileged service signature verification cannot establish trust: "+lim, lastErr, now)
			if vc.Verified > 0 {
				o.ReasonCode = domain.ReasonPartialEvidence
				o.Completeness = "partial"
			}
			o.Limitations = append(o.Limitations, lim)
			recordObs(b, o)
			return
		}
	}
	recordObs(b, obsUnknown(host, "win.exec.unsigned_privileged_exes_count", `WinVerifyTrust/PrivilegedServices`, c.ID(),
		"Authenticode verification of privileged service binaries requires native WinVerifyTrust API binding", nil, now))
}

func extractServiceExecutablePath(raw string) string {
	s := strings.TrimSpace(raw)
	if s == "" {
		return ""
	}
	if strings.HasPrefix(s, `"`) {
		if end := strings.Index(s[1:], `"`); end > 0 {
			return s[1 : 1+end]
		}
		s = strings.TrimPrefix(s, `"`)
	}
	low := strings.ToLower(s)
	for off := 0; off < len(low); {
		rel := strings.Index(low[off:], ".exe")
		if rel < 0 {
			break
		}
		idx := off + rel
		end := idx + 4
		if idx > 0 && (end == len(low) || low[end] == ' ' || low[end] == '\t') {
			return s[:end]
		}
		off = idx + 4
	}
	if idx := strings.IndexByte(s, ' '); idx > 0 {
		return s[:idx]
	}
	return s
}

func hasNonZeroBytes(b []byte) bool {
	for _, x := range b {
		if x != 0 {
			return true
		}
	}
	return false
}

func (c WorkstationPolicyStorageCollector) collectStorageAndBitLocker(b *domain.Batch, host string, now time.Time) {
	const fveKey = `SOFTWARE\Policies\Microsoft\FVE`
	const blStatusKey = `SYSTEM\CurrentControlSet\Control\BitLocker\Status`

	// Try native read-only BitLocker WMI query first (never collects recovery keys).
	var blVolumes []winplat.BitLockerVolumeStatus
	var blErr error
	hasExt := false
	if ext, ok := c.Provider.(winplat.ExtendedNativeProvider); ok {
		hasExt = true
		blVolumes, blErr = ext.QueryBitLockerVolumes()
	}

	// Runtime OS/fixed BitLocker volume protection cannot be proven by GPO alone.
	if hasExt && blErr == nil && len(blVolumes) > 0 {
		osProtected := false
		osFound := false
		fixedTotal := 0
		fixedProtected := 0
		tpmObserved := false
		tpmProtected := true
		for _, v := range blVolumes {
			if v.IsOSVolume {
				osFound = true
				osProtected = v.ProtectionStatus == 1
				if v.TPMProtectorObserved {
					tpmObserved = true
					tpmProtected = tpmProtected && v.HasTPMProtector
				}
			} else {
				fixedTotal++
				if v.ProtectionStatus == 1 {
					fixedProtected++
				}
			}
		}
		if osFound {
			recordObs(b, obsBool(host, "win.stor.bitlocker_os_protected", osProtected, `WMI/Win32_EncryptableVolume`, c.ID(), now))
		} else {
			recordObs(b, obsUnknown(host, "win.stor.bitlocker_os_protected", `WMI/Win32_EncryptableVolume`, c.ID(), "OS volume not returned by BitLocker query", nil, now))
		}
		if fixedTotal > 0 {
			recordObs(b, obsBool(host, "win.stor.bitlocker_fixed_protected", fixedProtected == fixedTotal, `WMI/Win32_EncryptableVolume`, c.ID(), now))
		} else {
			recordObs(b, obsNA(host, "win.stor.bitlocker_fixed_protected", "no_fixed_data_volumes", `WMI/Win32_EncryptableVolume`, c.ID(), now))
		}
		if tpmObserved {
			recordObs(b, obsBool(host, "win.stor.bitlocker_tpm_protector", tpmProtected, `WMI/Win32_EncryptableVolume`, c.ID(), now))
		} else {
			recordObs(b, obsUnknown(host, "win.stor.bitlocker_tpm_protector", `WMI/Win32_EncryptableVolume`, c.ID(), "TPM key protector status not reported by BitLocker provider", nil, now))
		}
	} else {
		if bootStatus, src, err := readRegDWORD(c.Provider, [][3]string{{winplat.HKLM, blStatusKey, "BootStatus"}}); err == nil {
			// BootStatus == 1 indicates BitLocker boot volume active protection when populated by Windows.
			recordObs(b, obsBool(host, "win.stor.bitlocker_os_protected", bootStatus == 1, src, c.ID(), now))
		} else {
			recordObs(b, obsUnknown(host, "win.stor.bitlocker_os_protected", regSource(winplat.HKLM, blStatusKey, "BootStatus"), c.ID(),
				"Live BitLocker OS volume protection status requires BitLocker FVE/WMI interface", err, now))
		}
		recordObs(b, obsUnknown(host, "win.stor.bitlocker_fixed_protected", `BitLocker/FixedVolumes`, c.ID(),
			"Per-volume BitLocker fixed drive encryption status requires native FVE/WMI Win32_EncryptableVolume query", blErr, now))

		if useTPM, src, err := readRegDWORD(c.Provider, [][3]string{{winplat.HKLM, fveKey, "UseTPM"}}); err == nil {
			if useTPM == 0 {
				recordObs(b, obsBool(host, "win.stor.bitlocker_tpm_protector", false, src, c.ID(), now))
			} else if useTPMPin, _, perr := readRegDWORD(c.Provider, [][3]string{{winplat.HKLM, fveKey, "UseTPMPIN"}}); perr == nil && (useTPM == 1 || useTPMPin == 1) {
				if bs, _, berr := readRegDWORD(c.Provider, [][3]string{{winplat.HKLM, blStatusKey, "BootStatus"}}); berr == nil && bs == 1 {
					recordObs(b, obsBool(host, "win.stor.bitlocker_tpm_protector", true, src, c.ID(), now))
				} else {
					recordObs(b, obsUnknown(host, "win.stor.bitlocker_tpm_protector", src, c.ID(), "FVE TPM policy set, but live BitLocker protector status requires FVE query", berr, now))
				}
			} else {
				recordObs(b, obsUnknown(host, "win.stor.bitlocker_tpm_protector", src, c.ID(), "Live BitLocker TPM key protector status requires FVE query", nil, now))
			}
		} else {
			recordObs(b, obsUnknown(host, "win.stor.bitlocker_tpm_protector", src, c.ID(), "BitLocker TPM protector evidence unavailable", err, now))
		}
	}

	if reqBak, src, err := readRegDWORD(c.Provider, [][3]string{{winplat.HKLM, fveKey, "OSRequireActiveDirectoryBackup"}}); err == nil {
		recordObs(b, obsBool(host, "win.stor.bitlocker_recovery_backup_required", reqBak == 1, src, c.ID(), now))
	} else {
		recordObs(b, obsUnknown(host, "win.stor.bitlocker_recovery_backup_required", src, c.ID(), "BitLocker recovery backup policy not set", err, now))
	}

	const remPol = `SOFTWARE\Policies\Microsoft\Windows\RemovableStorageDevices`
	denyAll, srcRem, errAll := readRegDWORD(c.Provider, [][3]string{{winplat.HKLM, remPol, "Deny_All"}})
	denyExec, _, errExec := readRegDWORD(c.Provider, [][3]string{{winplat.HKLM, remPol + `\` + winRemovableDiskClass, "Deny_Execute"}})
	rdvDeny, _, errRDV := readRegDWORD(c.Provider, [][3]string{{winplat.HKLM, fveKey, "RDVDenyWriteAccess"}})
	switch {
	case errAll == nil && denyAll == 1:
		recordObs(b, obsBool(host, "win.stor.removable_storage_restricted", true, srcRem, c.ID(), now))
	case errExec == nil || errRDV == nil:
		restricted := (errExec == nil && denyExec == 1) || (errRDV == nil && rdvDeny == 1)
		recordObs(b, obsBool(host, "win.stor.removable_storage_restricted", restricted, srcRem, c.ID(), now))
	case errAll == nil:
		recordObs(b, obsBool(host, "win.stor.removable_storage_restricted", false, srcRem, c.ID(), now))
	default:
		recordObs(b, obsUnknown(host, "win.stor.removable_storage_restricted", srcRem, c.ID(), "Removable storage restriction policy not set", errAll, now))
	}

	if dma, src, err := readRegDWORD(c.Provider, [][3]string{
		{winplat.HKLM, `SOFTWARE\Policies\Microsoft\Windows\Kernel DMA Protection`, "DeviceEnumerationPolicy"},
	}); err == nil {
		// 0 = Block all external DMA-capable devices while locked; 1 = Only after log-in; 2 = Allow all.
		recordObs(b, obsBool(host, "win.stor.dma_lockscreen_protection", dma == 0 || dma == 1, src, c.ID(), now))
	} else {
		recordObs(b, obsUnknown(host, "win.stor.dma_lockscreen_protection", src, c.ID(), "Kernel DMA Protection policy not set", err, now))
	}

	hib, srcHib, errHib := readRegDWORD(c.Provider, [][3]string{{winplat.HKLM, `SYSTEM\CurrentControlSet\Control\Power`, "HibernateEnabled"}})
	efs, _, errEfs := readRegDWORD(c.Provider, [][3]string{
		{winplat.HKLM, `SOFTWARE\Policies\Microsoft\Windows NT\CurrentVersion\EFS`, "EfsConfiguration"},
		{winplat.HKLM, `SYSTEM\CurrentControlSet\Control\FileSystem`, "NtfsDisableEncryption"},
	})
	if errHib == nil && errEfs == nil {
		recordObs(b, obsBool(host, "win.stor.hibernation_efs_hardened", hib == 0 && efs == 1, srcHib, c.ID(), now))
	} else if errHib == nil {
		recordObs(b, obsBool(host, "win.stor.hibernation_efs_hardened", hib == 0, srcHib, c.ID(), now))
	} else {
		recordObs(b, obsUnknown(host, "win.stor.hibernation_efs_hardened", srcHib, c.ID(), "Hibernation/EFS policy unreadable", errHib, now))
	}
}

func (c WorkstationPolicyStorageCollector) collectTLSCertsAndMachineKeys(ctx context.Context, b *domain.Batch, host string, now time.Time) {
	// 1. LocalMachine Trusted Root CA store (expired or weak-signature DER certs in serialized Blob).
	const rootCertsKey = `SOFTWARE\Microsoft\SystemCertificates\ROOT\Certificates`
	subs, err := c.Provider.EnumSubkeys(winplat.HKLM, rootCertsKey)
	if err != nil {
		recordObs(b, obsUnknown(host, "win.tls.suspicious_root_certs_count", regSource(winplat.HKLM, rootCertsKey, ""), c.ID(), "Trusted Root CA registry store unreadable", err, now))
	} else {
		parsed := 0
		suspicious := 0
		limit := len(subs)
		if limit > 512 {
			limit = 512
		}
		for _, thumb := range subs[:limit] {
			if cancelled(ctx) {
				break
			}
			v, verr := c.Provider.ReadValue(winplat.HKLM, rootCertsKey+`\`+thumb, "Blob")
			if verr != nil || len(v.Bytes) == 0 {
				continue
			}
			der := extractDERFromCryptoBlob(v.Bytes)
			if len(der) == 0 {
				continue
			}
			cert, perr := x509.ParseCertificate(der)
			if perr != nil {
				continue
			}
			parsed++
			if cert.NotAfter.Before(now) || cert.SignatureAlgorithm == x509.MD2WithRSA || cert.SignatureAlgorithm == x509.MD5WithRSA {
				suspicious++
			}
		}
		if parsed == 0 {
			recordObs(b, obsUnknown(host, "win.tls.suspicious_root_certs_count", regSource(winplat.HKLM, rootCertsKey, ""), c.ID(), "no parseable X.509 certificate blobs found in ROOT store", nil, now))
		} else {
			recordObs(b, obsInt(host, "win.tls.suspicious_root_certs_count", suspicious, regSource(winplat.HKLM, rootCertsKey, ""), c.ID(), now))
		}
	}

	// 2. MachineKeys private key file ACLs (non-admin read or modify).
	const mkDir = `C:\ProgramData\Microsoft\Crypto\RSA\MachineKeys`
	entries, derr := c.Provider.ReadDir(mkDir, MaxMachineKeys)
	if derr != nil {
		recordObs(b, obsUnknown(host, "win.tls.weak_private_key_acls_count", mkDir, c.ID(), "MachineKeys directory unreadable", derr, now))
		return
	}
	inspected := 0
	weak := 0
	stdTok := winacl.StandardUserToken()
	for _, e := range entries {
		if cancelled(ctx) {
			break
		}
		if e.IsDir || e.IsReparsePoint {
			continue
		}
		rawSD := e.RawSD
		if len(rawSD) == 0 {
			var serr error
			rawSD, serr = c.Provider.GetFileSD(e.Path)
			if serr != nil || len(rawSD) == 0 {
				continue
			}
		}
		sd, perr := winacl.ParseBinarySD(rawSD)
		if perr != nil {
			continue
		}
		inspected++
		canRead := winacl.Evaluate(stdTok, sd, winacl.ObjectFile, winacl.FileReadData).Outcome == winacl.Allow
		canMod := winacl.NonAdminCanModify(sd, winacl.ObjectFile).Outcome == winacl.Allow
		if canRead || canMod {
			weak++
		}
	}
	if inspected == 0 && len(entries) > 0 {
		recordObs(b, obsUnknown(host, "win.tls.weak_private_key_acls_count", mkDir, c.ID(), "MachineKeys file security descriptors unreadable", nil, now))
		return
	}
	recordObs(b, obsInt(host, "win.tls.weak_private_key_acls_count", weak, mkDir, c.ID(), now))
}

// extractDERFromCryptoBlob parses Microsoft's serialized CryptoAPI certificate
// store record format: repeated [PropID:uint32][Reserved:uint32][DataLen:uint32][Data...].
func extractDERFromCryptoBlob(blob []byte) []byte {
	// If blob already starts with ASN.1 SEQUENCE (0x30 0x82 / 0x30 0x81), treat as raw DER.
	if len(blob) >= 4 && blob[0] == 0x30 && (blob[1] == 0x82 || blob[1] == 0x81) {
		return blob
	}
	cur := blob
	for len(cur) >= 12 {
		propID := binary.LittleEndian.Uint32(cur[0:4])
		dataLen := binary.LittleEndian.Uint32(cur[8:12])
		cur = cur[12:]
		if uint64(dataLen) > uint64(len(cur)) {
			return nil
		}
		if propID == certPropIDDER {
			return cur[:dataLen]
		}
		cur = cur[dataLen:]
	}
	return nil
}

func (c WorkstationPolicyStorageCollector) collectPolicyGPOAndMDM(ctx context.Context, b *domain.Batch, host string, now time.Time) {
	info, infoErr := c.Provider.GetOSInfo()
	if infoErr == nil && info.IsDomainJoined && strings.TrimSpace(info.Domain) != "" {
		recordObs(b, obsObserved(host, "win.pol.domain_name", strings.TrimSpace(info.Domain), `OSInfo\Domain`, c.ID(), now))
		gpoKey := `SOFTWARE\Microsoft\Windows\CurrentVersion\Group Policy\State\Machine\Extension-List\` + winGPORegistryExt
		status, src, serr := readRegDWORD(c.Provider, [][3]string{{winplat.HKLM, gpoKey, "Status"}})
		if serr == nil {
			recordObs(b, obsBool(host, "win.pol.gpo_processing_healthy", status == 0, src, c.ID(), now))
		} else {
			recordObs(b, obsUnknown(host, "win.pol.gpo_processing_healthy", src, c.ID(), "Group Policy processing state unreadable", serr, now))
		}
	} else if infoErr == nil {
		recordObs(b, obsNA(host, "win.pol.domain_name", "workgroup", `OSInfo\Domain`, c.ID(), now))
		recordObs(b, obsNA(host, "win.pol.gpo_processing_healthy", "workgroup", `OSInfo\Domain`, c.ID(), now))
	} else {
		recordObs(b, obsUnknown(host, "win.pol.domain_name", `OSInfo\Domain`, c.ID(), "OS domain membership unavailable", infoErr, now))
		recordObs(b, obsUnknown(host, "win.pol.gpo_processing_healthy", `Group Policy\State`, c.ID(), "OS domain membership unavailable", infoErr, now))
	}

	const enrollKey = `SOFTWARE\Microsoft\Enrollments`
	if subs, err := c.Provider.EnumSubkeys(winplat.HKLM, enrollKey); err == nil {
		enrolled := false
		compliant := false
		complianceObserved := false
		var denied refusals
		for _, sub := range subs {
			if cancelled(ctx) {
				break
			}
			prov, _, perr := readRegString(c.Provider, [][3]string{{winplat.HKLM, enrollKey + `\` + sub, "ProviderID"}})
			denied.note(perr)
			if perr != nil || strings.TrimSpace(prov) == "" {
				continue
			}
			enrolled = true
			if st, _, serr := readRegDWORD(c.Provider, [][3]string{{winplat.HKLM, enrollKey + `\` + sub, "EnrollmentState"}}); serr == nil {
				complianceObserved = true
				if st == 1 {
					compliant = true
				}
			}
		}
		if !enrolled && denied.err != nil {
			recordObs(b, denied.unknown(host, "win.pol.mdm_enrolled", regSource(winplat.HKLM, enrollKey, ""), c.ID(), now))
		} else {
			recordObs(b, obsBool(host, "win.pol.mdm_enrolled", enrolled, regSource(winplat.HKLM, enrollKey, ""), c.ID(), now))
		}
		if !enrolled && denied.err != nil {
			recordObs(b, denied.unknown(host, "win.pol.mdm_compliant", regSource(winplat.HKLM, enrollKey, ""), c.ID(), now))
		} else if !enrolled {
			recordObs(b, obsNA(host, "win.pol.mdm_compliant", "mdm_not_enrolled", regSource(winplat.HKLM, enrollKey, ""), c.ID(), now))
		} else if complianceObserved {
			recordObs(b, obsBool(host, "win.pol.mdm_compliant", compliant, regSource(winplat.HKLM, enrollKey, ""), c.ID(), now))
		} else {
			recordObs(b, obsUnknown(host, "win.pol.mdm_compliant", regSource(winplat.HKLM, enrollKey, ""), c.ID(), "MDM EnrollmentState unreadable", nil, now))
		}
	} else {
		recordObs(b, obsUnknown(host, "win.pol.mdm_enrolled", regSource(winplat.HKLM, enrollKey, ""), c.ID(), "MDM Enrollments key unreadable", err, now))
		recordObs(b, obsUnknown(host, "win.pol.mdm_compliant", regSource(winplat.HKLM, enrollKey, ""), c.ID(), "MDM enrollment state unknown", err, now))
	}

	if v, src, err := readRegDWORD(c.Provider, [][3]string{
		{winplat.HKLM, `SOFTWARE\Microsoft\WcmSvc\wifinetworkmanager\config`, "AutoConnectAllowedOEM"},
		{winplat.HKLM, `SOFTWARE\Policies\Microsoft\Windows\WcmSvc\GroupPolicy`, "AllowWiFiHotSpotReporting"},
	}); err == nil {
		recordObs(b, obsBool(host, "win.pol.wifi_sense_disabled", v == 0, src, c.ID(), now))
	} else {
		recordObs(b, obsUnknown(host, "win.pol.wifi_sense_disabled", src, c.ID(), "Wi-Fi Sense policy unreadable", err, now))
	}
}

func (c WorkstationPolicyStorageCollector) collectPackagesAndRuntimes(b *domain.Batch, host string, now time.Time) {
	if info, err := c.Provider.GetOSInfo(); err == nil && info.BuildNumber > 0 {
		recordObs(b, obsBool(host, "win.pkg.os_build_serviced", isSupportedWindowsBuild(info.BuildNumber, info.IsServer), `OSInfo\BuildNumber`, c.ID(), now))
	} else {
		recordObs(b, obsUnknown(host, "win.pkg.os_build_serviced", `OSInfo\BuildNumber`, c.ID(), "Windows OS build number unavailable", err, now))
	}

	apps, appsErr := c.Provider.ListInstalledApps()
	ndpRel, _, ndpErr := readRegDWORD(c.Provider, [][3]string{{winplat.HKLM, `SOFTWARE\Microsoft\NET Framework Setup\NDP\v4\Full`, "Release"}})
	if appsErr != nil && ndpErr != nil {
		recordObs(b, obsUnknown(host, "win.pkg.eol_dotnet_count", `Uninstall; NDP\v4\Full`, c.ID(), "installed software and .NET NDP keys unavailable", appsErr, now))
	} else {
		eolDotNet := 0
		if ndpErr == nil && ndpRel > 0 && ndpRel < 394802 { // < .NET Framework 4.6.2
			eolDotNet++
		}
		for _, a := range apps {
			name := strings.ToLower(a.Name)
			ver := strings.TrimSpace(a.Version)
			if strings.Contains(name, ".net core") || strings.Contains(name, "microsoft .net runtime") || strings.Contains(name, "microsoft windows desktop runtime") {
				if hasAnyPrefix(ver, "1.", "2.", "3.", "5.", "6.", "7.") {
					eolDotNet++
				}
			}
		}
		recordObs(b, obsInt(host, "win.pkg.eol_dotnet_count", eolDotNet, `Uninstall; NDP\v4\Full`, c.ID(), now))
	}

	if appsErr != nil {
		recordObs(b, obsUnknown(host, "win.pkg.eol_runtimes_count", `Uninstall`, c.ID(), "installed software inventory unavailable", appsErr, now))
	} else {
		eolRuntimes := 0
		for _, a := range apps {
			name := strings.ToLower(a.Name)
			ver := strings.TrimSpace(a.Version)
			switch {
			case strings.Contains(name, "python") && hasAnyPrefix(ver, "2.", "3.0.", "3.1.", "3.2.", "3.3.", "3.4.", "3.5.", "3.6.", "3.7.", "3.8."):
				eolRuntimes++
			case strings.Contains(name, "java ") && hasAnyPrefix(ver, "6.", "7.", "9.", "10.", "11.0.0", "12.", "13.", "14.", "15.", "16.", "18.", "19.", "20."):
				eolRuntimes++
			case strings.Contains(name, "openssl") && hasAnyPrefix(ver, "0.", "1.0.", "1.1."):
				eolRuntimes++
			}
		}
		recordObs(b, obsInt(host, "win.pkg.eol_runtimes_count", eolRuntimes, `Uninstall`, c.ID(), now))
	}

	// Use native WinVerifyTrust offline signature check on installed app executables when available.
	// Completeness rule: a verified unsigned binary establishes FAIL; a partial or
	// truncated scan with zero failures MUST return Unknown rather than PASS.
	if ext, ok := c.Provider.(winplat.ExtendedNativeProvider); ok {
		const maxAppChecks = 32
		vc := domain.VerificationCoverage{}
		var lastErr error
		for _, a := range apps {
			exe := extractServiceExecutablePath(a.UninstallString)
			if exe == "" || !strings.HasSuffix(strings.ToLower(exe), ".exe") {
				vc.TotalApplicable++
				vc.Skipped++
				continue
			}
			vc.TotalApplicable++
			vc.Discovered++
			if vc.Verified+vc.Unavailable >= maxAppChecks {
				vc.Skipped++
				vc.Truncated = true
				continue
			}
			st, err := ext.VerifyFileSignature(exe)
			if err != nil {
				vc.Unavailable++
				if lastErr == nil {
					lastErr = err
				}
				continue
			}
			failed, incomplete := classifySignatureEvidence(st)
			if incomplete {
				vc.Unavailable++
				if lastErr == nil {
					lastErr = errIncompleteSignature
				}
				continue
			}
			vc.Verified++
			if failed {
				vc.Failed++
			}
		}
		vc.ComputeComplete()
		lim := vc.LimitationString("ProgramFiles executables")
		if vc.Failed > 0 {
			o := obsInt(host, "win.pkg.unsigned_program_files_count", vc.Failed, `WinVerifyTrust/ProgramFiles`, c.ID(), now)
			if !vc.CoverageComplete {
				o.Completeness = "partial"
			}
			o.Limitations = append(o.Limitations, lim)
			recordObs(b, o)
		} else if vc.CoverageComplete {
			o := obsInt(host, "win.pkg.unsigned_program_files_count", 0, `WinVerifyTrust/ProgramFiles`, c.ID(), now)
			o.Completeness = "complete"
			o.Limitations = append(o.Limitations, lim)
			recordObs(b, o)
		} else if appsErr == nil && vc.TotalApplicable == 0 {
			recordObs(b, obsNA(host, "win.pkg.unsigned_program_files_count", "no_installed_executables_discovered", `WinVerifyTrust/ProgramFiles`, c.ID(), now))
		} else {
			uErr := lastErr
			if uErr == nil {
				uErr = appsErr
			}
			o := obsUnknown(host, "win.pkg.unsigned_program_files_count", `WinVerifyTrust/ProgramFiles`, c.ID(),
				"Incomplete installed-application signature verification cannot establish trust: "+lim, uErr, now)
			if vc.Verified > 0 {
				o.ReasonCode = domain.ReasonPartialEvidence
				o.Completeness = "partial"
			}
			o.Limitations = append(o.Limitations, lim)
			recordObs(b, o)
		}
	} else {
		recordObs(b, obsUnknown(host, "win.pkg.unsigned_program_files_count", `WinVerifyTrust/ProgramFiles`, c.ID(),
			"Authenticode signature verification of Program Files executables requires native WinVerifyTrust API binding", nil, now))
	}

	storePriv, srcStore, errStore := readRegDWORD(c.Provider, [][3]string{
		{winplat.HKLM, `SOFTWARE\Policies\Microsoft\WindowsStore`, "RequirePrivateStoreOnly"},
		{winplat.HKLM, `SOFTWARE\Policies\Microsoft\WindowsStore`, "RemoveWindowsStore"},
	})
	wingetPol, _, errWinget := readRegDWORD(c.Provider, [][3]string{
		{winplat.HKLM, `SOFTWARE\Policies\Microsoft\Windows\AppInstaller`, "EnableAllowedSources"},
		{winplat.HKLM, `SOFTWARE\Policies\Microsoft\Windows\AppInstaller`, "EnableAppInstaller"},
	})
	if errStore == nil || errWinget == nil {
		restricted := (errStore == nil && storePriv == 1) || (errWinget == nil && wingetPol == 1)
		recordObs(b, obsBool(host, "win.pkg.package_sources_restricted", restricted, srcStore, c.ID(), now))
	} else {
		recordObs(b, obsUnknown(host, "win.pkg.package_sources_restricted", srcStore, c.ID(), "Windows Store and Winget source policies not set", errStore, now))
	}

	if htaCmd, src, err := readRegString(c.Provider, [][3]string{
		{winplat.HKLM, `SOFTWARE\Classes\htafile\shell\open\command`, ""},
		{winplat.HKCR, `htafile\shell\open\command`, ""},
	}); err == nil {
		restricted := !strings.Contains(strings.ToLower(htaCmd), "mshta.exe")
		recordObs(b, obsBool(host, "win.pkg.hta_restricted", restricted, src, c.ID(), now))
	} else if assoc, srcA, errA := readRegString(c.Provider, [][3]string{{winplat.HKLM, `SOFTWARE\Classes\.hta`, ""}}); errA == nil {
		recordObs(b, obsBool(host, "win.pkg.hta_restricted", !strings.EqualFold(assoc, "htafile"), srcA, c.ID(), now))
	} else {
		recordObs(b, obsUnknown(host, "win.pkg.hta_restricted", src, c.ID(), "HTA file association registry keys unreadable", err, now))
	}
}

func hasAnyPrefix(s string, prefixes ...string) bool {
	for _, p := range prefixes {
		if strings.HasPrefix(s, p) {
			return true
		}
	}
	return false
}
