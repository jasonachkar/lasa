package windows

import (
	"context"
	"strings"
	"time"

	"github.com/jasonachkar/lasa/internal/collector"
	"github.com/jasonachkar/lasa/internal/domain"
	winplat "github.com/jasonachkar/lasa/internal/platform/windows"
)

// PlatformBootCollector collects Domain 1 (win-platform) host metadata,
// OS build/servicing state, Secure Boot, TPM, VBS/HVCI/Credential Guard,
// LSA PPL boot protection, Kernel DMA, Fast Startup, and boot options.
type PlatformBootCollector struct {
	Provider winplat.SystemProvider
	HostID   string
	Now      func() time.Time
}

func (c PlatformBootCollector) Descriptor() collector.Descriptor {
	return collector.Descriptor{
		ID:       "win-platform-boot",
		Version:  "1",
		Features: []string{"win-platform", "boot-security", "os-lifecycle"},
	}
}

func (c PlatformBootCollector) now() time.Time {
	if c.Now != nil {
		return c.Now().UTC()
	}
	return time.Now().UTC()
}

func (c PlatformBootCollector) Collect(ctx context.Context) (b domain.Batch) {
	const cid = "win-platform-boot"
	b = collector.Begin(cid, "Windows platform identity, firmware boot security, VBS/HVCI, and servicing posture")
	defer collector.Finish(&b)

	if c.Provider == nil {
		b.Coverage.Inconclusive++
		return b
	}
	if cancelled(ctx) {
		b.Coverage.Skipped++
		return b
	}

	at := c.now()
	hostID := c.HostID

	// 1. OS info, build, server-vs-workstation gate, PlatformInfo.
	osInfo, osErr := c.Provider.GetOSInfo()
	hasOSInfo := osErr == nil && (osInfo.BuildNumber > 0 || osInfo.ProductName != "")
	if hasOSInfo {
		ver := osInfo.DisplayVersion
		if ver == "" {
			ver = osInfo.ReleaseID
		}
		if ver == "" {
			ver = osInfo.FormatBuildString()
		}
		b.Platform = &domain.PlatformInfo{
			DistroID:       "windows",
			DistroVersion:  ver,
			DistroFamily:   "windows",
			KernelVersion:  osInfo.FormatBuildString(),
			Arch:           osInfo.Architecture,
			InitSystem:     "scm",
			Environment:    "native",
			PackageManager: "windows-uninstall",
		}
		// Scans at different privilege levels see different things, so record which this was.
		if p, ok := c.Provider.(interface{ Elevated() bool }); ok {
			b.Platform.IsHostRoot = p.Elevated()
		}
		recordObs(&b, obsBool(hostID, "win.platform.is_server", osInfo.IsServer,
			`HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProductName`, cid, at))
		if osInfo.BuildNumber > 0 {
			recordObs(&b, obsBool(hostID, "win.boot.os_supported", isSupportedWindowsBuild(osInfo.BuildNumber, osInfo.IsServer),
				`HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\CurrentBuild`, cid, at))
		} else {
			recordObs(&b, obsUnknown(hostID, "win.boot.os_supported",
				`HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\CurrentBuild`, cid,
				"Windows build number was not observed", nil, at))
		}
	} else {
		recordObs(&b, obsUnknown(hostID, "win.platform.is_server",
			`HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProductName`, cid,
			"Windows OS version metadata unavailable", osErr, at))
		recordObs(&b, obsUnknown(hostID, "win.boot.os_supported",
			`HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\CurrentBuild`, cid,
			"Windows OS build metadata unavailable", osErr, at))
	}

	if cancelled(ctx) {
		b.Coverage.Skipped++
		return b
	}

	// 2. Secure Boot.
	if val, src, err := readRegDWORD(c.Provider, [][3]string{
		{winplat.HKLM, `SYSTEM\CurrentControlSet\Control\SecureBoot\State`, "UEFISecureBootEnabled"},
	}); err == nil {
		recordObs(&b, obsBool(hostID, "win.boot.secure_boot_enabled", val == 1, src, cid, at))
	} else {
		recordObs(&b, obsUnknown(hostID, "win.boot.secure_boot_enabled", src, cid,
			"UEFI Secure Boot registry state not observed", err, at))
	}

	// 3. TPM 2.0 readiness (read-only registry indicators).
	if val, src, err := readRegDWORD(c.Provider, [][3]string{
		{winplat.HKLM, `SYSTEM\CurrentControlSet\Services\TPM\WMI`, "TPMReady"},
		{winplat.HKLM, `SOFTWARE\Microsoft\Tpm`, "TPMReady"},
		{winplat.HKLM, `SYSTEM\CurrentControlSet\Services\TPM\WMI\Admin`, "StorageDisabled"},
	}); err == nil {
		ready := val == 1
		if strings.HasSuffix(src, `\StorageDisabled`) {
			ready = val == 0
		}
		recordObs(&b, obsBool(hostID, "win.boot.tpm_ready", ready, src, cid, at))
	} else if startVal, sSrc, sErr := readRegDWORD(c.Provider, [][3]string{
		{winplat.HKLM, `SYSTEM\CurrentControlSet\Services\TPM`, "Start"},
	}); sErr == nil && startVal == winplat.ServiceDisabled {
		recordObs(&b, obsBool(hostID, "win.boot.tpm_ready", false, sSrc, cid, at))
	} else {
		recordObs(&b, obsUnknown(hostID, "win.boot.tpm_ready",
			`HKLM\SYSTEM\CurrentControlSet\Services\TPM\WMI\TPMReady`, cid,
			"TPM readiness registry evidence not observed", err, at))
	}

	// 4. VBS (Virtualization-Based Security).
	if val, src, err := readRegDWORD(c.Provider, [][3]string{
		{winplat.HKLM, `SYSTEM\CurrentControlSet\Control\DeviceGuard`, "VirtualizationBasedSecurityStatus"},
	}); err == nil {
		// 2 = Running, 1 = Enabled not running, 0 = Disabled.
		recordObs(&b, obsBool(hostID, "win.boot.vbs_running", val == 2, src, cid, at))
	} else if val, src, err := readRegDWORD(c.Provider, [][3]string{
		{winplat.HKLM, `SYSTEM\CurrentControlSet\Control\DeviceGuard`, "EnableVirtualizationBasedSecurity"},
	}); err == nil {
		recordObs(&b, obsBool(hostID, "win.boot.vbs_running", val == 1, src, cid, at))
	} else {
		recordObs(&b, obsUnknown(hostID, "win.boot.vbs_running", src, cid,
			"DeviceGuard VBS state not observed", err, at))
	}

	// 5. HVCI (Memory Integrity).
	if val, src, err := readRegDWORD(c.Provider, [][3]string{
		{winplat.HKLM, `SYSTEM\CurrentControlSet\Control\DeviceGuard\Scenarios\HypervisorEnforcedCodeIntegrity`, "Enabled"},
	}); err == nil {
		recordObs(&b, obsBool(hostID, "win.boot.hvci_running", val == 1, src, cid, at))
	} else {
		recordObs(&b, obsUnknown(hostID, "win.boot.hvci_running", src, cid,
			"HVCI scenario registry state not observed", err, at))
	}

	// 6. Credential Guard.
	if val, src, err := readRegDWORD(c.Provider, [][3]string{
		{winplat.HKLM, `SYSTEM\CurrentControlSet\Control\DeviceGuard\Scenarios\CredentialGuard`, "Enabled"},
		{winplat.HKLM, `SYSTEM\CurrentControlSet\Control\Lsa`, "LsaCfgFlags"},
		{winplat.HKLM, `SOFTWARE\Policies\Microsoft\Windows\DeviceGuard`, "LsaCfgFlags"},
	}); err == nil {
		recordObs(&b, obsBool(hostID, "win.boot.credential_guard_running", val == 1 || val == 2, src, cid, at))
	} else {
		recordObs(&b, obsUnknown(hostID, "win.boot.credential_guard_running", src, cid,
			"Credential Guard configuration not observed", err, at))
	}

	// 7. System Guard Secure Launch (DRTM).
	if val, src, err := readRegDWORD(c.Provider, [][3]string{
		{winplat.HKLM, `SYSTEM\CurrentControlSet\Control\DeviceGuard\Scenarios\SystemGuard`, "Enabled"},
		{winplat.HKLM, `SOFTWARE\Policies\Microsoft\Windows\DeviceGuard`, "ConfigureSystemGuardLaunch"},
	}); err == nil {
		recordObs(&b, obsBool(hostID, "win.boot.secure_launch_enabled", val == 1, src, cid, at))
	} else {
		recordObs(&b, obsUnknown(hostID, "win.boot.secure_launch_enabled", src, cid,
			"System Guard Secure Launch state not observed", err, at))
	}

	// 8. LSA RunAsPPL boot protection.
	if val, src, err := readRegDWORD(c.Provider, [][3]string{
		{winplat.HKLM, `SYSTEM\CurrentControlSet\Control\Lsa`, "RunAsPPL"},
		{winplat.HKLM, `SYSTEM\CurrentControlSet\Control\Lsa`, "RunAsPPLBoot"},
	}); err == nil {
		recordObs(&b, obsBool(hostID, "win.boot.lsa_ppl_boot_enabled", val == 1 || val == 2, src, cid, at))
	} else {
		recordObs(&b, obsUnknown(hostID, "win.boot.lsa_ppl_boot_enabled", src, cid,
			"LSA RunAsPPL boot configuration not observed", err, at))
	}

	// 9. Kernel DMA Protection.
	if val, src, err := readRegDWORD(c.Provider, [][3]string{
		{winplat.HKLM, `SOFTWARE\Policies\Microsoft\Windows\Kernel DMA Protection`, "DeviceEnumerationPolicy"},
	}); err == nil {
		// 0 = Block all external DMA devices.
		recordObs(&b, obsBool(hostID, "win.boot.kernel_dma_protection", val == 0, src, cid, at))
	} else if val, src, err := readRegDWORD(c.Provider, [][3]string{
		{winplat.HKLM, `SYSTEM\CurrentControlSet\Control\DmaSecurity`, "KernelDmaProtectionEnabled"},
	}); err == nil {
		recordObs(&b, obsBool(hostID, "win.boot.kernel_dma_protection", val == 1, src, cid, at))
	} else {
		recordObs(&b, obsUnknown(hostID, "win.boot.kernel_dma_protection", src, cid,
			"Kernel DMA Protection policy not observed", err, at))
	}

	if cancelled(ctx) {
		b.Coverage.Skipped++
		return b
	}

	// 10 & 11. TestSigning & Kernel Debug Mode via SystemStartOptions.
	if opts, src, err := readRegString(c.Provider, [][3]string{
		{winplat.HKLM, `SYSTEM\CurrentControlSet\Control`, "SystemStartOptions"},
	}); err == nil {
		upper := strings.ToUpper(opts)
		tokens := strings.Fields(upper)
		testSign := false
		debugOn := false
		for _, tok := range tokens {
			cleanTok := strings.TrimLeft(tok, "/-")
			if cleanTok == "TESTSIGNING" || strings.HasPrefix(cleanTok, "TESTSIGNING=") {
				testSign = true
			}
			if cleanTok == "DEBUG" || cleanTok == "BOOTDEBUG" || strings.HasPrefix(cleanTok, "DEBUGPORT") {
				debugOn = true
			}
		}
		recordObs(&b, obsBool(hostID, "win.boot.testsigning_disabled", !testSign, src, cid, at))
		recordObs(&b, obsBool(hostID, "win.boot.debug_disabled", !debugOn, src, cid, at))
	} else {
		recordObs(&b, obsUnknown(hostID, "win.boot.testsigning_disabled", src, cid,
			"SystemStartOptions not observed", err, at))
		recordObs(&b, obsUnknown(hostID, "win.boot.debug_disabled", src, cid,
			"SystemStartOptions not observed", err, at))
	}

	// 12. Early Launch Anti-Malware (ELAM) policy.
	if val, src, err := readRegDWORD(c.Provider, [][3]string{
		{winplat.HKLM, `SYSTEM\CurrentControlSet\Policies\EarlyLaunch`, "DriverLoadPolicy"},
		{winplat.HKLM, `SOFTWARE\Policies\Microsoft\Windows\EarlyLaunch`, "DriverLoadPolicy"},
	}); err == nil {
		// 1 = Good only, 3 = Good and unknown, 8 = Good only (GPO); 7 = All (insecure).
		hardened := val == 1 || val == 3 || val == 8
		recordObs(&b, obsBool(hostID, "win.boot.elam_policy_hardened", hardened, src, cid, at))
	} else {
		recordObs(&b, obsUnknown(hostID, "win.boot.elam_policy_hardened", src, cid,
			"ELAM DriverLoadPolicy not observed", err, at))
	}

	// 13. Fast Startup disabled (HiberbootEnabled == 0).
	if val, src, err := readRegDWORD(c.Provider, [][3]string{
		{winplat.HKLM, `SYSTEM\CurrentControlSet\Control\Session Manager\Power`, "HiberbootEnabled"},
	}); err == nil {
		recordObs(&b, obsBool(hostID, "win.boot.fast_startup_disabled", val == 0, src, cid, at))
	} else {
		recordObs(&b, obsUnknown(hostID, "win.boot.fast_startup_disabled", src, cid,
			"HiberbootEnabled not observed", err, at))
	}

	// 14. Security patch age (days since latest HotFix or Windows Update install).
	c.collectPatchAge(&b, hostID, cid, at)

	// 15. BitLocker pre-boot protection.
	if val, src, err := readRegDWORD(c.Provider, [][3]string{
		{winplat.HKLM, `SYSTEM\CurrentControlSet\Control\BitLocker\Status`, "BootStatus"},
		{winplat.HKLM, `SOFTWARE\Policies\Microsoft\FVE`, "UseAdvancedStartup"},
	}); err == nil {
		prebootOK := val == 1
		if strings.HasSuffix(src, `\UseAdvancedStartup`) && val == 1 {
			pin, _, pinErr := readRegDWORD(c.Provider, [][3]string{
				{winplat.HKLM, `SOFTWARE\Policies\Microsoft\FVE`, "UseTPMPIN"},
				{winplat.HKLM, `SOFTWARE\Policies\Microsoft\FVE`, "UseTPMKeyPIN"},
				{winplat.HKLM, `SOFTWARE\Policies\Microsoft\FVE`, "UseTPMKey"},
				{winplat.HKLM, `SOFTWARE\Policies\Microsoft\FVE`, "UseTPM"},
			})
			prebootOK = pinErr == nil && (pin == 1 || pin == 2)
		}
		recordObs(&b, obsBool(hostID, "win.boot.bitlocker_preboot_protected", prebootOK, src, cid, at))
	} else {
		recordObs(&b, obsUnknown(hostID, "win.boot.bitlocker_preboot_protected", src, cid,
			"BitLocker pre-boot status not observed", err, at))
	}

	// 16. SMM firmware protection.
	if val, src, err := readRegDWORD(c.Provider, [][3]string{
		{winplat.HKLM, `SYSTEM\CurrentControlSet\Control\DeviceGuard\Scenarios\SmmFirmwareProtection`, "Enabled"},
		{winplat.HKLM, `SYSTEM\CurrentControlSet\Control\DeviceGuard\Scenarios\SystemGuard`, "Enabled"},
	}); err == nil {
		recordObs(&b, obsBool(hostID, "win.boot.smm_mitigation_enabled", val == 1, src, cid, at))
	} else {
		recordObs(&b, obsUnknown(hostID, "win.boot.smm_mitigation_enabled", src, cid,
			"SMM firmware mitigation state not observed", err, at))
	}

	return b
}

func (c PlatformBootCollector) collectPatchAge(b *domain.Batch, hostID, cid string, at time.Time) {
	var latest time.Time
	var src string

	if hotfixes, err := c.Provider.ListHotFixes(); err == nil {
		for _, hf := range hotfixes {
			if t, ok := parseFlexibleDate(hf.InstalledOn); ok {
				if latest.IsZero() || t.After(latest) {
					latest = t
					src = "CBS:" + hf.HotFixID
				}
			}
		}
	}

	if wuStr, wuSrc, err := readRegString(c.Provider, [][3]string{
		{winplat.HKLM, `SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\Results\Install`, "LastSuccessTime"},
	}); err == nil {
		if t, ok := parseFlexibleDate(wuStr); ok {
			if latest.IsZero() || t.After(latest) {
				latest = t
				src = wuSrc
			}
		}
	}

	if latest.IsZero() {
		recordObs(b, obsUnknown(hostID, "win.boot.patch_age_days",
			`HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\Results\Install\LastSuccessTime`, cid,
			"no parseable Windows security update install timestamp observed", nil, at))
		return
	}

	days := int(at.Sub(latest).Hours() / 24)
	if days < 0 {
		days = 0
	}
	recordObs(b, obsInt(hostID, "win.boot.patch_age_days", days, src, cid, at))
}
