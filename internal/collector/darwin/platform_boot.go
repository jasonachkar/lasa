package darwin

import (
	"context"
	"fmt"
	"os"
	"path"
	"strconv"
	"strings"
	"time"

	"github.com/jasonachkar/lasa/internal/collector"
	"github.com/jasonachkar/lasa/internal/domain"
	darwinplat "github.com/jasonachkar/lasa/internal/platform/darwin"
)

// PlatformBootCollector collects macOS Domains 1 & 2 (macos-platform and
// macos-gatekeeper) plus PlatformInfo and Mount records using only read-only
// native sysctl, getfsstat, and plist inspection.
type PlatformBootCollector struct {
	Host   darwinplat.HostReader
	HostID string
}

func (c PlatformBootCollector) Descriptor() collector.Descriptor {
	return collector.Descriptor{
		ID:       "darwin-platform-boot",
		Version:  "1",
		Features: []string{"macos-platform", "macos-gatekeeper", "mounts", "platform-info"},
	}
}

func (c PlatformBootCollector) Collect(ctx context.Context) (b domain.Batch) {
	const cid = "darwin-platform-boot"
	b = collector.Begin(cid, "macOS platform, boot security, SSV, extensions, Gatekeeper, and XProtect metadata")
	defer collector.Finish(&b)

	if c.Host == nil {
		b.Coverage.Inconclusive++
		return b
	}
	if cancelled(ctx) {
		b.Coverage.Skipped++
		return b
	}

	now := time.Now().UTC()
	hostID := c.HostID
	if hostID == "" {
		hostID = c.Host.HostID()
	}

	gaps := &gapHost{HostReader: c.Host}
	c.Host = gaps
	emit := func(o domain.Observation) {
		o = gaps.guard(o)
		b.Observations = append(b.Observations, o)
		recordCoverage(&b.Coverage, o)
	}

	// 1. Sysctl & SystemVersion.plist -> OS support, architecture, PlatformInfo.
	sys, sysErr := c.Host.Sysctl()
	osVer := strings.TrimSpace(sys.OSProductVersion)
	osBuild := strings.TrimSpace(sys.OSVersion)
	verSrc := "sysctl:kern.osproductversion"

	if svPlist, err := c.Host.ReadPlist("/System/Library/CoreServices/SystemVersion.plist"); err == nil {
		if v, ok := darwinplat.PlistString(svPlist, "ProductVersion"); ok && v != "" && osVer == "" {
			osVer = strings.TrimSpace(v)
			verSrc = "/System/Library/CoreServices/SystemVersion.plist"
		}
		if v, ok := darwinplat.PlistString(svPlist, "ProductBuildVersion"); ok && v != "" && osBuild == "" {
			osBuild = strings.TrimSpace(v)
		}
	}

	arch := ""
	if sysErr == nil {
		switch {
		case sys.ARM64 || strings.EqualFold(sys.Machine, "arm64"):
			arch = "arm64"
		case strings.EqualFold(sys.Machine, "x86_64") || strings.EqualFold(sys.Machine, "amd64"):
			arch = "x86_64"
		}
	}
	if arch != "" {
		emit(obsObserved(hostID, "macos.platform.arch", arch, "sysctl:hw.machine", cid, now))
	} else {
		emit(obsUnknown(hostID, "macos.platform.arch", "sysctl:hw.machine", cid, "unable to determine macOS hardware architecture", sysErr, now))
	}

	// Populate PlatformInfo.
	env := "native"
	modelLower := strings.ToLower(sys.Model)
	if strings.Contains(modelLower, "virtualmac") || strings.Contains(modelLower, "vmware") ||
		strings.Contains(modelLower, "parallels") || strings.Contains(modelLower, "qemu") {
		env = "vm"
	}
	pkgMgr := "pkgutil"
	if _, err := c.Host.Stat("/opt/homebrew/Cellar"); err == nil {
		pkgMgr = "homebrew"
	} else if _, err := c.Host.Stat("/usr/local/Cellar"); err == nil {
		pkgMgr = "homebrew"
	}
	b.Platform = &domain.PlatformInfo{
		DistroID:       "macos",
		DistroVersion:  osVer,
		DistroFamily:   "darwin",
		KernelVersion:  sys.OSRelease,
		Arch:           arch,
		InitSystem:     "launchd",
		Environment:    env,
		PackageManager: pkgMgr,
		IsHostRoot:     os.Geteuid() == 0,
	}

	if supported, ok := isSupportedMacOSVersion(osVer); ok {
		emit(obsBool(hostID, "macos.platform.os_supported", supported, verSrc, cid, now))
	} else {
		emit(obsUnknown(hostID, "macos.platform.os_supported", verSrc, cid, "macOS product version could not be parsed", sysErr, now))
	}

	if cancelled(ctx) {
		b.Coverage.Skipped++
		return b
	}

	resetGaps(c.Host)
	// 2. Software Update preferences.
	suDict, suSrc, suErr := readPlistWithManaged(
		c.Host,
		"/Library/Managed Preferences/com.apple.SoftwareUpdate.plist",
		"/Library/Preferences/com.apple.SoftwareUpdate.plist",
	)
	commDict, _, _ := readPlistWithManaged(
		c.Host,
		"/Library/Managed Preferences/com.apple.commerce.plist",
		"/Library/Preferences/com.apple.commerce.plist",
	)

	if v, ok := plistBoolAny(suDict, "AutomaticCheckEnabled"); ok {
		emit(obsBool(hostID, "macos.platform.autoupdate.check_enabled", v, suSrc, cid, now))
	} else if v, ok := readPrefBool(c.Host, "com.apple.SoftwareUpdate", "AutomaticCheckEnabled"); ok {
		emit(obsBool(hostID, "macos.platform.autoupdate.check_enabled", v, "cfprefs:com.apple.SoftwareUpdate", cid, now))
	} else if suDict != nil {
		// On modern macOS (Sequoia/Tahoe), AutomaticCheckEnabled is omitted when left
		// at its default enabled state while LastFullSuccessfulDate / LastBackgroundSuccessfulDate
		// proves background checks are actively running alongside AutomaticDownload.
		_, hasFull := suDict["LastFullSuccessfulDate"]
		_, hasBG := suDict["LastBackgroundSuccessfulDate"]
		_, hasMSU := suDict["LastSuccessfulMSUScanDate"]
		autoDL, autoDLOK := plistBoolAny(suDict, "AutomaticDownload")
		if (hasFull || hasBG || hasMSU) && (!autoDLOK || autoDL) {
			emit(obsBool(hostID, "macos.platform.autoupdate.check_enabled", true, suSrc, cid, now))
		} else {
			emit(obsUnknown(hostID, "macos.platform.autoupdate.check_enabled", suSrc, cid, "AutomaticCheckEnabled key not observed in SoftwareUpdate preferences", suErr, now))
		}
	} else {
		emit(obsUnknown(hostID, "macos.platform.autoupdate.check_enabled", suSrc, cid, "AutomaticCheckEnabled key not observed in SoftwareUpdate preferences", suErr, now))
	}
	if v, ok := plistBoolAny(suDict, "AutomaticDownload"); ok {
		emit(obsBool(hostID, "macos.platform.autoupdate.download_enabled", v, suSrc, cid, now))
	} else if v, ok := readPrefBool(c.Host, "com.apple.SoftwareUpdate", "AutomaticDownload"); ok {
		emit(obsBool(hostID, "macos.platform.autoupdate.download_enabled", v, "cfprefs:com.apple.SoftwareUpdate", cid, now))
	} else {
		emit(obsUnknown(hostID, "macos.platform.autoupdate.download_enabled", suSrc, cid, "AutomaticDownload key not observed in SoftwareUpdate preferences", suErr, now))
	}
	if v, ok := plistBoolAny(suDict, "AutomaticallyInstallMacOSUpdates"); ok {
		emit(obsBool(hostID, "macos.platform.autoupdate.os_install_enabled", v, suSrc, cid, now))
	} else if v, ok := readPrefBool(c.Host, "com.apple.SoftwareUpdate", "AutomaticallyInstallMacOSUpdates"); ok {
		emit(obsBool(hostID, "macos.platform.autoupdate.os_install_enabled", v, "cfprefs:com.apple.SoftwareUpdate", cid, now))
	} else if v, ok := plistBoolAny(commDict, "AutoUpdateRestartRequired"); ok {
		emit(obsBool(hostID, "macos.platform.autoupdate.os_install_enabled", v, "/Library/Preferences/com.apple.commerce.plist", cid, now))
	} else {
		emit(obsUnknown(hostID, "macos.platform.autoupdate.os_install_enabled", suSrc, cid, "AutomaticallyInstallMacOSUpdates not observed in SoftwareUpdate preferences", suErr, now))
	}

	critVal, critOK := plistBoolAny(suDict, "CriticalUpdateInstall")
	if !critOK {
		critVal, critOK = readPrefBool(c.Host, "com.apple.SoftwareUpdate", "CriticalUpdateInstall")
	}
	cfgVal, cfgOK := plistBoolAny(suDict, "ConfigDataInstall")
	if !cfgOK {
		cfgVal, cfgOK = readPrefBool(c.Host, "com.apple.SoftwareUpdate", "ConfigDataInstall")
	}
	switch {
	case critOK && cfgOK:
		emit(obsBool(hostID, "macos.platform.autoupdate.critical_install_enabled", critVal && cfgVal, suSrc, cid, now))
	case critOK:
		emit(obsBool(hostID, "macos.platform.autoupdate.critical_install_enabled", critVal, suSrc, cid, now))
	case cfgOK:
		emit(obsBool(hostID, "macos.platform.autoupdate.critical_install_enabled", cfgVal, suSrc, cid, now))
	default:
		emit(obsUnknown(hostID, "macos.platform.autoupdate.critical_install_enabled", suSrc, cid, "CriticalUpdateInstall/ConfigDataInstall not observed in SoftwareUpdate preferences", suErr, now))
	}

	// 3. Architecture-gated Secure Boot / T2 / EFI firmware controls.
	// Runtime NVRAM/bputil/firmware-password state cannot be read via unprivileged
	// zero-subprocess syscalls; emit NA where architecture does not apply and
	// honest Unknown where runtime privileged telemetry is unavailable.
	ni, hasNative := nativeInspector(c.Host)
	if arch == "arm64" {
		if hasNative {
			if bs, berr := ni.BootSecurity(); berr == nil && bs.PolicyKnown {
				emit(obsObserved(hostID, "macos.platform.secure_boot.policy", bs.Policy, "iokit:local-policy", cid, now))
			} else {
				emit(obsUnknown(hostID, "macos.platform.secure_boot.policy", "iokit:local-policy", cid, "Apple Silicon Startup Security Policy requires privileged LocalPolicy/bputil inspection", berr, now))
			}
		} else {
			emit(obsUnknown(hostID, "macos.platform.secure_boot.policy", "iokit:local-policy", cid, "Apple Silicon Startup Security Policy requires privileged LocalPolicy/bputil inspection", nil, now))
		}
		emit(obsNA(hostID, "macos.platform.t2.secure_boot", "arm64_not_applicable", "sysctl:hw.machine", cid, now))
		emit(obsNA(hostID, "macos.platform.t2.external_boot_allowed", "arm64_not_applicable", "sysctl:hw.machine", cid, now))
		emit(obsNA(hostID, "macos.platform.efi.firmware_password_enabled", "arm64_not_applicable", "sysctl:hw.machine", cid, now))
	} else if arch == "x86_64" {
		emit(obsNA(hostID, "macos.platform.secure_boot.policy", "x86_64_not_applicable", "sysctl:hw.machine", cid, now))
		emit(obsUnknown(hostID, "macos.platform.t2.secure_boot", "iokit:t2", cid, "Intel T2 Secure Boot state requires privileged NVRAM/IOKit inspection", nil, now))
		emit(obsUnknown(hostID, "macos.platform.t2.external_boot_allowed", "iokit:t2", cid, "Intel external boot policy requires privileged NVRAM/IOKit inspection", nil, now))
		emit(obsUnknown(hostID, "macos.platform.efi.firmware_password_enabled", "efi:firmwarepasswd", cid, "EFI firmware password state requires privileged firmware inspection", nil, now))
	}

	// 4. SIP & boot-args via native unprivileged XNU csrctl(GET_ACTIVE_CONFIG)
	// and sysctl kern.bootargs. Never fabricate passing SIP values when unavailable.
	if sysErr == nil && sys.CSRConfigKnown {
		const (
			csrAllowUntrustedKexts    uint32 = 1 << 0
			csrAllowUnrestrictedFS    uint32 = 1 << 1
			csrAllowTaskForPID        uint32 = 1 << 2
			csrAllowUnrestrictedDTr   uint32 = 1 << 5
			csrAllowUnrestrictedNVRAM uint32 = 1 << 6
		)
		cfg := sys.CSRConfig
		fsProt := (cfg & csrAllowUnrestrictedFS) == 0
		kextSign := (cfg & csrAllowUntrustedKexts) == 0
		dbgRestrict := (cfg & csrAllowTaskForPID) == 0
		dtraceNVRAM := (cfg & (csrAllowUnrestrictedDTr | csrAllowUnrestrictedNVRAM)) == 0
		sipEnabled := fsProt && kextSign && dbgRestrict && dtraceNVRAM
		emit(obsBool(hostID, "macos.platform.sip.enabled", sipEnabled, "syscall:csrctl", cid, now))
		emit(obsBool(hostID, "macos.platform.sip.fs_protection", fsProt, "syscall:csrctl", cid, now))
		emit(obsBool(hostID, "macos.platform.sip.kext_signing", kextSign, "syscall:csrctl", cid, now))
		emit(obsBool(hostID, "macos.platform.sip.debug_restrictions", dbgRestrict, "syscall:csrctl", cid, now))
		emit(obsBool(hostID, "macos.platform.sip.dtrace_nvram_protected", dtraceNVRAM, "syscall:csrctl", cid, now))
	} else if hasNative {
		if sip, serr := ni.SIPStatus(); serr == nil {
			emit(obsBool(hostID, "macos.platform.sip.enabled", sip.Enabled, "libsystem:csr_get_active_config", cid, now))
			emit(obsBool(hostID, "macos.platform.sip.fs_protection", sip.FSProtection, "libsystem:csr_get_active_config", cid, now))
			emit(obsBool(hostID, "macos.platform.sip.kext_signing", sip.KextSigning, "libsystem:csr_get_active_config", cid, now))
			emit(obsBool(hostID, "macos.platform.sip.debug_restrictions", sip.DebugRestrictions, "libsystem:csr_get_active_config", cid, now))
			emit(obsBool(hostID, "macos.platform.sip.dtrace_nvram_protected", sip.DTraceNVRAMProtected, "libsystem:csr_get_active_config", cid, now))
		} else {
			for _, k := range []string{
				"macos.platform.sip.enabled",
				"macos.platform.sip.fs_protection",
				"macos.platform.sip.kext_signing",
				"macos.platform.sip.debug_restrictions",
				"macos.platform.sip.dtrace_nvram_protected",
			} {
				emit(obsUnknown(hostID, k, "xnu:csr_config", cid, "SIP csr_config could not be queried from XNU", serr, now))
			}
		}
	} else {
		for _, k := range []string{
			"macos.platform.sip.enabled",
			"macos.platform.sip.fs_protection",
			"macos.platform.sip.kext_signing",
			"macos.platform.sip.debug_restrictions",
			"macos.platform.sip.dtrace_nvram_protected",
		} {
			emit(obsUnknown(hostID, k, "xnu:csr_config", cid, "SIP csr_config could not be queried from XNU", sysErr, now))
		}
	}

	if sysErr == nil && sys.BootArgsKnown {
		unsafeCount := countUnsafeBootArgs(sys.BootArgs)
		emit(obsInt(hostID, "macos.platform.boot_args.unsafe_count", unsafeCount, "sysctl:kern.bootargs", cid, now))
	} else if hasNative {
		if bs, berr := ni.BootSecurity(); berr == nil && bs.BootArgsObserved {
			emit(obsInt(hostID, "macos.platform.boot_args.unsafe_count", bs.UnsafeBootArgs, "iokit:boot-args", cid, now))
		} else {
			emit(obsUnknown(hostID, "macos.platform.boot_args.unsafe_count", "sysctl:kern.bootargs", cid, "kern.bootargs sysctl unavailable", berr, now))
		}
	} else {
		emit(obsUnknown(hostID, "macos.platform.boot_args.unsafe_count", "sysctl:kern.bootargs", cid, "kern.bootargs sysctl unavailable", sysErr, now))
	}

	// ExtendedHardeningCollector owns the allowlisted macos.sysctl.* facts.
	// A second emitter here would duplicate their content-addressed IDs.

	resetGaps(c.Host)
	// 5. Mounts & Signed System Volume (SSV) check.
	mounts, mntErr := c.Host.Mounts()
	rootFound := false
	rootSealed := false
	for _, m := range mounts {
		opts := mountOptionsList(m)
		dm := domain.Mount{
			ID:         domain.Hash(hostID, "darwin-mount", m.MountPoint, m.Device),
			Device:     m.Device,
			Target:     m.MountPoint,
			Filesystem: m.FSType,
			Source:     m.Device,
			Options:    opts,
		}
		b.Mounts = append(b.Mounts, dm)
		b.Observations = append(b.Observations, obsObserved(dm.ID, "mount.options", strings.Join(opts, ","), m.MountPoint, cid, now))
		if m.MountPoint == "/" {
			rootFound = true
			rootSealed = m.SealedRoot
		}
	}
	if mntErr == nil && rootFound {
		emit(obsBool(hostID, "macos.platform.ssv.sealed", rootSealed, "getfsstat:/", cid, now))
		if rootSealed {
			emit(obsInt(hostID, "macos.integrity.ssv_violation_count", 0, "getfsstat:/", cid, now))
		} else {
			emit(obsInt(hostID, "macos.integrity.ssv_violation_count", 1, "getfsstat:/", cid, now))
		}
	} else {
		emit(obsUnknown(hostID, "macos.platform.ssv.sealed", "getfsstat:/", cid, "root filesystem mount flags unavailable", mntErr, now))
		emit(obsUnknown(hostID, "macos.integrity.ssv_violation_count", "getfsstat:/", cid, "root filesystem mount flags unavailable", mntErr, now))
	}

	resetGaps(c.Host)
	// 6. Third-party Kernel Extensions (/Library/Extensions).
	if entries, _, err := c.Host.ReadDir("/Library/Extensions", 512); err == nil {
		kextCount := 0
		for _, name := range entries {
			if strings.HasSuffix(strings.ToLower(name), ".kext") {
				kextCount++
			}
		}
		emit(obsInt(hostID, "macos.platform.kext.third_party_count", kextCount, "/Library/Extensions", cid, now))
	} else if os.IsNotExist(err) {
		emit(obsInt(hostID, "macos.platform.kext.third_party_count", 0, "/Library/Extensions", cid, now))
	} else {
		emit(obsUnknown(hostID, "macos.platform.kext.third_party_count", "/Library/Extensions", cid, "unable to inspect /Library/Extensions", err, now))
	}

	resetGaps(c.Host)
	// 7. System Extensions (/Library/SystemExtensions/db.plist).
	if sysextDict, err := c.Host.ReadPlist("/Library/SystemExtensions/db.plist"); err == nil {
		unverified := countUnverifiedSystemExtensions(sysextDict)
		emit(obsInt(hostID, "macos.platform.sysext.unverified_count", unverified, "/Library/SystemExtensions/db.plist", cid, now))
	} else if os.IsNotExist(err) {
		// Directory exists with no db.plist -> no system extensions registered.
		if _, dirErr := c.Host.Stat("/Library/SystemExtensions"); dirErr == nil {
			emit(obsInt(hostID, "macos.platform.sysext.unverified_count", 0, "/Library/SystemExtensions", cid, now))
		} else {
			emit(obsUnknown(hostID, "macos.platform.sysext.unverified_count", "/Library/SystemExtensions/db.plist", cid, "SystemExtensions database not accessible", err, now))
		}
	} else {
		emit(obsUnknown(hostID, "macos.platform.sysext.unverified_count", "/Library/SystemExtensions/db.plist", cid, "SystemExtensions database not readable without elevated privileges", err, now))
	}

	if cancelled(ctx) {
		b.Coverage.Skipped++
		return b
	}

	resetGaps(c.Host)
	// 8. Gatekeeper policy (/var/db/SystemPolicy-prefs.plist, Managed Preferences, com.apple.security.plist).
	gkDict, gkSrc, gkErr := readPlistWithManaged(
		c.Host,
		"/Library/Managed Preferences/com.apple.systempolicy.control.plist",
		"/var/db/SystemPolicy-prefs.plist",
	)
	if gkDict == nil {
		gkDict, gkSrc, gkErr = readPlistWithManaged(c.Host, "", "/Library/Preferences/com.apple.security.plist")
	}

	gkEnabled, gkEnabledOK := parseGatekeeperEnabled(gkDict)
	if gkEnabledOK {
		emit(obsBool(hostID, "macos.gatekeeper.enabled", gkEnabled, gkSrc, cid, now))
		policy := parseGatekeeperPolicy(gkDict, gkEnabled)
		emit(obsObserved(hostID, "macos.gatekeeper.assessment_policy", policy, gkSrc, cid, now))
	} else {
		emit(obsUnknown(hostID, "macos.gatekeeper.enabled", gkSrc, cid, "Gatekeeper policy plist unreadable or missing assessment key", gkErr, now))
		emit(obsUnknown(hostID, "macos.gatekeeper.assessment_policy", gkSrc, cid, "Gatekeeper assessment policy unreadable", gkErr, now))
	}

	resetGaps(c.Host)
	// Quarantine enforcement (com.apple.LaunchServices LSQuarantine).
	lsDict, lsSrc, lsErr := readPlistHierarchy(c.Host, "com.apple.LaunchServices")
	if qv, ok := plistBoolAny(lsDict, "LSQuarantine"); ok {
		emit(obsBool(hostID, "macos.gatekeeper.quarantine_enforced", qv, lsSrc, cid, now))
	} else if qv, ok := readPrefBool(c.Host, "com.apple.LaunchServices", "LSQuarantine"); ok {
		emit(obsBool(hostID, "macos.gatekeeper.quarantine_enforced", qv, "cfprefs:com.apple.LaunchServices", cid, now))
	} else {
		emit(obsUnknown(hostID, "macos.gatekeeper.quarantine_enforced", lsSrc, cid, "LSQuarantine preference not explicitly observed", lsErr, now))
	}

	// Gatekeeper per-app overrides live in root-only /var/db/SystemPolicy SQLite DB.
	if hasNative {
		if gk, gerr := ni.InspectGatekeeperDB(); gerr == nil {
			emit(obsInt(hostID, "macos.gatekeeper.override_bypass_count", gk.Overrides, "/var/db/SystemPolicy", cid, now))
		} else {
			emit(obsUnknown(hostID, "macos.gatekeeper.override_bypass_count", "/var/db/SystemPolicy", cid, "SystemPolicy override database requires privileged SQLite inspection", gerr, now))
		}
	} else {
		emit(obsUnknown(hostID, "macos.gatekeeper.override_bypass_count", "/var/db/SystemPolicy", cid, "SystemPolicy override database requires privileged SQLite inspection", nil, now))
	}

	resetGaps(c.Host)
	// 9. XProtect, XProtect Remediator, Behavioral Service, and MRT.
	xpInfoPath := "/Library/Apple/System/Library/CoreServices/XProtect.bundle/Contents/Info.plist"
	if xpDict, err := c.Host.ReadPlist(xpInfoPath); err == nil {
		ver, _ := darwinplat.PlistString(xpDict, "CFBundleShortVersionString")
		if ver == "" {
			ver, _ = darwinplat.PlistString(xpDict, "CFBundleVersion")
		}
		installed := ver != ""
		emit(obsBool(hostID, "macos.gatekeeper.xprotect.installed", installed, xpInfoPath, cid, now))
		if n, parseErr := strconv.Atoi(strings.Split(ver, ".")[0]); parseErr == nil && n > 0 {
			emit(obsBool(hostID, "macos.gatekeeper.xprotect.current", n >= 2160, xpInfoPath, cid, now))
		} else {
			emit(obsUnknown(hostID, "macos.gatekeeper.xprotect.current", xpInfoPath, cid, "XProtect version string could not be evaluated", nil, now))
		}
	} else {
		emit(obsUnknown(hostID, "macos.gatekeeper.xprotect.installed", xpInfoPath, cid, "XProtect bundle Info.plist unavailable", err, now))
		emit(obsUnknown(hostID, "macos.gatekeeper.xprotect.current", xpInfoPath, cid, "XProtect bundle Info.plist unavailable", err, now))
	}

	xpAppPath := "/Library/Apple/System/Library/CoreServices/XProtect.app/Contents/Info.plist"
	if _, err := c.Host.ReadPlist(xpAppPath); err == nil {
		emit(obsBool(hostID, "macos.gatekeeper.xprotect_remediator.present", true, xpAppPath, cid, now))
	} else if os.IsNotExist(err) {
		emit(obsBool(hostID, "macos.gatekeeper.xprotect_remediator.present", false, xpAppPath, cid, now))
	} else {
		emit(obsUnknown(hostID, "macos.gatekeeper.xprotect_remediator.present", xpAppPath, cid, "XProtect.app Info.plist unreadable", err, now))
	}

	// Behavioral service: check running processes or XProtect.app behavioral bundle.
	behavioralActive := false
	behavioralObserved := false
	if procs, _, err := c.Host.Processes(MaxProcesses); err == nil {
		for _, p := range procs {
			lower := strings.ToLower(p.Comm)
			if strings.Contains(lower, "xprotect") {
				behavioralActive = true
				behavioralObserved = true
				break
			}
		}
	}
	if !behavioralObserved {
		// Check on-disk behavioral service binary presence as secondary signal?
		// Presence alone does not prove active runtime execution -> remain Unknown.
		emit(obsUnknown(hostID, "macos.gatekeeper.xprotect_behavioral.active", "sysctl:kern.proc.all", cid, "XProtect behavioral service runs on demand and was not observed running", nil, now))
	} else {
		emit(obsBool(hostID, "macos.gatekeeper.xprotect_behavioral.active", behavioralActive, "sysctl:kern.proc.all", cid, now))
	}

	// MRT / XProtect metadata validity.
	mrtCandidates := []string{
		"/Library/Apple/System/Library/CoreServices/XProtect.bundle/Contents/Resources/XProtect.meta.plist",
		"/Library/Apple/System/Library/CoreServices/MRT.app/Contents/Info.plist",
	}
	mrtValid := false
	mrtSrc := mrtCandidates[0]
	var mrtErr error
	for _, cand := range mrtCandidates {
		if d, err := c.Host.ReadPlist(cand); err == nil && len(d) > 0 {
			mrtValid = true
			mrtSrc = cand
			break
		} else {
			mrtErr = err
		}
	}
	if mrtValid {
		emit(obsBool(hostID, "macos.gatekeeper.mrt.metadata_valid", true, mrtSrc, cid, now))
	} else {
		emit(obsUnknown(hostID, "macos.gatekeeper.mrt.metadata_valid", mrtSrc, cid, "XProtect/MRT metadata plist not readable", mrtErr, now))
	}

	// Keep build version recorded as informative host metadata when present.
	if osBuild != "" {
		b.Observations = append(b.Observations, obsObserved(hostID, "macos.platform.os_build", osBuild, verSrc, cid, now))
	}
	_ = path.Clean // keep path import consistent if needed
	return b
}

func mountOptionsList(m darwinplat.MountInfo) []string {
	var opts []string
	if m.ReadOnly {
		opts = append(opts, "ro")
	} else {
		opts = append(opts, "rw")
	}
	if m.NoSUID {
		opts = append(opts, "nosuid")
	}
	if m.NoExec {
		opts = append(opts, "noexec")
	}
	if m.NoDev {
		opts = append(opts, "nodev")
	}
	if m.SealedRoot {
		opts = append(opts, "sealed")
	}
	return opts
}

func countUnverifiedSystemExtensions(dict map[string]any) int {
	exts, ok := dict["extensions"].([]any)
	if !ok {
		return 0
	}
	unverified := 0
	for _, item := range exts {
		m, ok := item.(map[string]any)
		if !ok {
			continue
		}
		state, _ := darwinplat.PlistString(m, "state")
		teamID, _ := darwinplat.PlistString(m, "teamID")
		if state == "activated_enabled" && (strings.TrimSpace(teamID) == "" || strings.EqualFold(teamID, "unset")) {
			unverified++
		}
	}
	return unverified
}

func parseGatekeeperEnabled(dict map[string]any) (bool, bool) {
	if dict == nil {
		return false, false
	}
	if v, ok := plistBoolAny(dict, "EnableAssessment"); ok {
		return v, true
	}
	if v, ok := plistBoolAny(dict, "enabled"); ok {
		return v, true
	}
	if v, ok := plistBoolAny(dict, "GKAutoRearm"); ok {
		return v, true
	}
	return false, false
}

func parseGatekeeperPolicy(dict map[string]any, enabled bool) string {
	if !enabled {
		return "anywhere"
	}
	if v, ok := plistBoolAny(dict, "AllowIdentifiedDevelopers"); ok {
		if !v {
			return "app_store"
		}
		return "identified_developers"
	}
	if s, ok := darwinplat.PlistString(dict, "assessment_policy"); ok {
		switch strings.ToLower(strings.TrimSpace(s)) {
		case "app_store", "identified_developers", "anywhere":
			return strings.ToLower(strings.TrimSpace(s))
		}
	}
	return "identified_developers"
}

func countUnsafeBootArgs(raw string) int {
	unsafeTokens := []string{
		"amfi_get_out_of_my_way",
		"cs_enforcement_disable",
		"amfi_allow_any_signature",
		"amfi_unrestrict_task_for_pid",
		"kext-dev-mode",
		"rootless=0",
		"debug=",
		"ipc_control_port_options=0",
		"cs_debug=",
	}
	count := 0
	for _, tok := range strings.Fields(strings.ToLower(raw)) {
		for _, bad := range unsafeTokens {
			if strings.HasPrefix(tok, bad) || strings.Contains(tok, bad) {
				count++
				break
			}
		}
	}
	return count
}

// formatOSLabel builds a clean human-readable macOS distribution label.
func formatOSLabel(ver, build string) string {
	v := strings.TrimSpace(ver)
	b := strings.TrimSpace(build)
	switch {
	case v != "" && b != "":
		return fmt.Sprintf("macOS %s (%s)", v, b)
	case v != "":
		return "macOS " + v
	default:
		return "macOS"
	}
}
