package windows

import (
	"context"
	"errors"
	"strconv"
	"strings"
	"time"

	"github.com/jasonachkar/lasa/internal/collector"
	"github.com/jasonachkar/lasa/internal/domain"
	winplat "github.com/jasonachkar/lasa/internal/platform/windows"
)

// HardeningStorageServicesCollector collects read-only Windows service hygiene
// (Print Spooler, RemoteRegistry, legacy insecure & discovery services),
// persistence integrity (AppInit_DLLs, Winlogon Shell/Userinit, IFEO debugger
// hijacks, SilentProcessExit monitors), filesystem/storage hardening (MOTW,
// 8dot3, pagefile clear, AutoRun/AutoPlay, crash dump), software policy
// (AlwaysInstallElevated, WSH, pending reboot), policy/privacy/workstation
// settings, and virtualization/WSL inventory.
type HardeningStorageServicesCollector struct {
	Provider winplat.SystemProvider
	HostID   string
	Now      func() time.Time
}

func (c HardeningStorageServicesCollector) Descriptor() collector.Descriptor {
	return collector.Descriptor{
		ID:       "win-hardening-storage-services",
		Version:  "1",
		Features: []string{"win-services", "win-persist", "win-filesystem", "win-storage", "win-software", "win-policy", "win-workstation", "win-virt"},
	}
}

func (c HardeningStorageServicesCollector) now() time.Time {
	if c.Now != nil {
		return c.Now().UTC()
	}
	return time.Now().UTC()
}

func (c HardeningStorageServicesCollector) Collect(ctx context.Context) (b domain.Batch) {
	const cid = "win-hardening-storage-services"
	b = collector.Begin(cid, "Windows services, persistence hygiene, filesystem/storage, software policy, and WSL posture")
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

	c.collectServices(ctx, &b, hostID, cid, at)
	if cancelled(ctx) {
		b.Coverage.Skipped++
		return b
	}
	c.collectPersistence(ctx, &b, hostID, cid, at)
	if cancelled(ctx) {
		b.Coverage.Skipped++
		return b
	}
	c.collectFSStorageSoftwarePolicy(ctx, &b, hostID, cid, at)
	if cancelled(ctx) {
		b.Coverage.Skipped++
		return b
	}
	c.collectVirtAndDesktop(ctx, &b, hostID, cid, at)

	return b
}

func (c HardeningStorageServicesCollector) collectServices(_ context.Context, b *domain.Batch, hostID, cid string, at time.Time) {
	p := c.Provider
	svcs, err := p.ListServices()
	if err != nil {
		for _, k := range []string{
			"win.svc.print_spooler_disabled",
			"win.svc.remote_registry_disabled",
			"win.svc.legacy_insecure_services_count",
			"win.svc.unnecessary_discovery_services_count",
		} {
			recordObs(b, obsUnknown(hostID, k, "SCM", cid, "SCM service enumeration unavailable", err, at))
		}
		return
	}

	spoolerFound, spoolerDisabled := false, true
	remRegFound, remRegDisabled := false, true
	legacyCount, discCount := 0, 0

	legacySet := map[string]bool{
		"tlntsvr": true, "telnet": true, "simptcp": true, "snmp": true, "ftpsvc": true, "tftpd": true,
	}
	discSet := map[string]bool{
		"ssdpsrv": true, "upnphost": true, "fdrespub": true, "fdphost": true, "lltdsvc": true,
	}

	for i, s := range svcs {
		if i >= MaxServicesInspect {
			break
		}
		low := strings.ToLower(strings.TrimSpace(s.Name))
		disabled := s.StartType == winplat.ServiceDisabled && s.CurrentState != 4
		switch low {
		case "spooler":
			spoolerFound = true
			spoolerDisabled = disabled
		case "remoteregistry":
			remRegFound = true
			remRegDisabled = disabled
		}
		if legacySet[low] && !disabled {
			legacyCount++
		}
		if discSet[low] && !disabled {
			discCount++
		}
	}

	recordObs(b, obsBool(hostID, "win.svc.print_spooler_disabled", !spoolerFound || spoolerDisabled, `SCM\Spooler`, cid, at))
	recordObs(b, obsBool(hostID, "win.svc.remote_registry_disabled", !remRegFound || remRegDisabled, `SCM\RemoteRegistry`, cid, at))
	recordObs(b, obsInt(hostID, "win.svc.legacy_insecure_services_count", legacyCount, "SCM", cid, at))
	recordObs(b, obsInt(hostID, "win.svc.unnecessary_discovery_services_count", discCount, "SCM", cid, at))
}

func (c HardeningStorageServicesCollector) collectPersistence(ctx context.Context, b *domain.Batch, hostID, cid string, at time.Time) {
	p := c.Provider
	const (
		win32Key    = `SOFTWARE\Microsoft\Windows NT\CurrentVersion\Windows`
		winlogonKey = `SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon`
		ifeoKey     = `SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options`
		speKey      = `SOFTWARE\Microsoft\Windows NT\CurrentVersion\SilentProcessExit`
	)

	// AppInit_DLLs disabled (LoadAppInit_DLLs == 0 AND AppInit_DLLs absent/empty).
	loadVal, lSrc, lErr := readRegDWORD(p, [][3]string{{winplat.HKLM, win32Key, "LoadAppInit_DLLs"}})
	dllsVal, dSrc, dErr := readRegString(p, [][3]string{{winplat.HKLM, win32Key, "AppInit_DLLs"}})
	if lErr == nil && loadVal != 0 {
		recordObs(b, obsBool(hostID, "win.pers.appinit_dlls_disabled", false, lSrc, cid, at))
	} else if dErr == nil && strings.TrimSpace(dllsVal) != "" {
		recordObs(b, obsBool(hostID, "win.pers.appinit_dlls_disabled", false, dSrc, cid, at))
	} else if lErr == nil && (isNotExistError(dErr) || (dErr == nil && strings.TrimSpace(dllsVal) == "")) {
		recordObs(b, obsBool(hostID, "win.pers.appinit_dlls_disabled", true, lSrc, cid, at))
	} else if lErr == nil {
		recordObs(b, obsUnknown(hostID, "win.pers.appinit_dlls_disabled", dSrc, cid, "AppInit_DLLs not readable", dErr, at))
	} else {
		recordObs(b, obsUnknown(hostID, "win.pers.appinit_dlls_disabled", lSrc, cid, "LoadAppInit_DLLs not observed", lErr, at))
	}

	// Winlogon Shell & Userinit clean defaults.
	shellVal, shSrc, shErr := readRegString(p, [][3]string{{winplat.HKLM, winlogonKey, "Shell"}})
	userinitVal, uiSrc, uiErr := readRegString(p, [][3]string{{winplat.HKLM, winlogonKey, "Userinit"}})
	if shErr == nil && uiErr == nil {
		shellOK := strings.EqualFold(strings.TrimSpace(shellVal), "explorer.exe")
		uiLow := strings.ToLower(strings.TrimRight(strings.TrimSpace(userinitVal), ", "))
		uiOK := uiLow == `c:\windows\system32\userinit.exe` || uiLow == "userinit.exe"
		recordObs(b, obsBool(hostID, "win.pers.winlogon_shell_userinit_clean", shellOK && uiOK, shSrc+"; "+uiSrc, cid, at))
	} else {
		err := shErr
		if err == nil {
			err = uiErr
		}
		recordObs(b, obsUnknown(hostID, "win.pers.winlogon_shell_userinit_clean", shSrc, cid, "Winlogon Shell/Userinit not both observed", err, at))
	}

	// IFEO Debugger hijacks.
	if subs, err := p.EnumSubkeys(winplat.HKLM, ifeoKey); err == nil {
		hijacks := 0
		var denied refusals
		for i, sub := range subs {
			if i >= MaxIFEOKeys || cancelled(ctx) {
				break
			}
			dbg, _, derr := readRegString(p, [][3]string{{winplat.HKLM, ifeoKey + `\` + sub, "Debugger"}})
			denied.note(derr)
			if derr == nil && strings.TrimSpace(dbg) != "" {
				hijacks++
			}
		}
		recordObs(b, denied.count(hostID, "win.pers.ifeo_debugger_hijacks_count", hijacks, regSource(winplat.HKLM, ifeoKey, ""), cid, at))
	} else {
		recordObs(b, obsUnknown(hostID, "win.pers.ifeo_debugger_hijacks_count", regSource(winplat.HKLM, ifeoKey, ""), cid, "IFEO subkeys unavailable", err, at))
	}

	// SilentProcessExit monitors.
	if subs, err := p.EnumSubkeys(winplat.HKLM, speKey); err == nil {
		monitors := 0
		var denied refusals
		for i, sub := range subs {
			if i >= MaxIFEOKeys || cancelled(ctx) {
				break
			}
			mon, _, merr := readRegString(p, [][3]string{{winplat.HKLM, speKey + `\` + sub, "MonitorProcess"}})
			denied.note(merr)
			if merr == nil && strings.TrimSpace(mon) != "" {
				monitors++
			}
		}
		recordObs(b, denied.count(hostID, "win.pers.silent_process_exit_monitors_count", monitors, regSource(winplat.HKLM, speKey, ""), cid, at))
	} else {
		recordObs(b, obsUnknown(hostID, "win.pers.silent_process_exit_monitors_count", regSource(winplat.HKLM, speKey, ""), cid, "SilentProcessExit subkeys unavailable", err, at))
	}
}

func (c HardeningStorageServicesCollector) collectFSStorageSoftwarePolicy(_ context.Context, b *domain.Batch, hostID, cid string, at time.Time) {
	p := c.Provider
	const (
		mmKey      = `SYSTEM\CurrentControlSet\Control\Session Manager\Memory Management`
		fsKey      = `SYSTEM\CurrentControlSet\Control\FileSystem`
		attachKey  = `SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Attachments`
		expPolKey  = `SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer`
		crashKey   = `SYSTEM\CurrentControlSet\Control\CrashControl`
		instPolKey = `SOFTWARE\Policies\Microsoft\Windows\Installer`
		wshKey     = `SOFTWARE\Microsoft\Windows Script Host\Settings`
		dcPolKey   = `SOFTWARE\Policies\Microsoft\Windows\DataCollection`
		cloudKey   = `SOFTWARE\Policies\Microsoft\Windows\CloudContent`
		doKey      = `SOFTWARE\Policies\Microsoft\Windows\DeliveryOptimization`
		wuKey      = `SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate\AU`
		werKey     = `SOFTWARE\Policies\Microsoft\Windows\Windows Error Reporting`
		persPolKey = `SOFTWARE\Policies\Microsoft\Windows\Personalization`
		rebootKey  = `SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired`
	)

	// Filesystem hardening (win.fs.*).
	if v, src, err := readRegDWORD(p, [][3]string{{winplat.HKLM, mmKey, "ClearPageFileAtShutdown"}}); err == nil {
		recordObs(b, obsBool(hostID, "win.fs.clear_pagefile_at_shutdown", v == 1, src, cid, at))
	} else {
		recordObs(b, obsUnknown(hostID, "win.fs.clear_pagefile_at_shutdown", src, cid, "ClearPageFileAtShutdown not observed", err, at))
	}

	if v, src, err := readRegDWORD(p, [][3]string{{winplat.HKLM, fsKey, "NtfsDisable8dot3NameCreation"}}); err == nil {
		recordObs(b, obsBool(hostID, "win.fs.ntfs_8dot3_disabled", v == 1, src, cid, at))
	} else {
		recordObs(b, obsUnknown(hostID, "win.fs.ntfs_8dot3_disabled", src, cid, "NtfsDisable8dot3NameCreation not observed", err, at))
	}

	if v, src, err := readRegDWORD(p, [][3]string{{winplat.HKLM, attachKey, "SaveZoneInformation"}}); err == nil {
		// 2 = preserve zone info (MOTW); 1 = do not preserve.
		recordObs(b, obsBool(hostID, "win.fs.motw_preservation_enabled", v == 2, src, cid, at))
	} else {
		recordObs(b, obsUnknown(hostID, "win.fs.motw_preservation_enabled", src, cid, "SaveZoneInformation not observed", err, at))
	}

	// Storage hardening (win.stor.*).
	if v, src, err := readRegDWORD(p, [][3]string{{winplat.HKLM, expPolKey, "NoDriveTypeAutoRun"}}); err == nil {
		recordObs(b, obsBool(hostID, "win.stor.autorun_disabled", v == 255, src, cid, at))
	} else {
		recordObs(b, obsUnknown(hostID, "win.stor.autorun_disabled", src, cid, "NoDriveTypeAutoRun not observed", err, at))
	}

	if v, src, err := readRegDWORD(p, [][3]string{{winplat.HKLM, expPolKey, "NoAutorun"}}); err == nil {
		recordObs(b, obsBool(hostID, "win.stor.autoplay_disabled", v == 1, src, cid, at))
	} else {
		recordObs(b, obsUnknown(hostID, "win.stor.autoplay_disabled", src, cid, "NoAutorun not observed", err, at))
	}

	if v, src, err := readRegDWORD(p, [][3]string{{winplat.HKLM, crashKey, "CrashDumpEnabled"}}); err == nil {
		// 0 = none, 3 = small minidump; 1 = complete memory dump (sensitive).
		recordObs(b, obsBool(hostID, "win.stor.crash_dump_hardened", v == 0 || v == 3, src, cid, at))
	} else {
		recordObs(b, obsUnknown(hostID, "win.stor.crash_dump_hardened", src, cid, "CrashDumpEnabled not observed", err, at))
	}

	// Software policy (win.pkg.*).
	if v, src, err := readRegDWORD(p, [][3]string{{winplat.HKLM, instPolKey, "AlwaysInstallElevated"}}); err == nil {
		recordObs(b, obsBool(hostID, "win.pkg.always_install_elevated_disabled", v == 0, src, cid, at))
	} else if isNotExistError(err) && parentKeyReadable(p, winplat.HKLM, `SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System`) {
		// Windows Installer elevates only when this value is set to 1.
		recordObs(b, obsBool(hostID, "win.pkg.always_install_elevated_disabled", true, src, cid, at))
	} else {
		recordObs(b, obsUnknown(hostID, "win.pkg.always_install_elevated_disabled", src, cid, "AlwaysInstallElevated not observed", err, at))
	}

	if v, src, err := readRegDWORD(p, [][3]string{{winplat.HKLM, wshKey, "Enabled"}}); err == nil {
		recordObs(b, obsBool(hostID, "win.pkg.wsh_disabled", v == 0, src, cid, at))
	} else {
		recordObs(b, obsUnknown(hostID, "win.pkg.wsh_disabled", src, cid, "Windows Script Host Enabled value not observed", err, at))
	}

	if _, err := p.EnumValues(winplat.HKLM, rebootKey); err == nil {
		recordObs(b, obsBool(hostID, "win.pkg.pending_security_reboot", true, regSource(winplat.HKLM, rebootKey, ""), cid, at))
	} else if errors.Is(err, winplat.ErrNotFound) {
		recordObs(b, obsBool(hostID, "win.pkg.pending_security_reboot", false, regSource(winplat.HKLM, rebootKey, ""), cid, at))
	} else {
		recordObs(b, obsUnknown(hostID, "win.pkg.pending_security_reboot", regSource(winplat.HKLM, rebootKey, ""), cid, "RebootRequired key unreadable", err, at))
	}

	// Policy & privacy (win.pol.*).
	if v, src, err := readRegDWORD(p, [][3]string{{winplat.HKLM, dcPolKey, "AllowTelemetry"}}); err == nil {
		recordObs(b, obsObserved(hostID, "win.pol.telemetry_level", strconv.FormatUint(uint64(v), 10), src, cid, at))
	} else {
		recordObs(b, obsUnknown(hostID, "win.pol.telemetry_level", src, cid, "AllowTelemetry not observed", err, at))
	}

	if v, src, err := readRegDWORD(p, [][3]string{{winplat.HKLM, cloudKey, "DisableWindowsConsumerFeatures"}}); err == nil {
		recordObs(b, obsBool(hostID, "win.pol.cloud_content_disabled", v == 1, src, cid, at))
	} else {
		recordObs(b, obsUnknown(hostID, "win.pol.cloud_content_disabled", src, cid, "DisableWindowsConsumerFeatures not observed", err, at))
	}

	if v, src, err := readRegDWORD(p, [][3]string{{winplat.HKLM, doKey, "DODownloadMode"}}); err == nil {
		recordObs(b, obsBool(hostID, "win.pol.delivery_opt_restricted", v == 0 || v == 1 || v == 99 || v == 100, src, cid, at))
	} else {
		recordObs(b, obsUnknown(hostID, "win.pol.delivery_opt_restricted", src, cid, "DODownloadMode not observed", err, at))
	}

	if v, src, err := readRegDWORD(p, [][3]string{{winplat.HKLM, wuKey, "NoAutoUpdate"}}); err == nil {
		recordObs(b, obsBool(hostID, "win.pol.windows_update_enabled", v == 0, src, cid, at))
	} else {
		recordObs(b, obsUnknown(hostID, "win.pol.windows_update_enabled", src, cid, "WindowsUpdate NoAutoUpdate not observed", err, at))
	}

	if v, src, err := readRegDWORD(p, [][3]string{{winplat.HKLM, werKey, "Disabled"}}); err == nil {
		recordObs(b, obsBool(hostID, "win.pol.wer_restricted", v == 1, src, cid, at))
	} else {
		recordObs(b, obsUnknown(hostID, "win.pol.wer_restricted", src, cid, "Windows Error Reporting Disabled not observed", err, at))
	}

	if v, src, err := readRegDWORD(p, [][3]string{{winplat.HKLM, persPolKey, "NoLockScreenCamera"}}); err == nil {
		recordObs(b, obsBool(hostID, "win.pol.lockscreen_hardened", v == 1, src, cid, at))
	} else {
		recordObs(b, obsUnknown(hostID, "win.pol.lockscreen_hardened", src, cid, "NoLockScreenCamera not observed", err, at))
	}
}

func (c HardeningStorageServicesCollector) collectVirtAndDesktop(_ context.Context, b *domain.Batch, hostID, cid string, at time.Time) {
	p := c.Provider
	const (
		sysPolKey = `SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System`
		clipKey   = `SOFTWARE\Policies\Microsoft\Windows\System`
	)

	// Workstation controls (win.dsk.*).
	if v, src, err := readRegDWORD(p, [][3]string{{winplat.HKLM, sysPolKey, "DontDisplayLastUserName"}}); err == nil {
		recordObs(b, obsBool(hostID, "win.dsk.dont_display_last_username", v == 1, src, cid, at))
	} else {
		recordObs(b, obsUnknown(hostID, "win.dsk.dont_display_last_username", src, cid, "DontDisplayLastUserName not observed", err, at))
	}

	if v, src, err := readRegDWORD(p, [][3]string{{winplat.HKLM, sysPolKey, "InactivityTimeoutSecs"}}); err == nil {
		recordObs(b, obsObserved(hostID, "win.dsk.inactivity_timeout_secs", strconv.FormatUint(uint64(v), 10), src, cid, at))
	} else {
		recordObs(b, obsUnknown(hostID, "win.dsk.inactivity_timeout_secs", src, cid, "InactivityTimeoutSecs not observed", err, at))
	}

	if v, src, err := readRegDWORD(p, [][3]string{{winplat.HKLM, clipKey, "AllowCrossDeviceClipboard"}}); err == nil {
		recordObs(b, obsBool(hostID, "win.dsk.clipboard_history_sync_disabled", v == 0, src, cid, at))
	} else {
		recordObs(b, obsUnknown(hostID, "win.dsk.clipboard_history_sync_disabled", src, cid, "AllowCrossDeviceClipboard not observed", err, at))
	}

	// WSL inventory (win.virt.wsl_*).
	if distros, err := p.ListWSLDistros(); err == nil {
		recordObs(b, obsBool(hostID, "win.virt.wsl_present", len(distros) > 0, `HKCU\Software\Microsoft\Windows\CurrentVersion\Lxss`, cid, at))
		if len(distros) > 0 {
			v1Count := 0
			for _, d := range distros {
				if d.Version == 1 {
					v1Count++
				}
			}
			recordObs(b, obsInt(hostID, "win.virt.wsl_legacy_v1_count", v1Count, `HKCU\Software\Microsoft\Windows\CurrentVersion\Lxss`, cid, at))
		}
	} else {
		recordObs(b, obsUnknown(hostID, "win.virt.wsl_present", `HKCU\Software\Microsoft\Windows\CurrentVersion\Lxss`, cid, "WSL distro inventory unavailable", err, at))
	}
}
