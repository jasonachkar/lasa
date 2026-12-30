package windows

import (
	"context"
	"strconv"
	"strings"
	"time"

	"github.com/jasonachkar/lasa/internal/collector"
	"github.com/jasonachkar/lasa/internal/domain"
	winplat "github.com/jasonachkar/lasa/internal/platform/windows"
)

// DefenderExecAuditCollector collects read-only Microsoft Defender Antivirus
// (service, real-time, tamper, cloud, PUA, network protection, CFA, 7 ASR
// rules, broad exclusions, signature freshness), execution hardening
// (SmartScreen, SafeDllSearchMode, CWDIllegalInDllSearch, WDAC/KMCI,
// AppLocker, Vulnerable Driver Blocklist), and audit/PowerShell logging
// posture via HKLM registry, SCM services, and Event Log channels.
type DefenderExecAuditCollector struct {
	Provider winplat.SystemProvider
	HostID   string
	Now      func() time.Time
}

func (c DefenderExecAuditCollector) Descriptor() collector.Descriptor {
	return collector.Descriptor{
		ID:       "win-defender-exec-audit",
		Version:  "1",
		Features: []string{"win-defender", "win-exec", "win-audit"},
	}
}

func (c DefenderExecAuditCollector) now() time.Time {
	if c.Now != nil {
		return c.Now().UTC()
	}
	return time.Now().UTC()
}

func (c DefenderExecAuditCollector) Collect(ctx context.Context) (b domain.Batch) {
	const cid = "win-defender-exec-audit"
	b = collector.Begin(cid, "Windows Defender, ASR, execution controls, PowerShell logging, and Event Log posture")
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

	c.collectDefender(ctx, &b, hostID, cid, at)
	if cancelled(ctx) {
		b.Coverage.Skipped++
		return b
	}
	c.collectExec(ctx, &b, hostID, cid, at)
	if cancelled(ctx) {
		b.Coverage.Skipped++
		return b
	}
	c.collectAudit(ctx, &b, hostID, cid, at)

	return b
}

func (c DefenderExecAuditCollector) collectDefender(ctx context.Context, b *domain.Batch, hostID, cid string, at time.Time) {
	p := c.Provider
	const (
		defPolRT   = `SOFTWARE\Policies\Microsoft\Windows Defender\Real-Time Protection`
		defRT      = `SOFTWARE\Microsoft\Windows Defender\Real-Time Protection`
		defPolSpy  = `SOFTWARE\Policies\Microsoft\Windows Defender\Spynet`
		defSpy     = `SOFTWARE\Microsoft\Windows Defender\Spynet`
		defFeat    = `SOFTWARE\Microsoft\Windows Defender\Features`
		defPol     = `SOFTWARE\Policies\Microsoft\Windows Defender`
		defRoot    = `SOFTWARE\Microsoft\Windows Defender`
		defPolNP   = `SOFTWARE\Policies\Microsoft\Windows Defender\Windows Defender Exploit Guard\Network Protection`
		defNP      = `SOFTWARE\Microsoft\Windows Defender\Windows Defender Exploit Guard\Network Protection`
		defPolCFA  = `SOFTWARE\Policies\Microsoft\Windows Defender\Windows Defender Exploit Guard\Controlled Folder Access`
		defCFA     = `SOFTWARE\Microsoft\Windows Defender\Windows Defender Exploit Guard\Controlled Folder Access`
		defPolASR  = `SOFTWARE\Policies\Microsoft\Windows Defender\Windows Defender Exploit Guard\ASR\Rules`
		defASR     = `SOFTWARE\Microsoft\Windows Defender\Windows Defender Exploit Guard\ASR\Rules`
		defSig     = `SOFTWARE\Microsoft\Windows Defender\Signature Updates`
		defExclPol = `SOFTWARE\Policies\Microsoft\Windows Defender\Exclusions\Paths`
		defExcl    = `SOFTWARE\Microsoft\Windows Defender\Exclusions\Paths`
	)

	// 1. WinDefend service running state via SCM.
	winDefendPresent := false
	if svcs, err := p.ListServices(); err == nil {
		found := false
		for _, s := range svcs {
			if strings.EqualFold(s.Name, "WinDefend") {
				found = true
				winDefendPresent = true
				// SERVICE_RUNNING == 4.
				recordObs(b, obsBool(hostID, "win.def.service_running", s.CurrentState == 4, `SCM\WinDefend`, cid, at))
				break
			}
		}
		if !found {
			recordObs(b, obsBool(hostID, "win.def.service_running", false, `SCM\WinDefend`, cid, at))
		}
	} else {
		recordObs(b, obsUnknown(hostID, "win.def.service_running", `SCM\WinDefend`, cid, "WinDefend service status not observed", err, at))
	}
	defReadable := winDefendPresent && (parentKeyReadable(p, winplat.HKLM, defRoot) || parentKeyReadable(p, winplat.HKLM, defRT))

	// 2. Real-time protection (DisableRealtimeMonitoring == 0).
	if v, src, err := readRegDWORD(p, [][3]string{
		{winplat.HKLM, defPolRT, "DisableRealtimeMonitoring"},
		{winplat.HKLM, defRT, "DisableRealtimeMonitoring"},
	}); err == nil {
		recordObs(b, obsBool(hostID, "win.def.realtime_protection", v == 0, src, cid, at))
	} else {
		recordObs(b, obsUnknown(hostID, "win.def.realtime_protection", src, cid, "Defender DisableRealtimeMonitoring not observed", err, at))
	}

	// 3. Behavior monitoring (DisableBehaviorMonitoring == 0).
	if v, src, err := readRegDWORD(p, [][3]string{
		{winplat.HKLM, defPolRT, "DisableBehaviorMonitoring"},
		{winplat.HKLM, defRT, "DisableBehaviorMonitoring"},
	}); err == nil {
		recordObs(b, obsBool(hostID, "win.def.behavior_monitoring", v == 0, src, cid, at))
	} else {
		recordObs(b, obsUnknown(hostID, "win.def.behavior_monitoring", src, cid, "Defender DisableBehaviorMonitoring not observed", err, at))
	}

	// 4. Cloud-delivered protection (SpynetReporting >= 1).
	if v, src, err := readRegDWORD(p, [][3]string{
		{winplat.HKLM, defPolSpy, "SpynetReporting"},
		{winplat.HKLM, defSpy, "SpynetReporting"},
	}); err == nil {
		recordObs(b, obsBool(hostID, "win.def.cloud_protection", v >= 1, src, cid, at))
	} else {
		recordObs(b, obsUnknown(hostID, "win.def.cloud_protection", src, cid, "Defender SpynetReporting not observed", err, at))
	}

	// 5. Tamper Protection (5 = On, 1 = Managed On; 0 or 4 = Off).
	if v, src, err := readRegDWORD(p, [][3]string{
		{winplat.HKLM, defFeat, "TamperProtection"},
	}); err == nil {
		recordObs(b, obsBool(hostID, "win.def.tamper_protection", v == 5 || v == 1, src, cid, at))
	} else {
		recordObs(b, obsUnknown(hostID, "win.def.tamper_protection", src, cid, "Defender TamperProtection not observed", err, at))
	}

	// 6. IOAV protection (DisableIOAVProtection == 0).
	if v, src, err := readRegDWORD(p, [][3]string{
		{winplat.HKLM, defPolRT, "DisableIOAVProtection"},
		{winplat.HKLM, defRT, "DisableIOAVProtection"},
	}); err == nil {
		recordObs(b, obsBool(hostID, "win.def.ioav_protection", v == 0, src, cid, at))
	} else {
		recordObs(b, obsUnknown(hostID, "win.def.ioav_protection", src, cid, "Defender DisableIOAVProtection not observed", err, at))
	}

	// 7. PUA protection (PUAProtection == 1).
	if v, src, err := readRegDWORD(p, [][3]string{
		{winplat.HKLM, defPol, "PUAProtection"},
		{winplat.HKLM, defRoot, "PUAProtection"},
	}); err == nil {
		recordObs(b, obsBool(hostID, "win.def.pua_protection", v == 1, src, cid, at))
	} else if defReadable && isNotExistError(err) {
		recordObs(b, obsBool(hostID, "win.def.pua_protection", false, src, cid, at))
	} else {
		recordObs(b, obsUnknown(hostID, "win.def.pua_protection", src, cid, "Defender PUAProtection not observed", err, at))
	}

	// 8. Network Protection (1 = Block, 2 = Audit, 0 = Disabled).
	if v, src, err := readRegDWORD(p, [][3]string{
		{winplat.HKLM, defPolNP, "EnableNetworkProtection"},
		{winplat.HKLM, defNP, "EnableNetworkProtection"},
	}); err == nil {
		recordObs(b, obsBool(hostID, "win.def.network_protection_block", v == 1, src, cid, at))
	} else if defReadable && isNotExistError(err) {
		recordObs(b, obsBool(hostID, "win.def.network_protection_block", false, src, cid, at))
	} else {
		recordObs(b, obsUnknown(hostID, "win.def.network_protection_block", src, cid, "Defender EnableNetworkProtection not observed", err, at))
	}

	// 9. Controlled Folder Access (1 = Enabled).
	if v, src, err := readRegDWORD(p, [][3]string{
		{winplat.HKLM, defPolCFA, "EnableControlledFolderAccess"},
		{winplat.HKLM, defCFA, "EnableControlledFolderAccess"},
	}); err == nil {
		recordObs(b, obsBool(hostID, "win.def.controlled_folder_access", v == 1, src, cid, at))
	} else if defReadable && isNotExistError(err) {
		recordObs(b, obsBool(hostID, "win.def.controlled_folder_access", false, src, cid, at))
	} else {
		recordObs(b, obsUnknown(hostID, "win.def.controlled_folder_access", src, cid, "Defender EnableControlledFolderAccess not observed", err, at))
	}

	// 10. Seven core Attack Surface Reduction (ASR) rules (1 = block, 2 = audit, 6 = warn, 0 = disabled).
	// Public Microsoft Defender ASR rule GUIDs documented at learn.microsoft.com/defender-endpoint/attack-surface-reduction-rules-reference.
	const (
		asrGUIDOfficeChildProcess = "D4F940AB-401B-4EFC-AADC-AD5F3C50688A"
		asrGUIDLSASSProtection    = "9E6C4E1F-7D60-472F-BA1A-A39EF669E4B2"
		asrGUIDObfuscatedScripts  = "5BEB7EFE-FD9A-4556-801D-275E5FFC04CC"
		asrGUIDEmailExecutables   = "BE9BA2D9-53EA-4CDC-84E5-9B1EEEE46550"
		asrGUIDOfficeWin32Calls   = "92E97FA1-2EDF-4476-BDD6-9DD0B4DDDC7B"
		asrGUIDPsExecWMI          = "D1E49AAC-8F56-4280-B9BA-993A6D77406C"
		asrGUIDVulnerableDrivers  = "56A863A9-875E-4185-98A7-B882C64B5CE5"
	)
	asrRules := []struct {
		key  string
		guid string
	}{
		{"win.def.asr_office_child_process", asrGUIDOfficeChildProcess},
		{"win.def.asr_lsass_credential_theft", asrGUIDLSASSProtection},
		{"win.def.asr_obfuscated_scripts", asrGUIDObfuscatedScripts},
		{"win.def.asr_email_executables", asrGUIDEmailExecutables},
		{"win.def.asr_office_win32_api", asrGUIDOfficeWin32Calls},
		{"win.def.asr_psexec_wmi", asrGUIDPsExecWMI},
		{"win.def.asr_vulnerable_drivers", asrGUIDVulnerableDrivers},
	}
	for _, r := range asrRules {
		if cancelled(ctx) {
			return
		}
		if v, src, err := readRegDWORD(p, [][3]string{
			{winplat.HKLM, defPolASR, r.guid},
			{winplat.HKLM, defASR, r.guid},
		}); err == nil {
			recordObs(b, obsObserved(hostID, r.key, asrActionString(v), src, cid, at))
		} else if defReadable && isNotExistError(err) {
			recordObs(b, obsObserved(hostID, r.key, "disabled", src, cid, at))
		} else {
			recordObs(b, obsUnknown(hostID, r.key, src, cid, "ASR rule "+r.guid+" not observed", err, at))
		}
	}

	// 11. Broad Defender path exclusions (drive roots, Windows, Users, Temp, wildcard).
	broadCount := 0
	exclReadable := false
	var lastExclErr error
	for _, sub := range []string{defExclPol, defExcl} {
		vals, err := p.EnumValues(winplat.HKLM, sub)
		if err != nil {
			if lastExclErr == nil || isAccessDenied(err) {
				lastExclErr = err
			}
			continue
		}
		exclReadable = true
		for _, v := range vals {
			if isBroadDefenderExclusion(v.Name) || isBroadDefenderExclusion(v.StringVal) {
				broadCount++
			}
		}
	}
	if exclReadable {
		recordObs(b, obsInt(hostID, "win.def.broad_exclusions_count", broadCount, regSource(winplat.HKLM, defExcl, ""), cid, at))
	} else {
		recordObs(b, obsUnknown(hostID, "win.def.broad_exclusions_count", regSource(winplat.HKLM, defExcl, ""), cid,
			"Defender Exclusions registry key not readable", lastExclErr, at))
	}

	// 12. Antivirus signature freshness (AVSignatureApplied FILETIME binary).
	if v, err := p.ReadValue(winplat.HKLM, defSig, "AVSignatureApplied"); err == nil {
		src := regSource(winplat.HKLM, defSig, "AVSignatureApplied")
		if ts, ok := parseWindowsFiletime(v.Bytes); ok {
			ageDays := int(at.Sub(ts).Hours() / 24)
			if ageDays < 0 {
				ageDays = 0
			}
			recordObs(b, obsInt(hostID, "win.def.signature_age_days", ageDays, src, cid, at))
		} else {
			recordObs(b, obsUnknown(hostID, "win.def.signature_age_days", src, cid, "AVSignatureApplied FILETIME could not be parsed", nil, at))
		}
	} else {
		recordObs(b, obsUnknown(hostID, "win.def.signature_age_days", regSource(winplat.HKLM, defSig, "AVSignatureApplied"), cid,
			"Defender AVSignatureApplied timestamp not observed", err, at))
	}
}

func asrActionString(v uint32) string {
	switch v {
	case 1:
		return "block"
	case 2:
		return "audit"
	case 6:
		return "warn"
	default:
		return "disabled"
	}
}

func isBroadDefenderExclusion(raw string) bool {
	s := strings.ToLower(strings.Trim(strings.TrimSpace(raw), `"'`))
	if s == "" {
		return false
	}
	s = strings.ReplaceAll(s, "/", `\`)
	if s == "*" || s == "**" {
		return true
	}
	s = strings.TrimRight(s, `\`)
	for strings.HasSuffix(s, `\*`) || strings.HasSuffix(s, `\**`) {
		s = strings.TrimSuffix(s, `\**`)
		s = strings.TrimSuffix(s, `\*`)
	}
	s = strings.TrimRight(s, `\`)
	if len(s) == 2 && s[0] >= 'a' && s[0] <= 'z' && s[1] == ':' {
		return true
	}
	switch s {
	case `c:\windows`, `c:\windows\system32`, `c:\users`, `c:\programdata`, `c:\temp`, `c:\windows\temp`,
		`%systemroot%`, `%windir%`, `%userprofile%`, `%temp%`, `%tmp%`, `%programdata%`, `%public%`:
		return true
	}
	return strings.HasPrefix(s, "*") && len(s) <= 6
}

func (c DefenderExecAuditCollector) collectExec(_ context.Context, b *domain.Batch, hostID, cid string, at time.Time) {
	p := c.Provider
	const (
		sysPol      = `SOFTWARE\Policies\Microsoft\Windows\System`
		explorerKey = `SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer`
		smKey       = `SYSTEM\CurrentControlSet\Control\Session Manager`
		ciConfigKey = `SYSTEM\CurrentControlSet\Control\CI\Config`
		ciPolKey    = `SYSTEM\CurrentControlSet\Control\CI\Policy`
		srpV2Key    = `SOFTWARE\Policies\Microsoft\Windows\SrpV2`
	)

	// SmartScreen enabled (EnableSmartScreen == 1 or ShellSmartScreenLevel == Block/Warn).
	if v, src, err := readRegDWORD(p, [][3]string{{winplat.HKLM, sysPol, "EnableSmartScreen"}}); err == nil {
		recordObs(b, obsBool(hostID, "win.exec.smartscreen_enabled", v == 1, src, cid, at))
	} else if s, src, err := readRegString(p, [][3]string{{winplat.HKLM, explorerKey, "SmartScreenEnabled"}}); err == nil {
		low := strings.ToLower(s)
		recordObs(b, obsBool(hostID, "win.exec.smartscreen_enabled", low == "requireadmin" || low == "warn" || low == "block" || low == "prompt", src, cid, at))
	} else {
		recordObs(b, obsUnknown(hostID, "win.exec.smartscreen_enabled", src, cid, "SmartScreen policy not observed", err, at))
	}

	// SafeDllSearchMode == 1.
	if v, src, err := readRegDWORD(p, [][3]string{{winplat.HKLM, smKey, "SafeDllSearchMode"}}); err == nil {
		recordObs(b, obsBool(hostID, "win.exec.safe_dll_search_mode", v == 1, src, cid, at))
	} else {
		recordObs(b, obsUnknown(hostID, "win.exec.safe_dll_search_mode", src, cid, "SafeDllSearchMode not observed", err, at))
	}

	// CWDIllegalInDllSearch >= 2 (or 0xFFFFFFFF).
	if v, src, err := readRegDWORD(p, [][3]string{{winplat.HKLM, smKey, "CWDIllegalInDllSearch"}}); err == nil {
		// Map 0xFFFFFFFF to 3 for winEvalMinInt(2) compatibility.
		val := uint64(v)
		if v == 0xFFFFFFFF {
			val = 3
		}
		recordObs(b, obsObserved(hostID, "win.exec.cwd_illegal_in_dll_search", strconv.FormatUint(val, 10), src, cid, at))
	} else {
		recordObs(b, obsUnknown(hostID, "win.exec.cwd_illegal_in_dll_search", src, cid, "CWDIllegalInDllSearch not observed", err, at))
	}

	// Vulnerable Driver Blocklist.
	if v, src, err := readRegDWORD(p, [][3]string{{winplat.HKLM, ciConfigKey, "VulnerableDriverBlocklistEnable"}}); err == nil {
		recordObs(b, obsBool(hostID, "win.exec.vulnerable_driver_blocklist_enabled", v == 1, src, cid, at))
	} else {
		recordObs(b, obsUnknown(hostID, "win.exec.vulnerable_driver_blocklist_enabled", src, cid, "VulnerableDriverBlocklistEnable not observed", err, at))
	}

	// WDAC / KMCI policy enforcement via CI\Policy\VerifiedAndReputablePolicyState or Skusipolicy / UMCI.
	if v, src, err := readRegDWORD(p, [][3]string{
		{winplat.HKLM, ciPolKey, "VerifiedAndReputablePolicyState"},
	}); err == nil {
		recordObs(b, obsBool(hostID, "win.exec.wdac_enforced", v == 1, src, cid, at))
	} else {
		recordObs(b, obsUnknown(hostID, "win.exec.wdac_enforced", src, cid, "WDAC policy state not observed", err, at))
	}

	if v, src, err := readRegDWORD(p, [][3]string{
		{winplat.HKLM, `SYSTEM\CurrentControlSet\Control\DeviceGuard\Scenarios\HypervisorEnforcedCodeIntegrity`, "Enabled"},
	}); err == nil {
		recordObs(b, obsBool(hostID, "win.exec.kmci_enforced", v == 1, src, cid, at))
	} else {
		recordObs(b, obsUnknown(hostID, "win.exec.kmci_enforced", src, cid, "KMCI enforcement state not observed", err, at))
	}

	// AppLocker EnforcementMode == 1 on Exe/Script/Msi/Dll collections.
	enforcedAny := false
	seenAny := false
	var lastALErr error
	for _, coll := range []string{"Exe", "Script", "Msi", "Dll"} {
		v, _, err := readRegDWORD(p, [][3]string{{winplat.HKLM, srpV2Key + `\` + coll, "EnforcementMode"}})
		if err == nil {
			seenAny = true
			if v == 1 {
				enforcedAny = true
			}
		} else if lastALErr == nil || isAccessDenied(err) {
			lastALErr = err
		}
	}
	if seenAny {
		recordObs(b, obsBool(hostID, "win.exec.applocker_configured", enforcedAny, regSource(winplat.HKLM, srpV2Key, "EnforcementMode"), cid, at))
	} else {
		recordObs(b, obsUnknown(hostID, "win.exec.applocker_configured", regSource(winplat.HKLM, srpV2Key, "EnforcementMode"), cid,
			"AppLocker SrpV2 policy not observed", lastALErr, at))
	}
}

func (c DefenderExecAuditCollector) collectAudit(_ context.Context, b *domain.Batch, hostID, cid string, at time.Time) {
	p := c.Provider
	const (
		lsaKey     = `SYSTEM\CurrentControlSet\Control\Lsa`
		procAudKey = `SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\Audit`
		psSBKey    = `SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging`
		psModKey   = `SOFTWARE\Policies\Microsoft\Windows\PowerShell\ModuleLogging`
		psTransKey = `SOFTWARE\Policies\Microsoft\Windows\PowerShell\Transcription`
		psExecKey  = `SOFTWARE\Policies\Microsoft\Windows\PowerShell`
		psV2Engine = `SOFTWARE\Microsoft\PowerShell\1\PowerShellEngine`
		psLockdown = `SYSTEM\CurrentControlSet\Control\Session Manager\Environment`
	)

	lsaReadable := parentKeyReadable(p, winplat.HKLM, lsaKey)
	sysPolReadable := parentKeyReadable(p, winplat.HKLM, `SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System`)

	// Audit subcategory override (SCENoApplyLegacyAuditPolicy == 1).
	if v, src, err := readRegDWORD(p, [][3]string{{winplat.HKLM, lsaKey, "SCENoApplyLegacyAuditPolicy"}}); err == nil {
		recordObs(b, obsBool(hostID, "win.aud.subcategory_override", v == 1, src, cid, at))
	} else if lsaReadable && isNotExistError(err) {
		recordObs(b, obsBool(hostID, "win.aud.subcategory_override", false, src, cid, at))
	} else {
		recordObs(b, obsUnknown(hostID, "win.aud.subcategory_override", src, cid, "SCENoApplyLegacyAuditPolicy not observed", err, at))
	}

	// Process creation command-line auditing.
	if v, src, err := readRegDWORD(p, [][3]string{{winplat.HKLM, procAudKey, "ProcessCreationIncludeCmdLine_Enabled"}}); err == nil {
		recordObs(b, obsBool(hostID, "win.aud.process_creation_cmdline", v == 1, src, cid, at))
	} else if sysPolReadable && isNotExistError(err) {
		recordObs(b, obsBool(hostID, "win.aud.process_creation_cmdline", false, src, cid, at))
	} else {
		recordObs(b, obsUnknown(hostID, "win.aud.process_creation_cmdline", src, cid, "ProcessCreationIncludeCmdLine_Enabled not observed", err, at))
	}

	// PowerShell ScriptBlock, Module, and Transcription logging.
	if v, src, err := readRegDWORD(p, [][3]string{{winplat.HKLM, psSBKey, "EnableScriptBlockLogging"}}); err == nil {
		recordObs(b, obsBool(hostID, "win.aud.powershell_scriptblock_logging", v == 1, src, cid, at))
	} else if sysPolReadable && isNotExistError(err) {
		recordObs(b, obsBool(hostID, "win.aud.powershell_scriptblock_logging", false, src, cid, at))
	} else {
		recordObs(b, obsUnknown(hostID, "win.aud.powershell_scriptblock_logging", src, cid, "PowerShell EnableScriptBlockLogging not observed", err, at))
	}

	if v, src, err := readRegDWORD(p, [][3]string{{winplat.HKLM, psModKey, "EnableModuleLogging"}}); err == nil {
		recordObs(b, obsBool(hostID, "win.aud.powershell_module_logging", v == 1, src, cid, at))
	} else if sysPolReadable && isNotExistError(err) {
		recordObs(b, obsBool(hostID, "win.aud.powershell_module_logging", false, src, cid, at))
	} else {
		recordObs(b, obsUnknown(hostID, "win.aud.powershell_module_logging", src, cid, "PowerShell EnableModuleLogging not observed", err, at))
	}

	if v, src, err := readRegDWORD(p, [][3]string{{winplat.HKLM, psTransKey, "EnableTranscripting"}}); err == nil {
		recordObs(b, obsBool(hostID, "win.aud.powershell_transcription_enabled", v == 1, src, cid, at))
	} else if sysPolReadable && isNotExistError(err) {
		recordObs(b, obsBool(hostID, "win.aud.powershell_transcription_enabled", false, src, cid, at))
	} else {
		recordObs(b, obsUnknown(hostID, "win.aud.powershell_transcription_enabled", src, cid, "PowerShell EnableTranscripting not observed", err, at))
	}

	// PowerShell Language Mode / Execution Policy hardening.
	if s, src, err := readRegString(p, [][3]string{{winplat.HKLM, psLockdown, "__PSLockdownPolicy"}}); err == nil {
		recordObs(b, obsBool(hostID, "win.aud.powershell_language_exec_hardened", s == "4", src, cid, at))
	} else if ep, src, err := readRegString(p, [][3]string{{winplat.HKLM, psExecKey, "ExecutionPolicy"}}); err == nil {
		low := strings.ToLower(ep)
		recordObs(b, obsBool(hostID, "win.aud.powershell_language_exec_hardened", low == "allsigned" || low == "remotesigned", src, cid, at))
	} else {
		recordObs(b, obsUnknown(hostID, "win.aud.powershell_language_exec_hardened", src, cid, "PowerShell language/execution policy not observed", err, at))
	}

	// PowerShell v2 engine presence check.
	if ver, src, err := readRegString(p, [][3]string{{winplat.HKLM, psV2Engine, "PowerShellVersion"}}); err == nil {
		recordObs(b, obsBool(hostID, "win.aud.powershell_v2_disabled", !strings.HasPrefix(ver, "2."), src, cid, at))
	} else {
		recordObs(b, obsUnknown(hostID, "win.aud.powershell_v2_disabled", src, cid, "PowerShell v2 engine registry state not observed", err, at))
	}

	// Event Log maximum sizes (Security, System, Application) via ListEventChannels.
	if channels, err := p.ListEventChannels(); err == nil && len(channels) > 0 {
		var secKB, sysKB, appKB uint64
		hasSec, hasSys, hasApp := false, false, false
		for _, ch := range channels {
			kb := ch.MaxSizeBytes / 1024
			switch strings.ToLower(ch.Name) {
			case "security":
				secKB, hasSec = kb, true
			case "system":
				sysKB, hasSys = kb, true
			case "application":
				appKB, hasApp = kb, true
			}
		}
		if hasSec {
			recordObs(b, obsObserved(hostID, "win.aud.security_log_max_kb", strconv.FormatUint(secKB, 10), `EventLog\Security`, cid, at))
		} else {
			recordObs(b, obsUnknown(hostID, "win.aud.security_log_max_kb", `EventLog\Security`, cid, "Security EventLog channel not observed", nil, at))
		}
		if hasSys && hasApp {
			minKB := sysKB
			if appKB < minKB {
				minKB = appKB
			}
			recordObs(b, obsObserved(hostID, "win.aud.sys_app_log_max_kb", strconv.FormatUint(minKB, 10), `EventLog\System; EventLog\Application`, cid, at))
		} else {
			recordObs(b, obsUnknown(hostID, "win.aud.sys_app_log_max_kb", `EventLog\System`, cid, "System/Application EventLog channels not both observed", nil, at))
		}
	} else {
		recordObs(b, obsUnknown(hostID, "win.aud.security_log_max_kb", `EventLog\Security`, cid, "EventLog channels unavailable", err, at))
		recordObs(b, obsUnknown(hostID, "win.aud.sys_app_log_max_kb", `EventLog\System`, cid, "EventLog channels unavailable", err, at))
	}
}
