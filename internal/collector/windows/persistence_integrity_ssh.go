package windows

import (
	"context"
	"strings"
	"time"

	"github.com/jasonachkar/lasa/internal/collector"
	"github.com/jasonachkar/lasa/internal/domain"
	winplat "github.com/jasonachkar/lasa/internal/platform/windows"
)

// PersistenceIntegritySSHCollector collects read-only Windows persistence
// surfaces (Run/RunOnce, Winlogon Notify/GPExtensions, LSA packages, WMI
// indicators, HKCU COM overrides, Print Monitors / Netsh helpers), host
// integrity indicators (hosts file, proxy settings, AppCertDlls/KnownDLLs,
// and honest native-API coverage markers), and OpenSSH / WinRM HTTP posture.
type PersistenceIntegritySSHCollector struct {
	Provider winplat.SystemProvider
	HostID   string
	Now      func() time.Time
}

func (c PersistenceIntegritySSHCollector) ID() string { return "win-persistence-integrity-ssh" }

func (c PersistenceIntegritySSHCollector) Descriptor() collector.Descriptor {
	return collector.Descriptor{
		ID:       c.ID(),
		Version:  "1",
		Features: []string{"win-persistence", "win-integrity", "win-openssh", "win-winrm"},
	}
}

func (c PersistenceIntegritySSHCollector) now() time.Time {
	if c.Now != nil {
		return c.Now().UTC()
	}
	return time.Now().UTC()
}

func (c PersistenceIntegritySSHCollector) Collect(ctx context.Context) (b domain.Batch) {
	b = collector.Begin(c.ID(), "Windows persistence, integrity, and OpenSSH/WinRM posture")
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
	sysRoot := `C:\Windows`
	if info, err := c.Provider.GetOSInfo(); err == nil && strings.TrimSpace(info.SystemRoot) != "" {
		sysRoot = winplat.CleanWinPath(info.SystemRoot)
	}

	c.collectRunEntries(ctx, &b, host, now)
	c.collectWinlogonAndGPE(ctx, &b, host, now)
	c.collectLSAPackages(ctx, &b, host, now)
	c.collectWMISubscriptions(&b, host, now)
	c.collectCOMOverrides(ctx, &b, host, sysRoot, now)
	c.collectPrintAndNetsh(ctx, &b, host, now)
	c.collectHostsFile(&b, host, sysRoot, now)
	c.collectProxySettings(&b, host, now)
	c.collectKnownAndAppCertDLLs(&b, host, now)
	c.collectHonestNativeIntegrityGaps(&b, host, sysRoot, now)
	c.collectWinRMAndOpenSSH(ctx, &b, host, now)
	return b
}

func (c PersistenceIntegritySSHCollector) collectRunEntries(ctx context.Context, b *domain.Batch, host string, now time.Time) {
	keys := [][2]string{
		{winplat.HKLM, `SOFTWARE\Microsoft\Windows\CurrentVersion\Run`},
		{winplat.HKLM, `SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce`},
		{winplat.HKLM, `SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Run`},
		{winplat.HKCU, `Software\Microsoft\Windows\CurrentVersion\Run`},
		{winplat.HKCU, `Software\Microsoft\Windows\CurrentVersion\RunOnce`},
	}
	readable := false
	suspicious := 0
	var lastErr error
	for _, k := range keys {
		if cancelled(ctx) {
			break
		}
		vals, err := c.Provider.EnumValues(k[0], k[1])
		if err != nil {
			if lastErr == nil {
				lastErr = err
			}
			continue
		}
		readable = true
		limit := len(vals)
		if limit > MaxRunEntries {
			limit = MaxRunEntries
		}
		for _, v := range vals[:limit] {
			if isSuspiciousCommandLine(v.StringVal) {
				suspicious++
			}
		}
	}
	src := `HKLM/HKCU\SOFTWARE\Microsoft\Windows\CurrentVersion\Run*`
	if !readable {
		recordObs(b, obsUnknown(host, "win.pers.suspicious_run_entries_count", src, c.ID(), "Run/RunOnce registry keys unreadable", lastErr, now))
		return
	}
	recordObs(b, obsInt(host, "win.pers.suspicious_run_entries_count", suspicious, src, c.ID(), now))
}

func isSuspiciousCommandLine(raw string) bool {
	s := strings.TrimSpace(raw)
	if s == "" {
		return false
	}
	lower := asciiLower(s)
	indicators := []string{
		"-enc ", "-encodedcommand", "frombase64string", "invoke-expression", "iex(",
		"mshta", "wscript", "cscript", "certutil", "bitsadmin",
		`\temp\`, `\appdata\local\temp\`, `\users\public\`, `\programdata\`,
		"http://", "https://",
	}
	for _, ind := range indicators {
		if strings.Contains(lower, ind) {
			return true
		}
	}
	return false
}

func (c PersistenceIntegritySSHCollector) collectWinlogonAndGPE(ctx context.Context, b *domain.Batch, host string, now time.Time) {
	const winlogonKey = `SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon`
	const notifyKey = `SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon\Notify`
	const gpeKey = `SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon\GPExtensions`
	readable := false
	suspicious := 0
	var lastErr error

	if shell, _, err := readRegString(c.Provider, [][3]string{{winplat.HKLM, winlogonKey, "Shell"}}); err == nil {
		readable = true
		clean := strings.ToLower(strings.TrimSpace(shell))
		if clean != "" && clean != "explorer.exe" && clean != `c:\windows\explorer.exe` {
			suspicious++
		}
	} else {
		lastErr = err
	}
	if userinit, _, err := readRegString(c.Provider, [][3]string{{winplat.HKLM, winlogonKey, "Userinit"}}); err == nil {
		readable = true
		parts := strings.Split(strings.TrimRight(strings.TrimSpace(userinit), ","), ",")
		for _, part := range parts {
			p := strings.ToLower(strings.TrimSpace(part))
			if p == "" {
				continue
			}
			if p != "userinit.exe" && p != `c:\windows\system32\userinit.exe` {
				suspicious++
			}
		}
	}
	var denied refusals
	if notifySubs, err := c.Provider.EnumSubkeys(winplat.HKLM, notifyKey); err == nil {
		readable = true
		for _, sub := range notifySubs {
			if cancelled(ctx) {
				break
			}
			dll, _, derr := readRegString(c.Provider, [][3]string{{winplat.HKLM, notifyKey + `\` + sub, "DllName"}})
			denied.note(derr)
			if derr == nil && strings.TrimSpace(dll) != "" && !isStandardSystemDLLRef(dll) {
				suspicious++
			}
		}
	}
	if gpeSubs, err := c.Provider.EnumSubkeys(winplat.HKLM, gpeKey); err == nil {
		readable = true
		for _, sub := range gpeSubs {
			if cancelled(ctx) {
				break
			}
			dll, _, derr := readRegString(c.Provider, [][3]string{{winplat.HKLM, gpeKey + `\` + sub, "DllName"}})
			denied.note(derr)
			if derr == nil && strings.TrimSpace(dll) != "" && !isStandardSystemDLLRef(dll) {
				suspicious++
			}
		}
	}

	src := regSource(winplat.HKLM, winlogonKey, "")
	if !readable {
		recordObs(b, obsUnknown(host, "win.pers.winlogon_notify_suspicious_count", src, c.ID(), "Winlogon registry keys unreadable", lastErr, now))
		return
	}
	recordObs(b, denied.count(host, "win.pers.winlogon_notify_suspicious_count", suspicious, src, c.ID(), now))
}

func isStandardSystemDLLRef(dll string) bool {
	s := strings.ToLower(strings.TrimSpace(dll))
	if s == "" {
		return true
	}
	if strings.Contains(s, `\..\`) || strings.Contains(s, `/../`) ||
		strings.HasSuffix(s, `\..`) || strings.HasSuffix(s, `/..`) {
		return false
	}
	if !strings.Contains(s, `\`) && !strings.Contains(s, `/`) && strings.HasSuffix(s, ".dll") {
		return true
	}
	return strings.HasPrefix(s, `%systemroot%\system32\`) ||
		strings.HasPrefix(s, `c:\windows\system32\`) ||
		strings.HasPrefix(s, `%windir%\system32\`)
}

func (c PersistenceIntegritySSHCollector) collectLSAPackages(_ context.Context, b *domain.Batch, host string, now time.Time) {
	const lsaKey = `SYSTEM\CurrentControlSet\Control\Lsa`
	allow := map[string]struct{}{
		"msv1_0": {}, "kerberos": {}, "schannel": {}, "wdigest": {}, "tspkg": {},
		"pku2u": {}, "cloudap": {}, "negoexts": {}, "rassfm": {}, "scecli": {},
		"livessp": {}, `""`: {}, "0": {},
	}
	valNames := []string{"Authentication Packages", "Security Packages", "Notification Packages"}
	readable := false
	unauthorized := 0
	var lastErr error
	for _, name := range valNames {
		items, _, err := readRegMultiString(c.Provider, winplat.HKLM, lsaKey, name)
		if err != nil {
			if lastErr == nil {
				lastErr = err
			}
			continue
		}
		readable = true
		for _, item := range items {
			norm := strings.ToLower(strings.TrimSpace(item))
			norm = strings.TrimSuffix(norm, ".dll")
			if norm == "" {
				continue
			}
			if _, ok := allow[norm]; !ok {
				unauthorized++
			}
		}
	}
	src := regSource(winplat.HKLM, lsaKey, "")
	if !readable {
		recordObs(b, obsUnknown(host, "win.pers.lsa_unauthorized_packages_count", src, c.ID(), "LSA package lists unreadable", lastErr, now))
		return
	}
	recordObs(b, obsInt(host, "win.pers.lsa_unauthorized_packages_count", unauthorized, src, c.ID(), now))
}

func (c PersistenceIntegritySSHCollector) collectWMISubscriptions(b *domain.Batch, host string, now time.Time) {
	// Active WMI permanent event subscriptions (__EventFilter /
	// CommandLineEventConsumer / ActiveScriptEventConsumer) reside inside the
	// binary CIM repository (System32\wbem\Repository\OBJECTS.DATA).
	// Read-only registry inspection can detect explicit suspicious consumer
	// overrides if present, but absence in registry does NOT prove absence of
	// CIM-stored permanent subscriptions. Emit FAIL only when explicit
	// suspicious indicators are observed; otherwise emit honest Unknown.
	const essSubKey = `SOFTWARE\Microsoft\WBEM\ESS\Subscriptions`
	src := regSource(winplat.HKLM, essSubKey, "")
	if subs, err := c.Provider.EnumSubkeys(winplat.HKLM, essSubKey); err == nil && len(subs) > 0 {
		recordObs(b, obsInt(host, "win.pers.wmi_suspicious_subscriptions_count", len(subs), src, c.ID(), now))
		return
	}
	if ext, ok := c.Provider.(winplat.ExtendedNativeProvider); ok {
		if sum, err := ext.QueryWMISubscriptions(); err == nil {
			if sum.BindingCount > 0 {
				o := obsInt(host, "win.pers.wmi_suspicious_subscriptions_count", sum.BindingCount, `WMI/root\subscription`, c.ID(), now)
				if sum.Truncated {
					o.Completeness = "partial"
					o.Limitations = append(o.Limitations, "WMI subscription enumeration truncated at cap; actual count may exceed observed value")
				}
				recordObs(b, o)
				return
			}
			if sum.Truncated {
				o := obsUnknown(host, "win.pers.wmi_suspicious_subscriptions_count", `WMI/root\subscription`, c.ID(),
					"WMI subscription enumeration truncated before completion; cannot assert zero bindings", nil, now)
				o.ReasonCode = domain.ReasonPartialEvidence
				recordObs(b, o)
				return
			}
			recordObs(b, obsInt(host, "win.pers.wmi_suspicious_subscriptions_count", 0, `WMI/root\subscription`, c.ID(), now))
			return
		} else {
			recordObs(b, obsUnknown(host, "win.pers.wmi_suspicious_subscriptions_count", `WMI/root\subscription`, c.ID(),
				"Permanent WMI event subscription enumeration unavailable", err, now))
			return
		}
	}
	recordObs(b, obsUnknown(host, "win.pers.wmi_suspicious_subscriptions_count", `System32\wbem\Repository\OBJECTS.DATA`, c.ID(),
		"Permanent WMI event subscription enumeration requires read-only IWbemServices COM query (root\\subscription); not fabricated as zero", nil, now))
}

func (c PersistenceIntegritySSHCollector) collectCOMOverrides(ctx context.Context, b *domain.Batch, host, sysRoot string, now time.Time) {
	const clsidKey = `Software\Classes\CLSID`
	src := regSource(winplat.HKCU, clsidKey, "")
	subs, err := c.Provider.EnumSubkeys(winplat.HKCU, clsidKey)
	if err != nil {
		// Distinguish "HKCU\Software\Classes exists, CLSID subkey absent" (0 overrides)
		// from "HKCU unreadable / unconfigured" (Unknown).
		if _, cerr := c.Provider.EnumSubkeys(winplat.HKCU, `Software\Classes`); cerr == nil {
			recordObs(b, obsInt(host, "win.pers.com_hijack_overrides_count", 0, src, c.ID(), now))
			return
		}
		recordObs(b, obsUnknown(host, "win.pers.com_hijack_overrides_count", src, c.ID(), "HKCU COM CLSID key unreadable", err, now))
		return
	}
	limit := len(subs)
	if limit > MaxCOMKeys {
		limit = MaxCOMKeys
	}
	hijacks := 0
	var denied refusals
	for _, clsid := range subs[:limit] {
		if cancelled(ctx) {
			break
		}
		for _, srvType := range []string{"InprocServer32", "LocalServer32"} {
			val, _, verr := readRegString(c.Provider, [][3]string{{winplat.HKCU, clsidKey + `\` + clsid + `\` + srvType, ""}})
			denied.note(verr)
			if verr != nil || strings.TrimSpace(val) == "" {
				continue
			}
			exe := expandWindowsEnv(winplat.ExtractServiceBinaryPath(val), sysRoot)
			if isSuspiciousCommandLine(val) || (exe != "" && !isStandardWindowsBinaryDir(exe)) {
				hijacks++
				break
			}
		}
	}
	recordObs(b, denied.count(host, "win.pers.com_hijack_overrides_count", hijacks, src, c.ID(), now))
}

func (c PersistenceIntegritySSHCollector) collectPrintAndNetsh(ctx context.Context, b *domain.Batch, host string, now time.Time) {
	const printKey = `SYSTEM\CurrentControlSet\Control\Print\Monitors`
	const netshKey = `SOFTWARE\Microsoft\NetSh`
	stdMonitors := map[string]struct{}{
		"local port": {}, "standard tcp/ip port": {}, "usb monitor": {}, "wsd port": {},
		"microsoft shared fax monitor": {}, "appmon": {}, "lpr port": {}, "pdf port": {},
	}
	stdNetsh := map[string]struct{}{
		"ifmon.dll": {}, "rasmontr.dll": {}, "authfwcfg.dll": {}, "dhcpcmonitor.dll": {},
		"dot3cfg.dll": {}, "fwcfg.dll": {}, "hnetmon.dll": {}, "napmontr.dll": {},
		"netiohlp.dll": {}, "netprofm.dll": {}, "nettrace.dll": {}, "nshhttp.dll": {},
		"nshipsec.dll": {}, "nshwfp.dll": {}, "p2pnetsh.dll": {}, "peerdistsh.dll": {},
		"rpcnsh.dll": {}, "whhelper.dll": {}, "wlancfg.dll": {}, "wshelper.dll": {},
		"wwancfg.dll": {}, "wcncsvc.dll": {}, "bridge.dll": {}, "dhcpmon.dll": {},
	}
	readable := false
	unauthorized := 0
	var lastErr error
	if mons, err := c.Provider.EnumSubkeys(winplat.HKLM, printKey); err == nil {
		readable = true
		for _, m := range mons {
			if cancelled(ctx) {
				break
			}
			if _, ok := stdMonitors[strings.ToLower(strings.TrimSpace(m))]; !ok {
				unauthorized++
			}
		}
	} else {
		lastErr = err
	}
	if helpers, err := c.Provider.EnumValues(winplat.HKLM, netshKey); err == nil {
		readable = true
		for _, h := range helpers {
			if cancelled(ctx) {
				break
			}
			dll := strings.ToLower(strings.TrimSpace(h.StringVal))
			if dll == "" {
				continue
			}
			if _, ok := stdNetsh[dll]; !ok {
				unauthorized++
			}
		}
	} else if lastErr == nil {
		lastErr = err
	}
	src := regSource(winplat.HKLM, printKey, "") + "; " + regSource(winplat.HKLM, netshKey, "")
	if !readable {
		recordObs(b, obsUnknown(host, "win.pers.unauthorized_print_netsh_dlls_count", src, c.ID(), "Print Monitors and NetSh keys unreadable", lastErr, now))
		return
	}
	recordObs(b, obsInt(host, "win.pers.unauthorized_print_netsh_dlls_count", unauthorized, src, c.ID(), now))
}

func (c PersistenceIntegritySSHCollector) collectHostsFile(b *domain.Batch, host, sysRoot string, now time.Time) {
	hostsPath := sysRoot + `\System32\drivers\etc\hosts`
	raw, err := c.Provider.ReadFileBounded(hostsPath, MaxConfigFileBytes)
	if err != nil {
		recordObs(b, obsUnknown(host, "win.int.hosts_unexpected_entries_count", hostsPath, c.ID(), "hosts file unreadable", err, now))
		return
	}
	unexpected := 0
	for _, line := range strings.Split(string(raw), "\n") {
		if idx := strings.IndexByte(line, '#'); idx >= 0 {
			line = line[:idx]
		}
		fields := strings.Fields(line)
		if len(fields) < 2 {
			continue
		}
		ip := strings.TrimSpace(fields[0])
		for _, name := range fields[1:] {
			n := strings.ToLower(strings.TrimSpace(name))
			if isLoopbackAddr(ip) && (n == "localhost" || n == "localhost.localdomain") {
				continue
			}
			if ip == "255.255.255.255" && n == "broadcasthost" {
				continue
			}
			unexpected++
		}
	}
	recordObs(b, obsInt(host, "win.int.hosts_unexpected_entries_count", unexpected, hostsPath, c.ID(), now))
}

func (c PersistenceIntegritySSHCollector) collectProxySettings(b *domain.Batch, host string, now time.Time) {
	const inetKey = `Software\Microsoft\Windows\CurrentVersion\Internet Settings`
	const hklmInetKey = `SOFTWARE\Microsoft\Windows\CurrentVersion\Internet Settings`
	readable := false
	suspicious := 0
	var lastErr error

	for _, rootKey := range [][2]string{{winplat.HKCU, inetKey}, {winplat.HKLM, hklmInetKey}} {
		if pe, _, err := readRegDWORD(c.Provider, [][3]string{{rootKey[0], rootKey[1], "ProxyEnable"}}); err == nil {
			readable = true
			if pe == 1 {
				ps, _, perr := readRegString(c.Provider, [][3]string{{rootKey[0], rootKey[1], "ProxyServer"}})
				if perr != nil || strings.TrimSpace(ps) == "" || strings.Contains(strings.ToLower(ps), "127.0.0.1") || strings.Contains(strings.ToLower(ps), "localhost") {
					suspicious++
				}
			}
		} else if lastErr == nil {
			lastErr = err
		}
		if pac, _, err := readRegString(c.Provider, [][3]string{{rootKey[0], rootKey[1], "AutoConfigURL"}}); err == nil {
			readable = true
			p := strings.ToLower(strings.TrimSpace(pac))
			if p != "" && !strings.HasPrefix(p, "https://") {
				suspicious++
			}
		}
	}
	src := regSource(winplat.HKCU, inetKey, "")
	if !readable {
		recordObs(b, obsUnknown(host, "win.int.suspicious_proxy_count", src, c.ID(), "WinINET proxy settings unreadable", lastErr, now))
		return
	}
	recordObs(b, obsInt(host, "win.int.suspicious_proxy_count", suspicious, src, c.ID(), now))
}

func (c PersistenceIntegritySSHCollector) collectKnownAndAppCertDLLs(b *domain.Batch, host string, now time.Time) {
	const appCertKey = `SYSTEM\CurrentControlSet\Control\Session Manager\AppCertDlls`
	const knownKey = `SYSTEM\CurrentControlSet\Control\Session Manager\KnownDLLs`
	readable := false
	tampered := 0
	var lastErr error

	if vals, err := c.Provider.EnumValues(winplat.HKLM, appCertKey); err == nil {
		readable = true
		for _, v := range vals {
			hasMulti := false
			for _, s := range v.MultiString {
				if strings.TrimSpace(s) != "" {
					hasMulti = true
					break
				}
			}
			if strings.TrimSpace(v.StringVal) != "" || len(v.Bytes) > 0 || hasMulti {
				tampered++
			}
		}
	}
	if vals, err := c.Provider.EnumValues(winplat.HKLM, knownKey); err == nil {
		readable = true
		for _, v := range vals {
			if strings.EqualFold(v.Name, "DllDirectory") || strings.EqualFold(v.Name, "DllDirectory32") {
				continue
			}
			s := strings.TrimSpace(v.StringVal)
			if s == "" {
				continue
			}
			if strings.Contains(s, `\`) || strings.Contains(s, `/`) || !strings.HasSuffix(strings.ToLower(s), ".dll") {
				tampered++
			}
		}
	} else {
		lastErr = err
	}
	src := regSource(winplat.HKLM, knownKey, "")
	if !readable {
		recordObs(b, obsUnknown(host, "win.int.known_appcert_dlls_tampered_count", src, c.ID(), "KnownDLLs/AppCertDlls registry keys unreadable", lastErr, now))
		return
	}
	recordObs(b, obsInt(host, "win.int.known_appcert_dlls_tampered_count", tampered, src, c.ID(), now))
}

// isWinRMHTTPListenerSubkey reports whether a WSMAN listener subkey name
// specifies an unencrypted HTTP transport token.
func isWinRMHTTPListenerSubkey(sub string) bool {
	for _, tok := range strings.Split(sub, ",") {
		k, v, ok := strings.Cut(tok, "=")
		if ok && strings.EqualFold(strings.TrimSpace(k), "transport") && strings.EqualFold(strings.TrimSpace(v), "http") {
			return true
		}
	}
	return false
}

func (c PersistenceIntegritySSHCollector) collectHonestNativeIntegrityGaps(b *domain.Batch, host, sysRoot string, now time.Time) {
	ext, hasExt := c.Provider.(winplat.ExtendedNativeProvider)
	if !hasExt {
		recordObs(b, obsUnknown(host, "win.int.unsigned_system32_binaries_count", `WinVerifyTrust/System32`, c.ID(),
			"Authenticode and Windows catalog signature verification requires native WinVerifyTrust API binding", nil, now))
		recordObs(b, obsUnknown(host, "win.int.security_log_cleared_count", `EvtQuery/Security:1102,System:104`, c.ID(),
			"Event ID 1102/104 log-clear history inspection requires native EvtQuery API binding", nil, now))
		recordObs(b, obsUnknown(host, "win.int.orphaned_privileged_sids_count", `NetLocalGroupGetMembers/LookupAccountSid`, c.ID(),
			"Privileged local group SID resolution requires native NetLocalGroupGetMembers/LookupAccountSid API binding", nil, now))
		return
	}

	// 1. Offline WinVerifyTrust check on System32 core binaries using discovered SystemRoot.
	baseDir := sysRoot
	if baseDir == "" {
		baseDir = `C:\Windows`
	}
	sys32Candidates := []string{
		baseDir + `\System32\cmd.exe`,
		baseDir + `\System32\svchost.exe`,
		baseDir + `\System32\lsass.exe`,
		baseDir + `\System32\services.exe`,
		baseDir + `\System32\winlogon.exe`,
	}
	vc := domain.VerificationCoverage{
		TotalApplicable: len(sys32Candidates),
		Discovered:      len(sys32Candidates),
	}
	var sigErr error
	// Each checked binary is recorded so that a confirmed failure can be told
	// apart from a binary that could not be checked.
	var items []string
	item := func(bin, outcome string) {
		name := bin[strings.LastIndex(bin, `\`)+1:]
		key := "win.int.unsigned_system32_binaries_count.item." + name
		var o domain.Observation
		if outcome == "" {
			o = obsUnknown(host, key, bin, c.ID(), "The signature could not be verified.", nil, now)
		} else {
			o = obsObserved(host, key, outcome, bin, c.ID(), now)
		}
		items = append(items, o.ID)
		recordObs(b, o)
	}
	for _, bin := range sys32Candidates {
		st, err := ext.VerifyFileSignature(bin)
		if err != nil {
			item(bin, "")
			vc.Unavailable++
			if sigErr == nil {
				sigErr = err
			}
			continue
		}
		unsigned, incomplete := classifySignatureEvidence(st)
		if incomplete {
			item(bin, "")
			vc.Unavailable++
			if sigErr == nil {
				sigErr = errIncompleteSignature
			}
			continue
		}
		vc.Verified++
		if unsigned {
			item(bin, "unsigned")
			vc.Failed++
		} else {
			item(bin, "signed")
		}
	}
	vc.ComputeComplete()
	lim := vc.LimitationString("System32 core binaries")
	if vc.Failed > 0 {
		o := obsInt(host, "win.int.unsigned_system32_binaries_count", vc.Failed, `WinVerifyTrust/System32`, c.ID(), now)
		if !vc.CoverageComplete {
			o.Completeness = "partial"
		}
		o.Limitations = append(o.Limitations, lim)
		recordObs(b, o)
	} else if vc.CoverageComplete {
		o := obsInt(host, "win.int.unsigned_system32_binaries_count", 0, `WinVerifyTrust/System32`, c.ID(), now)
		o.Completeness = "complete"
		o.Limitations = append(o.Limitations, lim)
		recordObs(b, o)
	} else {
		o := obsUnknown(host, "win.int.unsigned_system32_binaries_count", `WinVerifyTrust/System32`, c.ID(),
			"Incomplete signature verification cannot establish trust: "+lim, sigErr, now)
		if vc.Verified > 0 {
			o.ReasonCode = domain.ReasonPartialEvidence
			o.Completeness = "partial"
		}
		o.Limitations = append(o.Limitations, lim)
		recordObs(b, o)
	}

	// 2. Bounded count-only EvtQuery for Security 1102 / System 104 log clears.
	if secCleared, sysCleared, err := ext.CountLogClearEvents(1000); err == nil {
		recordObs(b, obsInt(host, "win.int.security_log_cleared_count", secCleared+sysCleared, `EvtQuery/Security:1102,System:104`, c.ID(), now))
	} else {
		recordObs(b, obsUnknown(host, "win.int.security_log_cleared_count", `EvtQuery/Security:1102,System:104`, c.ID(),
			"Event ID 1102/104 log-clear history inspection unavailable", err, now))
	}

	// 3. Privileged local group SID resolution via NetLocalGroupGetMembers + LookupAccountSid.
	if members, err := ext.ListLocalGroupMembers("Administrators"); err == nil {
		orphaned := 0
		for _, m := range members {
			if !m.Resolved {
				orphaned++
			}
		}
		recordObs(b, obsInt(host, "win.int.orphaned_privileged_sids_count", orphaned, `NetLocalGroupGetMembers/LookupAccountSid`, c.ID(), now))
	} else {
		recordObs(b, obsUnknown(host, "win.int.orphaned_privileged_sids_count", `NetLocalGroupGetMembers/LookupAccountSid`, c.ID(),
			"Privileged local group SID resolution unavailable", err, now))
	}
}

func (c PersistenceIntegritySSHCollector) collectWinRMAndOpenSSH(ctx context.Context, b *domain.Batch, host string, now time.Time) {
	svcs, svcErr := c.Provider.ListServices()
	var winrmSvc, sshdSvc *winplat.ServiceInfo
	if svcErr == nil {
		for i := range svcs {
			name := strings.ToLower(strings.TrimSpace(svcs[i].Name))
			switch name {
			case "winrm":
				winrmSvc = &svcs[i]
			case "sshd":
				sshdSvc = &svcs[i]
			}
		}
	}

	// 1. WinRM HTTP listener disabled check.
	const winrmPol = `SOFTWARE\Policies\Microsoft\Windows\WinRM\Service`
	const winrmListeners = `SOFTWARE\Microsoft\Windows\CurrentVersion\WSMAN\Listener`
	if winrmSvc != nil && winrmSvc.StartType == winplat.ServiceDisabled && winrmSvc.CurrentState != 4 {
		recordObs(b, obsBool(host, "win.rem.winrm_http_disabled", true, `SCM\WinRM`, c.ID(), now))
	} else {
		unenc, srcUnenc, uerr := readRegDWORD(c.Provider, [][3]string{{winplat.HKLM, winrmPol, "AllowUnencrypted"}})
		subs, lerr := c.Provider.EnumSubkeys(winplat.HKLM, winrmListeners)
		httpListener := false
		if lerr == nil {
			for _, sub := range subs {
				if cancelled(ctx) {
					break
				}
				if isWinRMHTTPListenerSubkey(sub) {
					httpListener = true
					break
				}
			}
		}
		switch {
		case httpListener:
			recordObs(b, obsBool(host, "win.rem.winrm_http_disabled", false, regSource(winplat.HKLM, winrmListeners, ""), c.ID(), now))
		case uerr == nil && unenc != 0:
			recordObs(b, obsBool(host, "win.rem.winrm_http_disabled", false, srcUnenc, c.ID(), now))
		case lerr == nil && uerr == nil && unenc == 0:
			recordObs(b, obsBool(host, "win.rem.winrm_http_disabled", true, srcUnenc, c.ID(), now))
		default:
			recordObs(b, obsUnknown(host, "win.rem.winrm_http_disabled", regSource(winplat.HKLM, winrmListeners, ""), c.ID(), "WinRM HTTP listener and policy state unavailable", uerr, now))
		}
	}

	// 2. OpenSSH Server presence and configuration.
	const sshDir = `C:\ProgramData\ssh`
	const sshdConfig = `C:\ProgramData\ssh\sshd_config`
	const sshAdminKeys = `C:\ProgramData\ssh\administrators_authorized_keys`

	_, cfgStatErr := c.Provider.StatFile(sshdConfig)
	present := sshdSvc != nil || cfgStatErr == nil
	if !present {
		if svcErr == nil {
			recordObs(b, obsBool(host, "win.rem.openssh_present", false, `SCM\sshd`, c.ID(), now))
			for _, k := range []string{
				"win.rem.openssh_pubkey_auth",
				"win.rem.openssh_password_auth_disabled",
				"win.rem.openssh_admin_acl_hardened",
				"win.rem.openssh_strong_crypto",
				"win.wkl.openssh.config_acls_hardened",
			} {
				recordObs(b, obsNA(host, k, "openssh_absent", `SCM\sshd`, c.ID(), now))
			}
			return
		}
		recordObs(b, obsUnknown(host, "win.rem.openssh_present", `SCM\sshd`, c.ID(), "OpenSSH service inventory unavailable", svcErr, now))
		for _, k := range []string{
			"win.rem.openssh_pubkey_auth",
			"win.rem.openssh_password_auth_disabled",
			"win.rem.openssh_admin_acl_hardened",
			"win.rem.openssh_strong_crypto",
			"win.wkl.openssh.config_acls_hardened",
		} {
			recordObs(b, obsUnknown(host, k, sshdConfig, c.ID(), "OpenSSH presence unknown", svcErr, now))
		}
		return
	}

	recordObs(b, obsBool(host, "win.rem.openssh_present", true, `SCM\sshd`, c.ID(), now))
	rawCfg, rerr := c.Provider.ReadFileBounded(sshdConfig, MaxConfigFileBytes)
	if rerr != nil {
		recordObs(b, obsUnknown(host, "win.rem.openssh_pubkey_auth", sshdConfig, c.ID(), "sshd_config unreadable", rerr, now))
		recordObs(b, obsUnknown(host, "win.rem.openssh_password_auth_disabled", sshdConfig, c.ID(), "sshd_config unreadable", rerr, now))
		recordObs(b, obsUnknown(host, "win.rem.openssh_strong_crypto", sshdConfig, c.ID(), "sshd_config unreadable", rerr, now))
	} else {
		dirs := parseSSHDDirectives(string(rawCfg))
		// OpenSSH defaults PubkeyAuthentication to yes unless explicitly set to no.
		pubVal := strings.ToLower(dirs["pubkeyauthentication"])
		recordObs(b, obsBool(host, "win.rem.openssh_pubkey_auth", pubVal != "no", sshdConfig, c.ID(), now))

		pwVal := strings.ToLower(dirs["passwordauthentication"])
		recordObs(b, obsBool(host, "win.rem.openssh_password_auth_disabled", pwVal == "no", sshdConfig, c.ID(), now))

		recordObs(b, obsBool(host, "win.rem.openssh_strong_crypto", sshCryptoStrong(dirs), sshdConfig, c.ID(), now))
	}

	if direct, anc, ok := evalPathNonAdminModify(c.Provider, sshAdminKeys, false); ok {
		recordObs(b, obsBool(host, "win.rem.openssh_admin_acl_hardened", !direct && !anc, sshAdminKeys, c.ID(), now))
	} else {
		recordObs(b, obsUnknown(host, "win.rem.openssh_admin_acl_hardened", sshAdminKeys, c.ID(), "administrators_authorized_keys ACL unreadable", nil, now))
	}

	cfgDirect, cfgAnc, cfgOK := evalPathNonAdminModify(c.Provider, sshdConfig, false)
	dirDirect, dirAnc, dirOK := evalPathNonAdminModify(c.Provider, sshDir, true)
	if cfgOK && dirOK {
		recordObs(b, obsBool(host, "win.wkl.openssh.config_acls_hardened", !cfgDirect && !cfgAnc && !dirDirect && !dirAnc, sshdConfig, c.ID(), now))
	} else if cfgOK {
		recordObs(b, obsBool(host, "win.wkl.openssh.config_acls_hardened", !cfgDirect && !cfgAnc, sshdConfig, c.ID(), now))
	} else {
		recordObs(b, obsUnknown(host, "win.wkl.openssh.config_acls_hardened", sshdConfig, c.ID(), "OpenSSH config ACL unreadable", nil, now))
	}
}

func stripUnquotedHash(line string) string {
	inQuote := byte(0)
	for i := 0; i < len(line); i++ {
		c := line[i]
		if inQuote != 0 {
			if c == '\\' && inQuote == '"' && i+1 < len(line) {
				i++
				continue
			}
			if c == inQuote {
				inQuote = 0
			}
			continue
		}
		if c == '"' || c == '\'' {
			inQuote = c
			continue
		}
		if c == '#' {
			return line[:i]
		}
	}
	return line
}

func parseSSHDDirectives(content string) map[string]string {
	out := map[string]string{}
	inMatch := false
	for _, raw := range strings.Split(content, "\n") {
		line := strings.TrimSpace(stripUnquotedHash(raw))
		if line == "" {
			continue
		}
		sep := strings.IndexAny(line, " \t=")
		if sep <= 0 {
			continue
		}
		k := strings.ToLower(strings.TrimSpace(line[:sep]))
		val := strings.TrimSpace(line[sep:])
		if strings.HasPrefix(val, "=") {
			val = strings.TrimSpace(val[1:])
		}
		if k == "" || val == "" {
			continue
		}
		if k == "match" {
			inMatch = true
			continue
		}
		if inMatch {
			continue
		}
		if _, exists := out[k]; !exists {
			out[k] = strings.Join(strings.Fields(val), " ")
		}
	}
	return out
}

func sshCryptoStrong(dirs map[string]string) bool {
	weakTokens := []string{
		"arcfour", "3des-cbc", "aes128-cbc", "aes192-cbc", "aes256-cbc",
		"blowfish-cbc", "cast128-cbc", "hmac-md5", "hmac-sha1",
		"diffie-hellman-group1-sha1", "diffie-hellman-group14-sha1",
		"diffie-hellman-group-exchange-sha1",
	}
	for _, k := range []string{"ciphers", "macs", "kexalgorithms"} {
		val := strings.ToLower(strings.TrimSpace(dirs[k]))
		if val == "" || strings.HasPrefix(val, "-") {
			continue
		}
		for _, alg := range strings.Split(val, ",") {
			a := strings.TrimLeft(strings.TrimSpace(alg), "+^")
			for _, w := range weakTokens {
				if strings.Contains(a, w) {
					return false
				}
			}
		}
	}
	return true
}
