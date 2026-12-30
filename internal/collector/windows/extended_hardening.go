package windows

import (
	"context"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/jasonachkar/lasa/internal/collector"
	"github.com/jasonachkar/lasa/internal/domain"
	winplat "github.com/jasonachkar/lasa/internal/platform/windows"
)

// ExtendedHardeningCollector collects 128 additional read-only Windows security
// controls across Defender ASR/scanning, UAC/logon/Netlogon/Kerberos/NTLM,
// TCP/IP/Firewall per-profile logging, RDP/WinRM/SMB/PrintNightmare,
// AppLocker/SEHOP/RPC, BitLocker encryption standards, Schannel ciphers,
// EventLog/PowerShell/Sysmon auditing, and Windows Update/privacy policies.
//
// Strictly read-only, zero-subprocess, and zero-false-PASS.
type ExtendedHardeningCollector struct {
	Provider winplat.SystemProvider
	HostID   string
	Now      func() time.Time
}

func (c ExtendedHardeningCollector) Descriptor() collector.Descriptor {
	return collector.Descriptor{
		ID:       "win-extended-hardening",
		Version:  "1",
		Features: []string{"win-defender", "win-accounts", "win-auth", "win-firewall", "win-remote", "win-smb", "win-exec", "win-storage", "win-crypto", "win-audit", "win-policy"},
	}
}

func (c ExtendedHardeningCollector) now() time.Time {
	if c.Now != nil {
		return c.Now().UTC()
	}
	return time.Now().UTC()
}

func (c ExtendedHardeningCollector) Collect(ctx context.Context) (b domain.Batch) {
	const cid = "win-extended-hardening"
	b = collector.Begin(cid, "Windows extended Defender ASR, UAC, Netlogon, TCP/IP, Firewall logging, RDP, PrintNightmare, BitLocker, Schannel, and policy hardening")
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
	p := c.Provider

	emitBoolDWORD := func(obsKey string, cands [][3]string, check func(uint32) bool, defaultFailIfParent bool, parentKey string) {
		if v, src, err := readRegDWORD(p, cands); err == nil {
			recordObs(&b, obsBool(hostID, obsKey, check(v), src, cid, at))
			return
		} else if defaultFailIfParent && parentKeyReadable(p, winplat.HKLM, parentKey) && isNotExistError(err) {
			recordObs(&b, obsBool(hostID, obsKey, false, src, cid, at))
			return
		} else {
			recordObs(&b, obsUnknown(hostID, obsKey, src, cid, obsKey+" not observed", err, at))
		}
	}
	emitIntDWORD := func(obsKey string, cands [][3]string) {
		if v, src, err := readRegDWORD(p, cands); err == nil {
			recordObs(&b, obsObserved(hostID, obsKey, strconv.FormatUint(uint64(v), 10), src, cid, at))
		} else {
			recordObs(&b, obsUnknown(hostID, obsKey, src, cid, obsKey+" not observed", err, at))
		}
	}
	emitNonEmptyStr := func(obsKey string, cands [][3]string) {
		if s, src, err := readRegString(p, cands); err == nil {
			recordObs(&b, obsBool(hostID, obsKey, strings.TrimSpace(s) != "", src, cid, at))
		} else {
			recordObs(&b, obsUnknown(hostID, obsKey, src, cid, obsKey+" not observed", err, at))
		}
	}

	// 1. Defender remaining 9 ASR rules + 9 scanning/cloud controls (18)
	const (
		defPolASR = `SOFTWARE\Policies\Microsoft\Windows Defender\Windows Defender Exploit Guard\ASR\Rules`
		defASR    = `SOFTWARE\Microsoft\Windows Defender\Windows Defender Exploit Guard\ASR\Rules`
		defPolSpy = `SOFTWARE\Policies\Microsoft\Windows Defender\Spynet`
		defSpy    = `SOFTWARE\Microsoft\Windows Defender\Spynet`
		defPolMp  = `SOFTWARE\Policies\Microsoft\Windows Defender\MpEngine`
		defMp     = `SOFTWARE\Microsoft\Windows Defender\MpEngine`
		defPolScn = `SOFTWARE\Policies\Microsoft\Windows Defender\Scan`
		defScn    = `SOFTWARE\Microsoft\Windows Defender\Scan`
		defPolRT  = `SOFTWARE\Policies\Microsoft\Windows Defender\Real-Time Protection`
		defRT     = `SOFTWARE\Microsoft\Windows Defender\Real-Time Protection`
		defRoot   = `SOFTWARE\Microsoft\Windows Defender`
	)
	defParentOK := parentKeyReadable(p, winplat.HKLM, defRoot) || parentKeyReadable(p, winplat.HKLM, defRT)
	extraASR := []struct{ obs, id string }{
		{"win.def.asr_adobe_child_process", "7674BA52-37EB-4A4F-A9A1-F0F9A1619A2C"},
		{"win.def.asr_office_exec_content", "3B576869-A4EC-4529-8536-B80A7769E899"},
		{"win.def.asr_office_code_injection", "75668C1F-73B5-4CF0-BB93-3ECF5CB7CC84"},
		{"win.def.asr_js_vbs_download_exec", "D3E037E1-3EB8-44C8-A917-57927947596D"},
		{"win.def.asr_office_comms_child", "26190899-1602-49E8-8B27-EB1D0A1CE869"},
		{"win.def.asr_wmi_persistence", "E6DB77E5-3DF2-4CF1-B95A-636979351E5B"},
		{"win.def.asr_usb_untrusted_exec", "B2B3F03D-6A65-4F7B-A9C7-1C7EF74A9BA4"},
		{"win.def.asr_prevalence_age_trust", "01443614-CD74-433A-B99E-2ECDC07BFC25"},
		{"win.def.asr_webshell_servers", "A8F5898E-1DC8-49A9-9878-85004B8A61E6"},
	}
	for _, r := range extraASR {
		if v, src, err := readRegDWORD(p, [][3]string{{winplat.HKLM, defPolASR, r.id}, {winplat.HKLM, defASR, r.id}}); err == nil {
			recordObs(&b, obsObserved(hostID, r.obs, asrActionString(v), src, cid, at))
		} else if defParentOK && isNotExistError(err) {
			recordObs(&b, obsObserved(hostID, r.obs, "disabled", src, cid, at))
		} else {
			recordObs(&b, obsUnknown(hostID, r.obs, src, cid, "ASR rule "+r.id+" not observed", err, at))
		}
	}
	emitIntDWORD("win.def.cloud_block_level", [][3]string{{winplat.HKLM, defPolMp, "MpCloudBlockLevel"}, {winplat.HKLM, defMp, "MpCloudBlockLevel"}})
	emitIntDWORD("win.def.cloud_extended_timeout", [][3]string{{winplat.HKLM, defPolMp, "MpBafsExtendedTimeout"}, {winplat.HKLM, defMp, "MpBafsExtendedTimeout"}})
	emitIntDWORD("win.def.submit_samples_consent", [][3]string{{winplat.HKLM, defPolSpy, "SubmitSamplesConsent"}, {winplat.HKLM, defSpy, "SubmitSamplesConsent"}})
	emitBoolDWORD("win.def.scan_removable_drives", [][3]string{{winplat.HKLM, defPolScn, "DisableRemovableDriveScanning"}, {winplat.HKLM, defScn, "DisableRemovableDriveScanning"}}, func(v uint32) bool { return v == 0 }, false, "")
	emitBoolDWORD("win.def.scan_email", [][3]string{{winplat.HKLM, defPolScn, "DisableEmailScanning"}, {winplat.HKLM, defScn, "DisableEmailScanning"}}, func(v uint32) bool { return v == 0 }, false, "")
	emitBoolDWORD("win.def.scan_archive_files", [][3]string{{winplat.HKLM, defPolScn, "DisableArchiveScanning"}, {winplat.HKLM, defScn, "DisableArchiveScanning"}}, func(v uint32) bool { return v == 0 }, false, "")
	emitBoolDWORD("win.def.scan_scripts", [][3]string{{winplat.HKLM, defPolRT, "DisableScriptScanning"}, {winplat.HKLM, defRT, "DisableScriptScanning"}}, func(v uint32) bool { return v == 0 }, false, "")
	emitBoolDWORD("win.def.scan_network_files", [][3]string{{winplat.HKLM, defPolScn, "DisableScanningNetworkFiles"}, {winplat.HKLM, defScn, "DisableScanningNetworkFiles"}}, func(v uint32) bool { return v == 0 }, false, "")
	emitBoolDWORD("win.def.on_access_protection", [][3]string{{winplat.HKLM, defPolRT, "DisableOnAccessProtection"}, {winplat.HKLM, defRT, "DisableOnAccessProtection"}}, func(v uint32) bool { return v == 0 }, false, "")

	// 2. UAC, Interactive Logon & Accounts (12)
	const (
		sysPol   = `SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System`
		winlogon = `SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon`
		lapsPol  = `SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\LAPS`
	)
	emitBoolDWORD("win.acct.uac_consent_prompt_user_deny", [][3]string{{winplat.HKLM, sysPol, "ConsentPromptBehaviorUser"}}, func(v uint32) bool { return v == 0 }, false, "")
	emitBoolDWORD("win.acct.uac_installer_detection", [][3]string{{winplat.HKLM, sysPol, "EnableInstallerDetection"}}, func(v uint32) bool { return v == 1 }, false, "")
	emitBoolDWORD("win.acct.uac_secure_uia_paths", [][3]string{{winplat.HKLM, sysPol, "EnableSecureUIAPaths"}}, func(v uint32) bool { return v == 1 }, false, "")
	emitBoolDWORD("win.acct.uac_virtualization", [][3]string{{winplat.HKLM, sysPol, "EnableVirtualization"}}, func(v uint32) bool { return v == 1 }, false, "")
	emitBoolDWORD("win.acct.uac_uia_desktop_toggle_off", [][3]string{{winplat.HKLM, sysPol, "EnableUIADesktopToggle"}}, func(v uint32) bool { return v == 0 }, false, "")
	emitNonEmptyStr("win.acct.legal_notice_caption_set", [][3]string{{winplat.HKLM, sysPol, "LegalNoticeCaption"}})
	emitNonEmptyStr("win.acct.legal_notice_text_set", [][3]string{{winplat.HKLM, sysPol, "LegalNoticeText"}})
	if s, src, err := readRegString(p, [][3]string{{winplat.HKLM, winlogon, "ScRemoveOption"}}); err == nil {
		recordObs(&b, obsBool(hostID, "win.acct.smartcard_removal_locks", s == "1" || s == "2" || s == "3", src, cid, at))
	} else {
		recordObs(&b, obsUnknown(hostID, "win.acct.smartcard_removal_locks", src, cid, "ScRemoveOption not observed", err, at))
	}
	emitIntDWORD("win.acct.inactivity_timeout_secs", [][3]string{{winplat.HKLM, sysPol, "InactivityTimeoutSecs"}})
	if s, src, err := readRegString(p, [][3]string{{winplat.HKLM, winlogon, "AutoAdminLogon"}}); err == nil {
		recordObs(&b, obsBool(hostID, "win.acct.autoadminlogon_disabled", strings.TrimSpace(s) != "1", src, cid, at))
	} else if parentKeyReadable(p, winplat.HKLM, winlogon) && isNotExistError(err) {
		recordObs(&b, obsUnknown(hostID, "win.acct.autoadminlogon_disabled", src, cid, "AutoAdminLogon not explicitly configured", err, at))
	} else {
		recordObs(&b, obsUnknown(hostID, "win.acct.autoadminlogon_disabled", src, cid, "AutoAdminLogon not observed", err, at))
	}
	emitBoolDWORD("win.acct.shutdown_without_logon_disabled", [][3]string{{winplat.HKLM, sysPol, "ShutdownWithoutLogon"}}, func(v uint32) bool { return v == 0 }, false, "")
	emitIntDWORD("win.acct.laps_password_length", [][3]string{{winplat.HKLM, lapsPol, "PasswordLength"}, {winplat.HKLM, `SOFTWARE\Policies\Microsoft Services\AdmPwd`, "PasswordLength"}})

	// 3. Kerberos, Netlogon, NTLM Audit & Credential Delegation (14)
	const (
		kerbPol  = `SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\Kerberos\Parameters`
		pku2uKey = `SYSTEM\CurrentControlSet\Control\Lsa\pku2u`
		netlogon = `SYSTEM\CurrentControlSet\Services\Netlogon\Parameters`
		lsaKey   = `SYSTEM\CurrentControlSet\Control\Lsa`
		msv10    = `SYSTEM\CurrentControlSet\Control\Lsa\MSV1_0`
		credDel  = `SOFTWARE\Policies\Microsoft\Windows\CredentialsDelegation`
	)
	emitBoolDWORD("win.auth.kerberos_armor_enabled", [][3]string{{winplat.HKLM, kerbPol, "EnableCbacAndArmor"}}, func(v uint32) bool { return v == 1 }, false, "")
	emitBoolDWORD("win.auth.pku2u_disabled", [][3]string{{winplat.HKLM, pku2uKey, "AllowOnlineID"}}, func(v uint32) bool { return v == 0 }, false, "")
	emitBoolDWORD("win.auth.netlogon_sign_or_seal", [][3]string{{winplat.HKLM, netlogon, "RequireSignOrSeal"}}, func(v uint32) bool { return v == 1 }, false, "")
	emitBoolDWORD("win.auth.netlogon_seal_channel", [][3]string{{winplat.HKLM, netlogon, "SealSecureChannel"}}, func(v uint32) bool { return v == 1 }, false, "")
	emitBoolDWORD("win.auth.netlogon_strong_session_key", [][3]string{{winplat.HKLM, netlogon, "RequireStrongKey"}}, func(v uint32) bool { return v == 1 }, false, "")
	emitBoolDWORD("win.auth.netlogon_machine_pwd_change_enabled", [][3]string{{winplat.HKLM, netlogon, "DisablePasswordChange"}}, func(v uint32) bool { return v == 0 }, false, "")
	emitIntDWORD("win.auth.netlogon_max_pwd_age_days", [][3]string{{winplat.HKLM, netlogon, "MaximumPasswordAge"}})
	emitBoolDWORD("win.auth.null_session_fallback_disabled", [][3]string{{winplat.HKLM, msv10, "AllowNullSessionFallback"}}, func(v uint32) bool { return v == 0 }, false, "")
	// The loopback check is on unless DisableLoopbackCheck turns it off.
	if _, _, err := readRegDWORD(p, [][3]string{{winplat.HKLM, lsaKey, "DisableLoopbackCheck"}}); isNotExistError(err) && parentKeyReadable(p, winplat.HKLM, lsaKey) {
		recordObs(&b, obsBool(hostID, "win.auth.loopback_check_enabled", true, `HKLM\`+lsaKey, cid, at))
	} else {
		emitBoolDWORD("win.auth.loopback_check_enabled", [][3]string{{winplat.HKLM, lsaKey, "DisableLoopbackCheck"}}, func(v uint32) bool { return v == 0 }, false, "")
	}
	emitIntDWORD("win.auth.ntlm_audit_incoming", [][3]string{{winplat.HKLM, msv10, "AuditReceivingNTLMTraffic"}})
	emitIntDWORD("win.auth.ntlm_audit_domain", [][3]string{{winplat.HKLM, netlogon, "AuditNTLMInDomain"}})
	emitBoolDWORD("win.auth.cred_delegation_default_disabled", [][3]string{{winplat.HKLM, credDel, "AllowDefaultCredentials"}}, func(v uint32) bool { return v == 0 }, false, "")
	emitBoolDWORD("win.auth.cred_delegation_ntlm_disabled", [][3]string{{winplat.HKLM, credDel, "AllowDefaultCredentialsWhenNTLMOnly"}}, func(v uint32) bool { return v == 0 }, false, "")
	emitBoolDWORD("win.auth.local_account_token_filter_disabled", [][3]string{{winplat.HKLM, sysPol, "LocalAccountTokenFilterPolicy"}}, func(v uint32) bool { return v == 0 }, false, "")

	// 4. TCP/IP Stack, IPv6, Firewall Granular Profile Logging & WPAD (18)
	const (
		tcpip    = `SYSTEM\CurrentControlSet\Services\Tcpip\Parameters`
		tcpip6   = `SYSTEM\CurrentControlSet\Services\Tcpip6\Parameters`
		fwDom    = `SOFTWARE\Policies\Microsoft\WindowsFirewall\DomainProfile`
		fwPriv   = `SOFTWARE\Policies\Microsoft\WindowsFirewall\PrivateProfile`
		fwPub    = `SOFTWARE\Policies\Microsoft\WindowsFirewall\PublicProfile`
		fwDomStd = `SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\DomainProfile`
		fwPrvStd = `SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\StandardProfile`
		fwPubStd = `SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\PublicProfile`
	)
	emitBoolDWORD("win.fw.ipv4_source_routing_disabled", [][3]string{{winplat.HKLM, tcpip, "DisableIPSourceRouting"}}, func(v uint32) bool { return v == 2 }, false, "")
	emitBoolDWORD("win.fw.icmp_redirect_disabled", [][3]string{{winplat.HKLM, tcpip, "EnableICMPRedirect"}}, func(v uint32) bool { return v == 0 }, false, "")
	emitBoolDWORD("win.fw.irdp_disabled", [][3]string{{winplat.HKLM, tcpip, "PerformRouterDiscovery"}}, func(v uint32) bool { return v == 0 }, false, "")
	emitIntDWORD("win.fw.tcp_keepalive_ms", [][3]string{{winplat.HKLM, tcpip, "KeepAliveTime"}})
	emitBoolDWORD("win.fw.no_name_release_on_demand", [][3]string{{winplat.HKLM, tcpip, "NoNameReleaseOnDemand"}}, func(v uint32) bool { return v == 1 }, false, "")
	emitIntDWORD("win.fw.tcp_max_data_retransmissions", [][3]string{{winplat.HKLM, tcpip, "TcpMaxDataRetransmissions"}})
	emitBoolDWORD("win.fw.syn_attack_protect", [][3]string{{winplat.HKLM, tcpip, "SynAttackProtect"}}, func(v uint32) bool { return v >= 1 }, false, "")
	emitBoolDWORD("win.fw.dead_gw_detect_disabled", [][3]string{{winplat.HKLM, tcpip, "EnableDeadGWDetect"}}, func(v uint32) bool { return v == 0 }, false, "")
	emitBoolDWORD("win.fw.ip_forwarding_disabled", [][3]string{{winplat.HKLM, tcpip, "IPEnableRouter"}}, func(v uint32) bool { return v == 0 }, false, "")
	emitBoolDWORD("win.fw.ipv6_source_routing_disabled", [][3]string{{winplat.HKLM, tcpip6, "DisableIPSourceRouting"}}, func(v uint32) bool { return v == 2 }, false, "")
	emitBoolDWORD("win.fw.domain_unicast_multicast_disabled", [][3]string{{winplat.HKLM, fwDom, "DisableUnicastResponsesToMulticastBroadcast"}, {winplat.HKLM, fwDomStd, "DisableUnicastResponsesToMulticastBroadcast"}}, func(v uint32) bool { return v == 1 }, false, "")
	emitBoolDWORD("win.fw.private_unicast_multicast_disabled", [][3]string{{winplat.HKLM, fwPriv, "DisableUnicastResponsesToMulticastBroadcast"}, {winplat.HKLM, fwPrvStd, "DisableUnicastResponsesToMulticastBroadcast"}}, func(v uint32) bool { return v == 1 }, false, "")
	emitBoolDWORD("win.fw.public_unicast_multicast_disabled", [][3]string{{winplat.HKLM, fwPub, "DisableUnicastResponsesToMulticastBroadcast"}, {winplat.HKLM, fwPubStd, "DisableUnicastResponsesToMulticastBroadcast"}}, func(v uint32) bool { return v == 1 }, false, "")
	emitBoolDWORD("win.fw.domain_log_dropped", [][3]string{{winplat.HKLM, fwDom + `\Logging`, "LogDroppedPackets"}, {winplat.HKLM, fwDomStd + `\Logging`, "LogDroppedPackets"}}, func(v uint32) bool { return v == 1 }, false, "")
	emitBoolDWORD("win.fw.private_log_dropped", [][3]string{{winplat.HKLM, fwPriv + `\Logging`, "LogDroppedPackets"}, {winplat.HKLM, fwPrvStd + `\Logging`, "LogDroppedPackets"}}, func(v uint32) bool { return v == 1 }, false, "")
	emitBoolDWORD("win.fw.public_log_dropped", [][3]string{{winplat.HKLM, fwPub + `\Logging`, "LogDroppedPackets"}, {winplat.HKLM, fwPubStd + `\Logging`, "LogDroppedPackets"}}, func(v uint32) bool { return v == 1 }, false, "")
	emitBoolDWORD("win.fw.public_local_merge_disabled", [][3]string{{winplat.HKLM, fwPub, "AllowLocalPolicyMerge"}}, func(v uint32) bool { return v == 0 }, false, "")
	emitBoolDWORD("win.fw.wpad_disabled", [][3]string{
		{winplat.HKLM, `SOFTWARE\Microsoft\Windows\CurrentVersion\Internet Settings\Wpad`, "WpadOverride"},
		{winplat.HKLM, `SYSTEM\CurrentControlSet\Services\WinHttpAutoProxySvc`, "Start"},
	}, func(v uint32) bool { return v == 1 || v == 4 }, false, "")

	// 5. RDP Granular Redirection, WinRM Client & Remote Assistance (14)
	const (
		rdpPol    = `SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services`
		winrmCli  = `SOFTWARE\Policies\Microsoft\Windows\WinRM\Client`
		remAssist = `SYSTEM\CurrentControlSet\Control\Remote Assistance`
	)
	emitBoolDWORD("win.rem.rdp_clipboard_disabled", [][3]string{{winplat.HKLM, rdpPol, "fDisableClip"}}, func(v uint32) bool { return v == 1 }, false, "")
	emitBoolDWORD("win.rem.rdp_com_redir_disabled", [][3]string{{winplat.HKLM, rdpPol, "fDisableCcm"}}, func(v uint32) bool { return v == 1 }, false, "")
	emitBoolDWORD("win.rem.rdp_lpt_redir_disabled", [][3]string{{winplat.HKLM, rdpPol, "fDisableLPT"}}, func(v uint32) bool { return v == 1 }, false, "")
	emitBoolDWORD("win.rem.rdp_pnp_redir_disabled", [][3]string{{winplat.HKLM, rdpPol, "fDisablePNPRedir"}}, func(v uint32) bool { return v == 1 }, false, "")
	emitBoolDWORD("win.rem.rdp_printer_redir_disabled", [][3]string{{winplat.HKLM, rdpPol, "fDisableCpm"}}, func(v uint32) bool { return v == 1 }, false, "")
	emitBoolDWORD("win.rem.rdp_password_saving_disabled", [][3]string{{winplat.HKLM, rdpPol, "DisablePasswordSaving"}}, func(v uint32) bool { return v == 1 }, false, "")
	emitBoolDWORD("win.rem.rdp_secure_rpc_required", [][3]string{{winplat.HKLM, rdpPol, "fEncryptRPCTraffic"}}, func(v uint32) bool { return v == 1 }, false, "")
	emitBoolDWORD("win.rem.rdp_delete_temp_on_exit", [][3]string{{winplat.HKLM, rdpPol, "DeleteTempDirsOnExit"}}, func(v uint32) bool { return v == 1 }, false, "")
	emitBoolDWORD("win.rem.rdp_per_session_temp_dir", [][3]string{{winplat.HKLM, rdpPol, "PerSessionTempDir"}}, func(v uint32) bool { return v == 1 }, false, "")
	emitBoolDWORD("win.rem.rdp_disconnect_limit_set", [][3]string{{winplat.HKLM, rdpPol, "MaxDisconnectionTime"}}, func(v uint32) bool { return v > 0 }, false, "")
	emitBoolDWORD("win.rem.winrm_client_digest_disabled", [][3]string{{winplat.HKLM, winrmCli, "AllowDigest"}}, func(v uint32) bool { return v == 0 }, false, "")
	emitBoolDWORD("win.rem.winrm_client_basic_disabled", [][3]string{{winplat.HKLM, winrmCli, "AllowBasic"}}, func(v uint32) bool { return v == 0 }, false, "")
	emitBoolDWORD("win.rem.winrm_client_unencrypted_disabled", [][3]string{{winplat.HKLM, winrmCli, "AllowUnencrypted"}}, func(v uint32) bool { return v == 0 }, false, "")
	emitBoolDWORD("win.rem.remote_assistance_unsolicited_disabled", [][3]string{{winplat.HKLM, remAssist, "fAllowUnsolicited"}}, func(v uint32) bool { return v == 0 }, false, "")

	// 6. SMB Hardened UNC, Null Sessions & PrintNightmare Point-and-Print (10)
	const (
		uncPol = `SOFTWARE\Policies\Microsoft\Windows\NetworkProvider\HardenedPaths`
		lanSrv = `SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters`
		lanWks = `SYSTEM\CurrentControlSet\Services\LanmanWorkstation\Parameters`
		pnpKey = `SOFTWARE\Policies\Microsoft\Windows NT\Printers\PointAndPrint`
	)
	checkUNC := func(shareName, obsKey string) {
		if s, src, err := readRegString(p, [][3]string{{winplat.HKLM, uncPol, shareName}}); err == nil {
			recordObs(&b, obsBool(hostID, obsKey, isHardenedUNCPath(s), src, cid, at))
		} else {
			recordObs(&b, obsUnknown(hostID, obsKey, src, cid, "Hardened UNC path "+shareName+" not observed", err, at))
		}
	}
	checkUNC(`\\*\SYSVOL`, "win.smb.unc_hardened_sysvol")
	checkUNC(`\\*\NETLOGON`, "win.smb.unc_hardened_netlogon")
	emitIntDWORD("win.smb.server_autodisconnect_min", [][3]string{{winplat.HKLM, lanSrv, "autodisconnect"}})
	emitBoolDWORD("win.smb.autoshare_wks_disabled", [][3]string{{winplat.HKLM, lanSrv, "AutoShareWks"}}, func(v uint32) bool { return v == 0 }, false, "")
	checkNullSession := func(name, obsKey string) {
		src := regSource(winplat.HKLM, lanSrv, name)
		v, err := p.ReadValue(winplat.HKLM, lanSrv, name)
		if err != nil {
			recordObs(&b, obsUnknown(hostID, obsKey, src, cid, name+" not observed", err, at))
			return
		}
		empty, ok := isEmptyNullSessionList(v)
		if !ok {
			recordObs(&b, obsUnknown(hostID, obsKey, src, cid, fmt.Sprintf("%s has unexpected registry type %d", name, v.Type), nil, at))
			return
		}
		recordObs(&b, obsBool(hostID, obsKey, empty, src, cid, at))
	}
	checkNullSession("NullSessionPipes", "win.smb.null_session_pipes_empty")
	checkNullSession("NullSessionShares", "win.smb.null_session_shares_empty")
	emitBoolDWORD("win.smb.client_plaintext_disabled", [][3]string{{winplat.HKLM, lanWks, "EnablePlainTextPassword"}}, func(v uint32) bool { return v == 0 }, false, "")
	emitBoolDWORD("win.smb.print_restrict_driver_admin", [][3]string{{winplat.HKLM, pnpKey, "RestrictDriverInstallationToAdministrators"}}, func(v uint32) bool { return v == 1 }, false, "")
	emitBoolDWORD("win.smb.print_no_silent_install", [][3]string{{winplat.HKLM, pnpKey, "NoWarningNoElevationOnInstall"}}, func(v uint32) bool { return v == 0 }, false, "")
	emitBoolDWORD("win.smb.print_no_silent_update", [][3]string{{winplat.HKLM, pnpKey, "UpdatePromptSettings"}}, func(v uint32) bool { return v == 0 }, false, "")

	// 7. Execution Controls: WSH, Store SmartScreen, AppLocker Per-Collection, SEHOP, RPC (8)
	const (
		srpV2   = `SOFTWARE\Policies\Microsoft\Windows\SrpV2`
		rpcPol  = `SOFTWARE\Policies\Microsoft\Windows NT\Rpc`
		kernelK = `SYSTEM\CurrentControlSet\Control\Session Manager\kernel`
	)
	emitBoolDWORD("win.exec.wsh_disabled", [][3]string{{winplat.HKLM, `SOFTWARE\Microsoft\Windows Script Host\Settings`, "Enabled"}}, func(v uint32) bool { return v == 0 }, false, "")
	emitBoolDWORD("win.exec.store_app_smartscreen", [][3]string{{winplat.HKLM, `SOFTWARE\Microsoft\Windows\CurrentVersion\AppHost`, "EnableWebContentEvaluation"}}, func(v uint32) bool { return v == 1 }, false, "")
	emitBoolDWORD("win.exec.applocker_dll_enforced", [][3]string{{winplat.HKLM, srpV2 + `\Dll`, "EnforcementMode"}}, func(v uint32) bool { return v == 1 }, false, "")
	emitBoolDWORD("win.exec.applocker_script_enforced", [][3]string{{winplat.HKLM, srpV2 + `\Script`, "EnforcementMode"}}, func(v uint32) bool { return v == 1 }, false, "")
	emitBoolDWORD("win.exec.applocker_msi_enforced", [][3]string{{winplat.HKLM, srpV2 + `\Msi`, "EnforcementMode"}}, func(v uint32) bool { return v == 1 }, false, "")
	emitBoolDWORD("win.exec.applocker_appx_enforced", [][3]string{{winplat.HKLM, srpV2 + `\Appx`, "EnforcementMode"}}, func(v uint32) bool { return v == 1 }, false, "")
	emitBoolDWORD("win.exec.sehop_enabled", [][3]string{{winplat.HKLM, kernelK, "DisableExceptionChainValidation"}}, func(v uint32) bool { return v == 0 }, false, "")
	emitBoolDWORD("win.exec.rpc_restrict_unauth_clients", [][3]string{{winplat.HKLM, rpcPol, "RestrictRemoteClients"}}, func(v uint32) bool { return v >= 1 }, false, "")

	// 8. BitLocker & Removable Storage Hardening (10)
	const (
		fvePol = `SOFTWARE\Policies\Microsoft\FVE`
		remPol = `SOFTWARE\Policies\Microsoft\Windows\RemovableStorageDevices`
		expPol = `SOFTWARE\Policies\Microsoft\Windows\Explorer`
	)
	emitBoolDWORD("win.stor.bitlocker_os_adv_startup", [][3]string{{winplat.HKLM, fvePol, "UseAdvancedStartup"}}, func(v uint32) bool { return v == 1 }, false, "")
	emitBoolDWORD("win.stor.bitlocker_os_require_tpm", [][3]string{{winplat.HKLM, fvePol, "EnableBDEWithNoTPM"}}, func(v uint32) bool { return v == 0 }, false, "")
	emitBoolDWORD("win.stor.bitlocker_os_xts_aes256", [][3]string{{winplat.HKLM, fvePol, "EncryptionMethodWithXtsOs"}}, func(v uint32) bool { return v == 7 }, false, "")
	emitBoolDWORD("win.stor.bitlocker_fdv_xts_aes256", [][3]string{{winplat.HKLM, fvePol, "EncryptionMethodWithXtsFdv"}}, func(v uint32) bool { return v == 7 }, false, "")
	emitBoolDWORD("win.stor.bitlocker_rdv_xts_aes256", [][3]string{{winplat.HKLM, fvePol, "EncryptionMethodWithXtsRdv"}}, func(v uint32) bool { return v == 7 }, false, "")
	emitBoolDWORD("win.stor.bitlocker_fdv_deny_write", [][3]string{{winplat.HKLM, fvePol, "FDVDenyWriteAccess"}}, func(v uint32) bool { return v == 1 }, false, "")
	emitBoolDWORD("win.stor.bitlocker_rdv_deny_write", [][3]string{{winplat.HKLM, fvePol, "RDVDenyWriteAccess"}}, func(v uint32) bool { return v == 1 }, false, "")
	emitBoolDWORD("win.stor.bitlocker_os_require_ad_backup", [][3]string{{winplat.HKLM, fvePol, "OSRequireActiveDirectoryBackup"}}, func(v uint32) bool { return v == 1 }, false, "")
	{
		denyAll, srcAll, errAll := readRegDWORD(p, [][3]string{{winplat.HKLM, remPol, "Deny_All"}})
		denyExec, srcExec, errExec := readRegDWORD(p, [][3]string{{winplat.HKLM, remPol + `\{53f5630d-b6bf-11d0-94f2-00a0c91efb8b}`, "Deny_Execute"}})
		switch {
		case errAll == nil && denyAll == 1:
			recordObs(&b, obsBool(hostID, "win.stor.removable_deny_execute", true, srcAll, cid, at))
		case errExec == nil && denyExec == 1:
			recordObs(&b, obsBool(hostID, "win.stor.removable_deny_execute", true, srcExec, cid, at))
		case errExec == nil:
			recordObs(&b, obsBool(hostID, "win.stor.removable_deny_execute", false, srcExec, cid, at))
		case errAll == nil && isNotExistError(errExec):
			recordObs(&b, obsBool(hostID, "win.stor.removable_deny_execute", false, srcAll, cid, at))
		case errAll == nil:
			recordObs(&b, obsUnknown(hostID, "win.stor.removable_deny_execute", srcExec, cid, "win.stor.removable_deny_execute not observed", errExec, at))
		default:
			errUse := errAll
			srcUse := srcAll
			if isAccessDenied(errExec) {
				errUse = errExec
				srcUse = srcExec
			}
			recordObs(&b, obsUnknown(hostID, "win.stor.removable_deny_execute", srcUse, cid, "win.stor.removable_deny_execute not observed", errUse, at))
		}
	}
	emitBoolDWORD("win.stor.no_autoplay_nonvolume", [][3]string{{winplat.HKLM, expPol, "NoAutoplayfornonVolume"}}, func(v uint32) bool { return v == 1 }, false, "")

	// 9. Schannel Ciphers, Hashes & FIPS (6)
	const schCiph = `SYSTEM\CurrentControlSet\Control\SecurityProviders\SCHANNEL\Ciphers`
	emitBoolDWORD("win.tls.null_cipher_disabled", [][3]string{{winplat.HKLM, schCiph + `\NULL`, "Enabled"}}, func(v uint32) bool { return v == 0 }, false, "")
	emitBoolDWORD("win.tls.des_cipher_disabled", [][3]string{{winplat.HKLM, schCiph + `\DES 56/56`, "Enabled"}}, func(v uint32) bool { return v == 0 }, false, "")
	emitBoolDWORD("win.tls.rc2_cipher_disabled", [][3]string{{winplat.HKLM, schCiph + `\RC2 128/128`, "Enabled"}}, func(v uint32) bool { return v == 0 }, false, "")
	emitBoolDWORD("win.tls.rc4_cipher_disabled", [][3]string{{winplat.HKLM, schCiph + `\RC4 128/128`, "Enabled"}}, func(v uint32) bool { return v == 0 }, false, "")
	emitBoolDWORD("win.tls.sha1_hash_disabled", [][3]string{{winplat.HKLM, `SYSTEM\CurrentControlSet\Control\SecurityProviders\SCHANNEL\Hashes\SHA`, "Enabled"}}, func(v uint32) bool { return v == 0 }, false, "")
	emitBoolDWORD("win.tls.fips_policy_enabled", [][3]string{{winplat.HKLM, `SYSTEM\CurrentControlSet\Control\Lsa\FipsAlgorithmPolicy`, "Enabled"}}, func(v uint32) bool { return v == 1 }, false, "")

	// 10. Event Log Retention, PowerShell Deep Logging & Sysmon (8)
	const (
		evSec   = `SOFTWARE\Policies\Microsoft\Windows\EventLog\Security`
		evSys   = `SOFTWARE\Policies\Microsoft\Windows\EventLog\System`
		evApp   = `SOFTWARE\Policies\Microsoft\Windows\EventLog\Application`
		psTrans = `SOFTWARE\Policies\Microsoft\Windows\PowerShell\Transcription`
		psSB    = `SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging`
		evDef   = `SOFTWARE\Microsoft\Windows\CurrentVersion\WINEVT\Channels\Microsoft-Windows-Windows Defender/Operational`
	)
	emitBoolDWORD("win.aud.security_log_no_drop_retention", [][3]string{{winplat.HKLM, evSec, "Retention"}}, func(v uint32) bool { return v == 0 }, false, "")
	emitBoolDWORD("win.aud.system_log_no_drop_retention", [][3]string{{winplat.HKLM, evSys, "Retention"}}, func(v uint32) bool { return v == 0 }, false, "")
	emitBoolDWORD("win.aud.app_log_no_drop_retention", [][3]string{{winplat.HKLM, evApp, "Retention"}}, func(v uint32) bool { return v == 0 }, false, "")
	emitBoolDWORD("win.aud.crash_on_audit_fail_controlled", [][3]string{{winplat.HKLM, lsaKey, "CrashOnAuditFail"}}, func(v uint32) bool { return v == 0 || v == 1 }, false, "")
	emitBoolDWORD("win.aud.ps_transcription_headers", [][3]string{{winplat.HKLM, psTrans, "EnableInvocationHeader"}}, func(v uint32) bool { return v == 1 }, false, "")
	emitBoolDWORD("win.aud.ps_scriptblock_invocation", [][3]string{{winplat.HKLM, psSB, "EnableScriptBlockInvocationLogging"}}, func(v uint32) bool { return v == 1 }, false, "")
	emitBoolDWORD("win.aud.defender_operational_log_enabled", [][3]string{{winplat.HKLM, evDef, "Enabled"}}, func(v uint32) bool { return v == 1 }, false, "")
	if svcs, err := p.ListServices(); err == nil {
		running := false
		for _, s := range svcs {
			n := strings.ToLower(s.Name)
			if (n == "sysmon" || n == "sysmon64") && s.CurrentState == 4 {
				running = true
				break
			}
		}
		recordObs(&b, obsBool(hostID, "win.aud.sysmon_running", running, `SCM\Sysmon`, cid, at))
	} else {
		recordObs(&b, obsUnknown(hostID, "win.aud.sysmon_running", `SCM\Sysmon`, cid, "SCM service list unavailable for Sysmon", err, at))
	}

	// 11. Windows Update AU, Privacy & Lock Screen Policies (10)
	const (
		wuAU    = `SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate\AU`
		searchP = `SOFTWARE\Policies\Microsoft\Windows\Windows Search`
		cloudP  = `SOFTWARE\Policies\Microsoft\Windows\CloudContent`
		persP   = `SOFTWARE\Policies\Microsoft\Windows\Personalization`
		advP    = `SOFTWARE\Policies\Microsoft\Windows\AdvertisingInfo`
	)
	emitBoolDWORD("win.pol.wu_auto_update_enabled", [][3]string{{winplat.HKLM, wuAU, "NoAutoUpdate"}}, func(v uint32) bool { return v == 0 }, false, "")
	emitIntDWORD("win.pol.wu_au_options", [][3]string{{winplat.HKLM, wuAU, "AUOptions"}})
	emitBoolDWORD("win.pol.wu_auto_reboot_allowed", [][3]string{{winplat.HKLM, wuAU, "NoAutoRebootWithLoggedOnUsers"}}, func(v uint32) bool { return v == 0 }, false, "")
	emitBoolDWORD("win.pol.cortana_disabled", [][3]string{{winplat.HKLM, searchP, "AllowCortana"}}, func(v uint32) bool { return v == 0 }, false, "")
	emitBoolDWORD("win.pol.consumer_features_disabled", [][3]string{{winplat.HKLM, cloudP, "DisableWindowsConsumerFeatures"}}, func(v uint32) bool { return v == 1 }, false, "")
	emitBoolDWORD("win.pol.lockscreen_camera_disabled", [][3]string{{winplat.HKLM, persP, "NoLockScreenCamera"}}, func(v uint32) bool { return v == 1 }, false, "")
	emitBoolDWORD("win.pol.lockscreen_slideshow_disabled", [][3]string{{winplat.HKLM, persP, "NoLockScreenSlideshow"}}, func(v uint32) bool { return v == 1 }, false, "")
	emitBoolDWORD("win.pol.soft_landing_disabled", [][3]string{{winplat.HKLM, cloudP, "DisableSoftLanding"}}, func(v uint32) bool { return v == 1 }, false, "")
	emitBoolDWORD("win.pol.advertising_id_disabled", [][3]string{{winplat.HKLM, advP, "DisabledByGroupPolicy"}}, func(v uint32) bool { return v == 1 }, false, "")
	emitBoolDWORD("win.pol.microsoft_accounts_blocked", [][3]string{{winplat.HKLM, sysPol, "NoConnectedUser"}}, func(v uint32) bool { return v >= 1 }, false, "")

	return b
}

// isHardenedUNCPath verifies Windows Hardened UNC Path syntax by parsing exact
// comma-separated key=value pairs rather than matching substrings.
func isHardenedUNCPath(raw string) bool {
	var mutualAuth, integrity bool
	for _, token := range strings.Split(raw, ",") {
		k, v, ok := strings.Cut(token, "=")
		if !ok {
			continue
		}
		key := strings.ToLower(strings.TrimSpace(k))
		val := strings.TrimSpace(v)
		switch key {
		case "requiremutualauthentication":
			mutualAuth = val == "1"
		case "requireintegrity":
			integrity = val == "1"
		}
	}
	return mutualAuth && integrity
}

// isEmptyNullSessionList checks a typed registry value for NullSessionPipes or
// NullSessionShares, returning ok=false for unexpected types so callers do not
// mistake binary/DWORD values for empty lists.
func isEmptyNullSessionList(v winplat.RegValue) (empty bool, ok bool) {
	switch v.Type {
	case winplat.RegMultiSZ:
		for _, item := range v.MultiString {
			if strings.TrimSpace(item) != "" {
				return false, true
			}
		}
		return true, true
	case winplat.RegSZ, winplat.RegExpandSZ:
		return strings.TrimSpace(v.StringVal) == "", true
	default:
		return false, false
	}
}
