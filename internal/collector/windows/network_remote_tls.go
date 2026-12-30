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

// NetworkRemoteTLSCollector collects read-only Windows Firewall profile
// configuration, listening-port exposure via IP Helper sockets, LLMNR/mDNS
// posture, SMBv1/signing/encryption/guest/null-session posture, Schannel
// SSL/TLS/cipher/hash/DH configuration, and RDP/WinRM remote-access settings.
type NetworkRemoteTLSCollector struct {
	Provider winplat.SystemProvider
	HostID   string
	Now      func() time.Time
}

func (c NetworkRemoteTLSCollector) Descriptor() collector.Descriptor {
	return collector.Descriptor{
		ID:       "win-network-remote-tls",
		Version:  "1",
		Features: []string{"win-firewall", "win-smb", "win-crypto", "win-remote"},
	}
}

func (c NetworkRemoteTLSCollector) now() time.Time {
	if c.Now != nil {
		return c.Now().UTC()
	}
	return time.Now().UTC()
}

func (c NetworkRemoteTLSCollector) Collect(ctx context.Context) (b domain.Batch) {
	const cid = "win-network-remote-tls"
	b = collector.Begin(cid, "Windows Firewall, listening ports, SMB, Schannel TLS, RDP, and WinRM posture")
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

	c.collectFirewall(ctx, &b, hostID, cid, at)
	if cancelled(ctx) {
		b.Coverage.Skipped++
		return b
	}
	c.collectSMB(ctx, &b, hostID, cid, at)
	if cancelled(ctx) {
		b.Coverage.Skipped++
		return b
	}
	c.collectTLS(ctx, &b, hostID, cid, at)
	if cancelled(ctx) {
		b.Coverage.Skipped++
		return b
	}
	c.collectRemote(ctx, &b, hostID, cid, at)

	return b
}

func (c NetworkRemoteTLSCollector) collectFirewall(_ context.Context, b *domain.Batch, hostID, cid string, at time.Time) {
	p := c.Provider
	const (
		fwPolBase = `SOFTWARE\Policies\Microsoft\WindowsFirewall`
		fwSvcBase = `SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy`
		dnsPolKey = `SOFTWARE\Policies\Microsoft\Windows NT\DNSClient`
	)

	profiles := []struct {
		regName   string
		enKey     string
		inKey     string
		outTracks bool
	}{
		{"DomainProfile", "win.fw.domain_enabled", "win.fw.domain_inbound_default", true},
		{"StandardProfile", "win.fw.private_enabled", "win.fw.private_inbound_default", true},
		{"PublicProfile", "win.fw.public_enabled", "win.fw.public_inbound_default", true},
	}

	allOutboundRestricted := true
	outboundSeen := 0
	var logDroppedAny, logDroppedSeen bool
	var minLogSize uint32
	logSizeSeen := false

	for _, prof := range profiles {
		polSub := fwPolBase + `\` + prof.regName
		svcSub := fwSvcBase + `\` + prof.regName

		if v, src, err := readRegDWORD(p, [][3]string{
			{winplat.HKLM, polSub, "EnableFirewall"},
			{winplat.HKLM, svcSub, "EnableFirewall"},
		}); err == nil {
			recordObs(b, obsBool(hostID, prof.enKey, v == 1, src, cid, at))
		} else {
			recordObs(b, obsUnknown(hostID, prof.enKey, src, cid, prof.regName+" EnableFirewall not observed", err, at))
		}

		// DefaultInboundAction: 1 = Block, 0 = Allow.
		if v, src, err := readRegDWORD(p, [][3]string{
			{winplat.HKLM, polSub, "DefaultInboundAction"},
			{winplat.HKLM, svcSub, "DefaultInboundAction"},
		}); err == nil {
			act := "allow"
			if v == 1 {
				act = "block"
			}
			recordObs(b, obsObserved(hostID, prof.inKey, act, src, cid, at))
		} else {
			recordObs(b, obsUnknown(hostID, prof.inKey, src, cid, prof.regName+" DefaultInboundAction not observed", err, at))
		}

		if v, _, err := readRegDWORD(p, [][3]string{
			{winplat.HKLM, polSub, "DefaultOutboundAction"},
			{winplat.HKLM, svcSub, "DefaultOutboundAction"},
		}); err == nil {
			outboundSeen++
			if v != 1 {
				allOutboundRestricted = false
			}
		}

		if v, _, err := readRegDWORD(p, [][3]string{
			{winplat.HKLM, polSub + `\Logging`, "LogDroppedPackets"},
			{winplat.HKLM, svcSub + `\Logging`, "LogDroppedPackets"},
		}); err == nil {
			logDroppedSeen = true
			if v == 1 {
				logDroppedAny = true
			}
		}

		if v, _, err := readRegDWORD(p, [][3]string{
			{winplat.HKLM, polSub + `\Logging`, "LogFileSize"},
			{winplat.HKLM, svcSub + `\Logging`, "LogFileSize"},
		}); err == nil {
			if !logSizeSeen || v < minLogSize {
				minLogSize = v
				logSizeSeen = true
			}
		}
	}

	if outboundSeen == len(profiles) {
		recordObs(b, obsBool(hostID, "win.fw.outbound_restricted", allOutboundRestricted, regSource(winplat.HKLM, fwSvcBase, "DefaultOutboundAction"), cid, at))
	} else {
		recordObs(b, obsUnknown(hostID, "win.fw.outbound_restricted", regSource(winplat.HKLM, fwSvcBase, "DefaultOutboundAction"), cid,
			"DefaultOutboundAction not observed for all firewall profiles", nil, at))
	}

	if logDroppedSeen {
		recordObs(b, obsBool(hostID, "win.fw.log_dropped_enabled", logDroppedAny, regSource(winplat.HKLM, fwSvcBase, "LogDroppedPackets"), cid, at))
	} else {
		recordObs(b, obsUnknown(hostID, "win.fw.log_dropped_enabled", regSource(winplat.HKLM, fwSvcBase, "LogDroppedPackets"), cid,
			"Firewall LogDroppedPackets not observed", nil, at))
	}

	if logSizeSeen {
		recordObs(b, obsObserved(hostID, "win.fw.log_max_size_kb", strconv.FormatUint(uint64(minLogSize), 10), regSource(winplat.HKLM, fwSvcBase, "LogFileSize"), cid, at))
	} else {
		recordObs(b, obsUnknown(hostID, "win.fw.log_max_size_kb", regSource(winplat.HKLM, fwSvcBase, "LogFileSize"), cid,
			"Firewall LogFileSize not observed", nil, at))
	}

	if v, src, err := readRegDWORD(p, [][3]string{
		{winplat.HKLM, fwPolBase + `\PublicProfile`, "AllowLocalPolicyMerge"},
		{winplat.HKLM, fwSvcBase + `\PublicProfile`, "AllowLocalPolicyMerge"},
	}); err == nil {
		recordObs(b, obsBool(hostID, "win.fw.public_local_rule_merge_disabled", v == 0, src, cid, at))
	} else {
		recordObs(b, obsUnknown(hostID, "win.fw.public_local_rule_merge_disabled", src, cid, "PublicProfile AllowLocalPolicyMerge not observed", err, at))
	}

	// LLMNR multicast name resolution disabled (EnableMulticast == 0).
	if v, src, err := readRegDWORD(p, [][3]string{{winplat.HKLM, dnsPolKey, "EnableMulticast"}}); err == nil {
		recordObs(b, obsBool(hostID, "win.fw.multicast_name_resolution_disabled", v == 0, src, cid, at))
	} else {
		recordObs(b, obsUnknown(hostID, "win.fw.multicast_name_resolution_disabled", src, cid, "DNSClient EnableMulticast not observed", err, at))
	}

	// Exposed sensitive listening ports via IP Helper sockets (non-loopback listeners).
	if sockets, err := p.ListSockets(); err == nil {
		smbCount, rdpCount, winrmCount, dbCount := 0, 0, 0, 0
		for i, s := range sockets {
			if i >= winplat.MaxSockets {
				break
			}
			if !strings.EqualFold(s.State, "LISTEN") && !strings.EqualFold(s.Protocol, "udp") {
				continue
			}
			if isLoopbackAddr(s.LocalAddr) {
				continue
			}
			switch s.LocalPort {
			case 445, 139:
				smbCount++
			case 3389:
				rdpCount++
			case 5985, 5986, 135:
				winrmCount++
			case 1433, 3306, 5432, 6379, 27017, 389:
				dbCount++
			}
		}
		recordObs(b, obsInt(hostID, "win.fw.exposed_smb_count", smbCount, "iphlpapi:tcp_udp", cid, at))
		recordObs(b, obsInt(hostID, "win.fw.exposed_rdp_count", rdpCount, "iphlpapi:tcp_udp", cid, at))
		recordObs(b, obsInt(hostID, "win.fw.exposed_winrm_rpc_count", winrmCount, "iphlpapi:tcp_udp", cid, at))
		recordObs(b, obsInt(hostID, "win.fw.exposed_legacy_db_ports_count", dbCount, "iphlpapi:tcp_udp", cid, at))
	} else {
		for _, k := range []string{"win.fw.exposed_smb_count", "win.fw.exposed_rdp_count", "win.fw.exposed_winrm_rpc_count", "win.fw.exposed_legacy_db_ports_count"} {
			recordObs(b, obsUnknown(hostID, k, "iphlpapi:tcp_udp", cid, "Windows socket enumeration unavailable", err, at))
		}
	}
}

func (c NetworkRemoteTLSCollector) collectSMB(_ context.Context, b *domain.Batch, hostID, cid string, at time.Time) {
	p := c.Provider
	const (
		lanmanSrv = `SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters`
		lanmanWks = `SYSTEM\CurrentControlSet\Services\LanmanWorkstation\Parameters`
		mrxSmb10  = `SYSTEM\CurrentControlSet\Services\mrxsmb10`
		wksPol    = `SOFTWARE\Policies\Microsoft\Windows\LanmanWorkstation`
	)

	if v, src, err := readRegDWORD(p, [][3]string{{winplat.HKLM, lanmanSrv, "SMB1"}}); err == nil {
		recordObs(b, obsBool(hostID, "win.smb.v1_server_disabled", v == 0, src, cid, at))
	} else {
		recordObs(b, obsUnknown(hostID, "win.smb.v1_server_disabled", src, cid, "LanmanServer SMB1 not observed", err, at))
	}

	if v, src, err := readRegDWORD(p, [][3]string{{winplat.HKLM, mrxSmb10, "Start"}}); err == nil {
		recordObs(b, obsBool(hostID, "win.smb.v1_client_disabled", v == winplat.ServiceDisabled, src, cid, at))
	} else {
		recordObs(b, obsUnknown(hostID, "win.smb.v1_client_disabled", src, cid, "mrxsmb10 Start not observed", err, at))
	}

	if v, src, err := readRegDWORD(p, [][3]string{{winplat.HKLM, lanmanSrv, "RequireSecuritySignature"}}); err == nil {
		recordObs(b, obsBool(hostID, "win.smb.server_signing_required", v == 1, src, cid, at))
	} else {
		recordObs(b, obsUnknown(hostID, "win.smb.server_signing_required", src, cid, "LanmanServer RequireSecuritySignature not observed", err, at))
	}

	if v, src, err := readRegDWORD(p, [][3]string{{winplat.HKLM, lanmanWks, "RequireSecuritySignature"}}); err == nil {
		recordObs(b, obsBool(hostID, "win.smb.client_signing_required", v == 1, src, cid, at))
	} else {
		recordObs(b, obsUnknown(hostID, "win.smb.client_signing_required", src, cid, "LanmanWorkstation RequireSecuritySignature not observed", err, at))
	}

	if v, src, err := readRegDWORD(p, [][3]string{{winplat.HKLM, lanmanSrv, "EncryptData"}}); err == nil {
		recordObs(b, obsBool(hostID, "win.smb.server_encryption_enabled", v == 1, src, cid, at))
	} else {
		recordObs(b, obsUnknown(hostID, "win.smb.server_encryption_enabled", src, cid, "LanmanServer EncryptData not observed", err, at))
	}

	if v, src, err := readRegDWORD(p, [][3]string{{winplat.HKLM, lanmanSrv, "RejectUnencryptedAccess"}}); err == nil {
		recordObs(b, obsBool(hostID, "win.smb.reject_unencrypted_access", v == 1, src, cid, at))
	} else {
		recordObs(b, obsUnknown(hostID, "win.smb.reject_unencrypted_access", src, cid, "LanmanServer RejectUnencryptedAccess not observed", err, at))
	}

	if v, src, err := readRegDWORD(p, [][3]string{
		{winplat.HKLM, wksPol, "AllowInsecureGuestAuth"},
		{winplat.HKLM, lanmanWks, "AllowInsecureGuestAuth"},
	}); err == nil {
		recordObs(b, obsBool(hostID, "win.smb.insecure_guest_disabled", v == 0, src, cid, at))
	} else {
		recordObs(b, obsUnknown(hostID, "win.smb.insecure_guest_disabled", src, cid, "AllowInsecureGuestAuth not observed", err, at))
	}

	if v, src, err := readRegDWORD(p, [][3]string{{winplat.HKLM, lanmanSrv, "RestrictNullSessAccess"}}); err == nil {
		recordObs(b, obsBool(hostID, "win.smb.restrict_null_sess_access", v == 1, src, cid, at))
	} else {
		recordObs(b, obsUnknown(hostID, "win.smb.restrict_null_sess_access", src, cid, "RestrictNullSessAccess not observed", err, at))
	}

	// NullSessionPipes and NullSessionShares counts.
	pipes, pSrc, pErr := readRegMultiString(p, winplat.HKLM, lanmanSrv, "NullSessionPipes")
	shares, sSrc, sErr := readRegMultiString(p, winplat.HKLM, lanmanSrv, "NullSessionShares")
	if pErr == nil || sErr == nil {
		cnt := len(pipes) + len(shares)
		recordObs(b, obsInt(hostID, "win.smb.anonymous_pipes_shares_count", cnt, pSrc+"; "+sSrc, cid, at))
	} else {
		recordObs(b, obsUnknown(hostID, "win.smb.anonymous_pipes_shares_count", pSrc, cid, "NullSessionPipes/NullSessionShares not observed", pErr, at))
	}
}

func (c NetworkRemoteTLSCollector) collectTLS(_ context.Context, b *domain.Batch, hostID, cid string, at time.Time) {
	p := c.Provider
	const schannel = `SYSTEM\CurrentControlSet\Control\SecurityProviders\SCHANNEL`

	checkProtoDisabled := func(proto string) (bool, string, bool) {
		srvSub := schannel + `\Protocols\` + proto + `\Server`
		cliSub := schannel + `\Protocols\` + proto + `\Client`
		sv, sSrc, sErr := readRegDWORD(p, [][3]string{{winplat.HKLM, srvSub, "Enabled"}})
		cv, cSrc, cErr := readRegDWORD(p, [][3]string{{winplat.HKLM, cliSub, "Enabled"}})
		if sErr == nil && cErr == nil {
			return sv == 0 && cv == 0, sSrc + "; " + cSrc, true
		}
		if sErr == nil {
			return sv == 0, sSrc, true
		}
		if cErr == nil {
			return cv == 0, cSrc, true
		}
		return false, sSrc, false
	}

	ssl2Dis, ssl2Src, ssl2OK := checkProtoDisabled("SSL 2.0")
	ssl3Dis, ssl3Src, ssl3OK := checkProtoDisabled("SSL 3.0")
	if ssl2OK && ssl3OK {
		recordObs(b, obsBool(hostID, "win.tls.ssl2_ssl3_disabled", ssl2Dis && ssl3Dis, ssl2Src+"; "+ssl3Src, cid, at))
	} else if (ssl2OK && !ssl2Dis) || (ssl3OK && !ssl3Dis) {
		recordObs(b, obsBool(hostID, "win.tls.ssl2_ssl3_disabled", false, ssl2Src, cid, at))
	} else {
		recordObs(b, obsUnknown(hostID, "win.tls.ssl2_ssl3_disabled", ssl2Src, cid, "Schannel SSL 2.0/3.0 protocol keys not observed", nil, at))
	}

	if dis, src, ok := checkProtoDisabled("TLS 1.0"); ok {
		recordObs(b, obsBool(hostID, "win.tls.tls10_disabled", dis, src, cid, at))
	} else {
		recordObs(b, obsUnknown(hostID, "win.tls.tls10_disabled", src, cid, "Schannel TLS 1.0 protocol key not observed", nil, at))
	}

	if dis, src, ok := checkProtoDisabled("TLS 1.1"); ok {
		recordObs(b, obsBool(hostID, "win.tls.tls11_disabled", dis, src, cid, at))
	} else {
		recordObs(b, obsUnknown(hostID, "win.tls.tls11_disabled", src, cid, "Schannel TLS 1.1 protocol key not observed", nil, at))
	}

	if v, src, err := readRegDWORD(p, [][3]string{
		{winplat.HKLM, schannel + `\Protocols\TLS 1.2\Server`, "Enabled"},
		{winplat.HKLM, schannel + `\Protocols\TLS 1.2\Client`, "Enabled"},
	}); err == nil {
		// Schannel uses DWORD 0 = disabled, 1 or 0xFFFFFFFF (nonzero) = enabled.
		recordObs(b, obsBool(hostID, "win.tls.tls12_enabled", v != 0, src, cid, at))
	} else {
		recordObs(b, obsUnknown(hostID, "win.tls.tls12_enabled", src, cid, "Schannel TLS 1.2 protocol key not observed", err, at))
	}

	if v, src, err := readRegDWORD(p, [][3]string{
		{winplat.HKLM, schannel + `\Protocols\TLS 1.3\Server`, "Enabled"},
		{winplat.HKLM, schannel + `\Protocols\TLS 1.3\Client`, "Enabled"},
	}); err == nil {
		// Schannel uses DWORD 0 = disabled, 1 or 0xFFFFFFFF (nonzero) = enabled.
		recordObs(b, obsBool(hostID, "win.tls.tls13_enabled", v != 0, src, cid, at))
	} else {
		recordObs(b, obsUnknown(hostID, "win.tls.tls13_enabled", src, cid, "Schannel TLS 1.3 protocol key not observed", err, at))
	}

	if v, src, err := readRegDWORD(p, [][3]string{{winplat.HKLM, schannel + `\Hashes\MD5`, "Enabled"}}); err == nil {
		recordObs(b, obsBool(hostID, "win.tls.md5_disabled", v == 0, src, cid, at))
	} else {
		recordObs(b, obsUnknown(hostID, "win.tls.md5_disabled", src, cid, "Schannel Hashes\\MD5 key not observed", err, at))
	}

	if v, src, err := readRegDWORD(p, [][3]string{{winplat.HKLM, schannel + `\KeyExchangeAlgorithms\Diffie-Hellman`, "ServerMinKeyBitLength"}}); err == nil {
		recordObs(b, obsObserved(hostID, "win.tls.dh_min_key_bits", strconv.FormatUint(uint64(v), 10), src, cid, at))
	} else {
		recordObs(b, obsUnknown(hostID, "win.tls.dh_min_key_bits", src, cid, "Schannel DH ServerMinKeyBitLength not observed", err, at))
	}

	// Weak ciphers (RC4 128/128, DES 56/56, Triple DES 168, NULL).
	weakCiphers := []string{"RC4 128/128", "DES 56/56", "Triple DES 168", "NULL"}
	seenCiphers, allWeakOff := 0, true
	for _, cname := range weakCiphers {
		if v, _, err := readRegDWORD(p, [][3]string{{winplat.HKLM, schannel + `\Ciphers\` + cname, "Enabled"}}); err == nil {
			seenCiphers++
			if v != 0 {
				allWeakOff = false
			}
		}
	}
	if seenCiphers == len(weakCiphers) || !allWeakOff {
		recordObs(b, obsBool(hostID, "win.tls.weak_ciphers_disabled", allWeakOff, regSource(winplat.HKLM, schannel+`\Ciphers`, ""), cid, at))
	} else {
		recordObs(b, obsUnknown(hostID, "win.tls.weak_ciphers_disabled", regSource(winplat.HKLM, schannel+`\Ciphers`, ""), cid,
			"Not all Schannel weak cipher keys were observed", nil, at))
	}
}

func (c NetworkRemoteTLSCollector) collectRemote(_ context.Context, b *domain.Batch, hostID, cid string, at time.Time) {
	p := c.Provider
	const (
		tsPol    = `SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services`
		tsSys    = `SYSTEM\CurrentControlSet\Control\Terminal Server`
		tsTcp    = `SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp`
		winrmSrv = `SOFTWARE\Policies\Microsoft\Windows\WinRM\Service`
		winrmCli = `SOFTWARE\Policies\Microsoft\Windows\WinRM\Client`
	)

	if v, src, err := readRegDWORD(p, [][3]string{
		{winplat.HKLM, tsPol, "fDenyTSConnections"},
		{winplat.HKLM, tsSys, "fDenyTSConnections"},
	}); err == nil {
		recordObs(b, obsBool(hostID, "win.rem.rdp_disabled", v == 1, src, cid, at))
	} else {
		recordObs(b, obsUnknown(hostID, "win.rem.rdp_disabled", src, cid, "fDenyTSConnections not observed", err, at))
	}

	if v, src, err := readRegDWORD(p, [][3]string{
		{winplat.HKLM, tsPol, "UserAuthentication"},
		{winplat.HKLM, tsTcp, "UserAuthentication"},
	}); err == nil {
		recordObs(b, obsBool(hostID, "win.rem.rdp_nla_required", v == 1, src, cid, at))
	} else {
		recordObs(b, obsUnknown(hostID, "win.rem.rdp_nla_required", src, cid, "RDP UserAuthentication not observed", err, at))
	}

	if v, src, err := readRegDWORD(p, [][3]string{
		{winplat.HKLM, tsPol, "SecurityLayer"},
		{winplat.HKLM, tsTcp, "SecurityLayer"},
	}); err == nil {
		recordObs(b, obsBool(hostID, "win.rem.rdp_security_layer_tls", v == 2, src, cid, at))
	} else {
		recordObs(b, obsUnknown(hostID, "win.rem.rdp_security_layer_tls", src, cid, "RDP SecurityLayer not observed", err, at))
	}

	if v, src, err := readRegDWORD(p, [][3]string{
		{winplat.HKLM, tsPol, "MinEncryptionLevel"},
		{winplat.HKLM, tsTcp, "MinEncryptionLevel"},
	}); err == nil {
		recordObs(b, obsBool(hostID, "win.rem.rdp_encryption_high", v >= 3, src, cid, at))
	} else {
		recordObs(b, obsUnknown(hostID, "win.rem.rdp_encryption_high", src, cid, "RDP MinEncryptionLevel not observed", err, at))
	}

	if v, src, err := readRegDWORD(p, [][3]string{
		{winplat.HKLM, tsPol, "fPromptForPassword"},
		{winplat.HKLM, tsTcp, "fPromptForPassword"},
	}); err == nil {
		recordObs(b, obsBool(hostID, "win.rem.rdp_prompt_password", v == 1, src, cid, at))
	} else {
		recordObs(b, obsUnknown(hostID, "win.rem.rdp_prompt_password", src, cid, "RDP fPromptForPassword not observed", err, at))
	}

	if v, src, err := readRegDWORD(p, [][3]string{
		{winplat.HKLM, tsPol, "fDisableCdm"},
		{winplat.HKLM, tsTcp, "fDisableCdm"},
	}); err == nil {
		recordObs(b, obsBool(hostID, "win.rem.rdp_drive_redir_disabled", v == 1, src, cid, at))
	} else {
		recordObs(b, obsUnknown(hostID, "win.rem.rdp_drive_redir_disabled", src, cid, "RDP fDisableCdm not observed", err, at))
	}

	if v, src, err := readRegDWORD(p, [][3]string{
		{winplat.HKLM, tsPol, "fDisablePNPRedir"},
	}); err == nil {
		recordObs(b, obsBool(hostID, "win.rem.rdp_device_redir_disabled", v == 1, src, cid, at))
	} else {
		recordObs(b, obsUnknown(hostID, "win.rem.rdp_device_redir_disabled", src, cid, "RDP fDisablePNPRedir not observed", err, at))
	}

	if v, src, err := readRegDWORD(p, [][3]string{
		{winplat.HKLM, tsPol, "MaxIdleTime"},
		{winplat.HKLM, tsTcp, "MaxIdleTime"},
	}); err == nil {
		// MaxIdleTime is in milliseconds; > 0 and <= 15 minutes (900000 ms).
		recordObs(b, obsBool(hostID, "win.rem.rdp_session_timeouts_configured", v > 0 && v <= 900000, src, cid, at))
	} else {
		recordObs(b, obsUnknown(hostID, "win.rem.rdp_session_timeouts_configured", src, cid, "RDP MaxIdleTime not observed", err, at))
	}

	// WinRM settings.
	if v, src, err := readRegDWORD(p, [][3]string{
		{winplat.HKLM, winrmSrv, "AllowBasic"},
		{winplat.HKLM, winrmCli, "AllowBasic"},
	}); err == nil {
		recordObs(b, obsBool(hostID, "win.rem.winrm_basic_disabled", v == 0, src, cid, at))
	} else {
		recordObs(b, obsUnknown(hostID, "win.rem.winrm_basic_disabled", src, cid, "WinRM AllowBasic not observed", err, at))
	}

	if v, src, err := readRegDWORD(p, [][3]string{
		{winplat.HKLM, winrmSrv, "AllowUnencryptedTraffic"},
		{winplat.HKLM, winrmCli, "AllowUnencryptedTraffic"},
	}); err == nil {
		recordObs(b, obsBool(hostID, "win.rem.winrm_unencrypted_disabled", v == 0, src, cid, at))
	} else {
		recordObs(b, obsUnknown(hostID, "win.rem.winrm_unencrypted_disabled", src, cid, "WinRM AllowUnencryptedTraffic not observed", err, at))
	}

	if s, src, err := readRegString(p, [][3]string{{winplat.HKLM, winrmCli, "TrustedHosts"}}); err == nil {
		if s == "" {
			s = "none"
		}
		recordObs(b, obsObserved(hostID, "win.rem.winrm_trusted_hosts", s, src, cid, at))
	} else {
		recordObs(b, obsUnknown(hostID, "win.rem.winrm_trusted_hosts", src, cid, "WinRM TrustedHosts not observed", err, at))
	}
}
