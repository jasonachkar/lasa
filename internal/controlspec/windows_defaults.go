package controlspec

// Windows defaults. Each value was read in the cited Microsoft document.
const (
	uacDoc      = "https://learn.microsoft.com/en-us/windows/security/application-security/application-control/user-account-control/settings-and-configuration"
	schannelDoc = "https://learn.microsoft.com/en-us/windows/win32/secauthn/protocols-in-tls-ssl--schannel-ssp-"
	lapsDoc     = "https://learn.microsoft.com/en-us/windows-server/identity/laps/laps-management-policy-settings"
	defenderDoc = "https://learn.microsoft.com/en-us/windows/client-management/mdm/policy-csp-defender"
	policyDoc   = "https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/security-policy-settings/"
	tcpipDoc    = "https://learn.microsoft.com/en-us/troubleshoot/windows-server/networking/registry-entries-for-tcp-ip"
	smbDoc      = "https://learn.microsoft.com/en-us/windows-server/storage/file-server/smb-security"
)

const (
	build2012      = 9200  // Windows 8 and Server 2012
	build1607      = 14393 // Windows 10 1607 and Server 2016
	buildLatestTLS = 26100 // Windows 11 24H2 and Server 2025, the newest in the table
)

func init() {
	for id, d := range map[string]Default{
		"LASA-WIN-V4-AUTH-0126": {Value: "5", Source: uacDoc},
		"LASA-WIN-V4-AUTH-0127": {Value: "3", Source: uacDoc},
		"LASA-WIN-V4-AUTH-0130": {Value: "1", Source: uacDoc},
		"LASA-WIN-V4-AUTH-0135": {Value: "0", Source: uacDoc},
		"LASA-WIN-V4-TLS-0153":  {Value: "0", Source: schannelDoc, MinBuild: build1607},
		"LASA-WIN-V4-TLS-0154":  {Value: "1", Source: schannelDoc, MinBuild: build1607},
		"LASA-WIN-V4-TLS-0155":  {Value: "0", Source: schannelDoc, MinBuild: build1607},
		"LASA-WIN-V4-TLS-0156":  {Value: "1", Source: schannelDoc, MinBuild: build1607},
		"LASA-WIN-V4-TLS-0157":  {Value: "0", Source: schannelDoc, MinBuild: build1607},
		"LASA-WIN-V4-TLS-0158":  {Value: "1", Source: schannelDoc, MinBuild: build1607},
		"LASA-WIN-V4-TLS-0159":  {Value: "0", Source: schannelDoc, MinBuild: build1607},
		"LASA-WIN-V4-TLS-0160":  {Value: "1", Source: schannelDoc, MinBuild: build1607},
		"LASA-WIN-V4-TLS-0162":  {Value: "1", Source: schannelDoc, MinBuild: build1607},
		"LASA-WIN-V4-TLS-0164":  {Value: "1", Source: schannelDoc, MinBuild: build1607},
		"LASA-WIN-V4-TLS-0165":  {Value: "1", Source: schannelDoc, MinBuild: build1607, MaxBuild: buildLatestTLS},
		"LASA-WIN-V4-TLS-0166":  {Value: "0", Source: schannelDoc, MinBuild: build1607, MaxBuild: buildLatestTLS},
		"LASA-WIN-V4-TLS-0167":  {Value: "1", Source: schannelDoc, MinBuild: build1607, MaxBuild: buildLatestTLS},
		"LASA-WIN-V4-TLS-0168":  {Value: "0", Source: schannelDoc, MinBuild: build1607, MaxBuild: buildLatestTLS},
		"LASA-WIN-V4-TLS-0169":  {Value: "1", Source: schannelDoc, MinBuild: build1607, MaxBuild: buildLatestTLS},
		"LASA-WIN-V4-TLS-0170":  {Value: "0", Source: schannelDoc, MinBuild: build1607, MaxBuild: buildLatestTLS},
		"LASA-WIN-V4-TLS-0171":  {Value: "1", Source: schannelDoc, MinBuild: build1607, MaxBuild: buildLatestTLS},
		"LASA-WIN-V4-TLS-0172":  {Value: "0", Source: schannelDoc, MinBuild: build1607, MaxBuild: buildLatestTLS},
		"LASA-WIN-V4-TLS-0173":  {Value: "1", Source: schannelDoc, MinBuild: build2012, MaxBuild: buildLatestTLS},
		"LASA-WIN-V4-TLS-0174":  {Value: "0", Source: schannelDoc, MinBuild: build2012, MaxBuild: buildLatestTLS},
		"LASA-WIN-V4-TLS-0175":  {Value: "1", Source: schannelDoc, MinBuild: build2012, MaxBuild: buildLatestTLS},
		"LASA-WIN-V4-TLS-0176":  {Value: "0", Source: schannelDoc, MinBuild: build2012, MaxBuild: buildLatestTLS},
		"LASA-WIN-V4-POL-0708":  {Value: "1", Source: policyDoc + "domain-member-digitally-encrypt-or-sign-secure-channel-data-always", MinBuild: build1607},
		"LASA-WIN-V4-POL-0709":  {Value: "1", Source: policyDoc + "domain-member-digitally-encrypt-secure-channel-data-when-possible", MinBuild: build1607},
		"LASA-WIN-V4-POL-0710":  {Value: "1", Source: policyDoc + "domain-member-digitally-sign-secure-channel-data-when-possible", MinBuild: build1607},
		"LASA-WIN-V4-POL-0711":  {Value: "0", Source: policyDoc + "domain-member-disable-machine-account-password-changes", MinBuild: build1607},
		"LASA-WIN-V4-AUTH-0107": {Value: "1", Source: policyDoc + "audit-force-audit-policy-subcategory-settings-to-override", MinBuild: build1607},
		"LASA-WIN-V4-AUTH-0110": {Value: "536870912", Source: policyDoc + "network-security-minimum-session-security-for-ntlm-ssp-based-including-secure-rpc-clients", MinBuild: build1607},
		"LASA-WIN-V4-AUTH-0111": {Value: "536870912", Source: policyDoc + "network-security-minimum-session-security-for-ntlm-ssp-based-including-secure-rpc-servers", MinBuild: build1607},
		"LASA-WIN-V4-AUTH-0115": {Value: "0", Source: policyDoc + "network-security-allow-localsystem-null-session-fallback", MinBuild: build1607},
		"LASA-WIN-V4-AUTH-0122": {Value: "1", Source: policyDoc + "network-security-ldap-client-signing-requirements", MinBuild: build1607},
		"LASA-WIN-V4-REM-0266":  {Value: "1", Source: policyDoc + "network-access-restrict-anonymous-access-to-named-pipes-and-shares", MinBuild: build1607},
		"LASA-WIN-V4-REM-0273":  {Value: "0", Source: policyDoc + "microsoft-network-client-send-unencrypted-password-to-third-party-smb-servers", MinBuild: build1607},
		"LASA-WIN-V4-POL-0571":  {Value: "14", Source: lapsDoc},
		"LASA-WIN-V4-POL-0572":  {Value: "30", Source: lapsDoc},
		"LASA-WIN-V4-POL-0574":  {Value: "0", Source: lapsDoc},
		"LASA-WIN-V4-POL-0575":  {Value: "1", Source: lapsDoc},
		"LASA-WIN-V4-DEF-0012":  {Value: "0", Source: defenderDoc},
		"LASA-WIN-V4-DEF-0013":  {Value: "0", Source: defenderDoc},
		"LASA-WIN-V4-DEF-0014":  {Value: "0", Source: defenderDoc, MinBuild: build1607},
		"LASA-WIN-V4-DEF-0015":  {Value: "0", Source: defenderDoc, MinBuild: build1607},
		"LASA-WIN-V4-DEF-0017":  {Value: "0", Source: defenderDoc, MinBuild: build1607},
		"LASA-WIN-V4-DEF-0024":  {Value: "0", Source: defenderDoc, MinBuild: build1607},
		"LASA-WIN-V4-DEF-0025":  {Value: "1", Source: defenderDoc, MinBuild: build1607},
		"LASA-WIN-V4-DEF-0026":  {Value: "0", Source: defenderDoc, MinBuild: build1607},
		"LASA-WIN-V4-DEF-0027":  {Value: "0", Source: defenderDoc, MinBuild: build1607},
		"LASA-WIN-V4-DEF-0028":  {Value: "0", Source: defenderDoc, MinBuild: build1607},
		"LASA-WIN-V4-DEF-0048":  {Value: "0", Source: defenderDoc},
		"LASA-WIN-V4-DEF-0052":  {Value: "0", Source: defenderDoc},
		"LASA-WIN-V4-AUTH-0128": {Value: "1", Source: uacDoc, MinBuild: build1607},
		"LASA-WIN-V4-AUTH-0131": {Value: "0", Source: uacDoc, MinBuild: build1607},
		"LASA-WIN-V4-AUTH-0132": {Value: "1", Source: uacDoc, MinBuild: build1607},
		"LASA-WIN-V4-AUTH-0137": {Value: "0", Source: uacDoc, MinBuild: build1607},
		"LASA-WIN-V4-NET-0202":  {Value: "1", Source: tcpipDoc, MinBuild: build1607},
		"LASA-WIN-V4-NET-0203":  {Value: "1", Source: tcpipDoc, MinBuild: build1607},
		"LASA-WIN-V4-NET-0204":  {Value: "1", Source: tcpipDoc, MinBuild: build1607},
		"LASA-WIN-V4-NET-0205":  {Value: "1", Source: tcpipDoc, MinBuild: build1607},
		"LASA-WIN-V4-NET-0206":  {Value: "7200000", Source: tcpipDoc, MinBuild: build1607},
		"LASA-WIN-V4-REM-0262":  {Value: "0", Source: smbDoc, MinBuild: build1607},
		"LASA-WIN-V4-REM-0264":  {Value: "1", Source: smbDoc, MinBuild: build1607},
		"LASA-WIN-V4-REM-0265":  {Value: "1", Source: smbDoc, MinBuild: build1607},
	} {
		Defaults[id] = d
	}
}
