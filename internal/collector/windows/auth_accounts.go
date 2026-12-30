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

// AuthAccountsCollector collects read-only Windows account, UAC, LAPS, LSA,
// NTLM, WDigest, Kerberos, LDAP, CredSSP, and anonymous-access hardening
// posture directly from HKLM policy and system registry keys.
//
// Missing or access-denied registry values always emit domain.Unknown (never
// a fabricated passing default).
type AuthAccountsCollector struct {
	Provider winplat.SystemProvider
	HostID   string
	Now      func() time.Time
}

func (c AuthAccountsCollector) Descriptor() collector.Descriptor {
	return collector.Descriptor{
		ID:       "win-auth-accounts",
		Version:  "1",
		Features: []string{"win-accounts", "win-auth"},
	}
}

func (c AuthAccountsCollector) now() time.Time {
	if c.Now != nil {
		return c.Now().UTC()
	}
	return time.Now().UTC()
}

func (c AuthAccountsCollector) Collect(ctx context.Context) (b domain.Batch) {
	const cid = "win-auth-accounts"
	b = collector.Begin(cid, "Windows UAC, LAPS, LSA, NTLM, WDigest, Kerberos, LDAP, and anonymous-access registry posture")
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

	const (
		sysPolicies = `SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System`
		lsaKey      = `SYSTEM\CurrentControlSet\Control\Lsa`
		msv10Key    = `SYSTEM\CurrentControlSet\Control\Lsa\MSV1_0`
		wdigestKey  = `SYSTEM\CurrentControlSet\Control\SecurityProviders\WDigest`
		kerbPolKey  = `SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\Kerberos\Parameters`
		ldapKey     = `SYSTEM\CurrentControlSet\Services\LDAP`
		ntdsKey     = `SYSTEM\CurrentControlSet\Services\NTDS\Parameters`
		winlogonKey = `SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon`
		credsspKey  = `SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\CredSSP\Parameters`
	)

	// Detect whether host registry parents are genuinely readable so absent
	// optional policy values with documented insecure Windows defaults produce
	// honest FAIL observations instead of avoidable Unknowns, while empty
	// fixtures or access-denied hives remain strictly Unknown.
	sysPolReadable := parentKeyReadable(p, winplat.HKLM, sysPolicies)
	lsaReadable := parentKeyReadable(p, winplat.HKLM, lsaKey)
	msvReadable := parentKeyReadable(p, winplat.HKLM, msv10Key)
	productType, _, ptErr := readRegString(p, [][3]string{
		{winplat.HKLM, `SYSTEM\CurrentControlSet\Control\ProductOptions`, "ProductType"},
	})
	isDCKnown := ptErr == nil && productType != ""
	isDC := strings.EqualFold(strings.TrimSpace(productType), "LanmanNT")

	// --- Account & UAC Controls (win.acct.*) ---

	if v, src, err := readRegDWORD(p, [][3]string{{winplat.HKLM, lsaKey, "LimitBlankPasswordUse"}}); err == nil {
		recordObs(&b, obsBool(hostID, "win.acct.limit_blank_password_use", v == 1, src, cid, at))
	} else {
		recordObs(&b, obsUnknown(hostID, "win.acct.limit_blank_password_use", src, cid, "LimitBlankPasswordUse not observed", err, at))
	}

	if v, src, err := readRegDWORD(p, [][3]string{{winplat.HKLM, sysPolicies, "EnableLUA"}}); err == nil {
		recordObs(&b, obsBool(hostID, "win.acct.uac_enable_lua", v == 1, src, cid, at))
	} else {
		recordObs(&b, obsUnknown(hostID, "win.acct.uac_enable_lua", src, cid, "UAC EnableLUA not observed", err, at))
	}

	if v, src, err := readRegDWORD(p, [][3]string{{winplat.HKLM, sysPolicies, "ConsentPromptBehaviorAdmin"}}); err == nil {
		recordObs(&b, obsObserved(hostID, "win.acct.uac_consent_prompt_admin", strconv.FormatUint(uint64(v), 10), src, cid, at))
	} else {
		recordObs(&b, obsUnknown(hostID, "win.acct.uac_consent_prompt_admin", src, cid, "UAC ConsentPromptBehaviorAdmin not observed", err, at))
	}

	if v, src, err := readRegDWORD(p, [][3]string{{winplat.HKLM, sysPolicies, "PromptOnSecureDesktop"}}); err == nil {
		recordObs(&b, obsBool(hostID, "win.acct.uac_prompt_secure_desktop", v == 1, src, cid, at))
	} else {
		recordObs(&b, obsUnknown(hostID, "win.acct.uac_prompt_secure_desktop", src, cid, "UAC PromptOnSecureDesktop not observed", err, at))
	}

	if v, src, err := readRegDWORD(p, [][3]string{{winplat.HKLM, sysPolicies, "FilterAdministratorToken"}}); err == nil {
		recordObs(&b, obsBool(hostID, "win.acct.uac_filter_admin_token", v == 1, src, cid, at))
	} else if sysPolReadable && isNotExistError(err) {
		// Documented Windows default when FilterAdministratorToken is absent is 0 (insecure).
		recordObs(&b, obsBool(hostID, "win.acct.uac_filter_admin_token", false, src, cid, at))
	} else {
		recordObs(&b, obsUnknown(hostID, "win.acct.uac_filter_admin_token", src, cid, "UAC FilterAdministratorToken not observed", err, at))
	}

	if v, src, err := readRegDWORD(p, [][3]string{{winplat.HKLM, sysPolicies, "ValidateAdminCodeSignatures"}}); err == nil {
		recordObs(&b, obsBool(hostID, "win.acct.uac_validate_admin_signatures", v == 1, src, cid, at))
	} else if sysPolReadable && isNotExistError(err) {
		recordObs(&b, obsBool(hostID, "win.acct.uac_validate_admin_signatures", false, src, cid, at))
	} else {
		recordObs(&b, obsUnknown(hostID, "win.acct.uac_validate_admin_signatures", src, cid, "UAC ValidateAdminCodeSignatures not observed", err, at))
	}

	// Windows LAPS (native BackupDirectory > 0 or legacy AdmPwdEnabled == 1).
	if v, src, err := readRegDWORD(p, [][3]string{
		{winplat.HKLM, `SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\LAPS`, "BackupDirectory"},
		{winplat.HKLM, `SOFTWARE\Policies\Microsoft Services\AdmPwd`, "AdmPwdEnabled"},
	}); err == nil {
		recordObs(&b, obsBool(hostID, "win.acct.laps_enabled", v >= 1, src, cid, at))
	} else if sysPolReadable && isNotExistError(err) {
		recordObs(&b, obsBool(hostID, "win.acct.laps_enabled", false, src, cid, at))
	} else {
		recordObs(&b, obsUnknown(hostID, "win.acct.laps_enabled", src, cid, "Windows LAPS policy not observed", err, at))
	}

	if cancelled(ctx) {
		b.Coverage.Skipped++
		return b
	}

	// --- Authentication & Credential Protection Controls (win.auth.*) ---

	if v, src, err := readRegDWORD(p, [][3]string{{winplat.HKLM, lsaKey, "LmCompatibilityLevel"}}); err == nil {
		recordObs(&b, obsObserved(hostID, "win.auth.lm_compatibility_level", strconv.FormatUint(uint64(v), 10), src, cid, at))
	} else {
		recordObs(&b, obsUnknown(hostID, "win.auth.lm_compatibility_level", src, cid, "LmCompatibilityLevel not observed", err, at))
	}

	if v, src, err := readRegDWORD(p, [][3]string{{winplat.HKLM, lsaKey, "NoLMHash"}}); err == nil {
		recordObs(&b, obsBool(hostID, "win.auth.no_lm_hash", v == 1, src, cid, at))
	} else {
		recordObs(&b, obsUnknown(hostID, "win.auth.no_lm_hash", src, cid, "NoLMHash not observed", err, at))
	}

	if v, src, err := readRegDWORD(p, [][3]string{{winplat.HKLM, msv10Key, "RestrictSendingNTLMTraffic"}}); err == nil {
		recordObs(&b, obsObserved(hostID, "win.auth.restrict_sending_ntlm_traffic", strconv.FormatUint(uint64(v), 10), src, cid, at))
	} else if (msvReadable || lsaReadable) && isNotExistError(err) {
		recordObs(&b, obsObserved(hostID, "win.auth.restrict_sending_ntlm_traffic", "0", src, cid, at))
	} else {
		recordObs(&b, obsUnknown(hostID, "win.auth.restrict_sending_ntlm_traffic", src, cid, "RestrictSendingNTLMTraffic not observed", err, at))
	}

	if v, src, err := readRegDWORD(p, [][3]string{{winplat.HKLM, msv10Key, "RestrictReceivingNTLMTraffic"}}); err == nil {
		recordObs(&b, obsObserved(hostID, "win.auth.restrict_receiving_ntlm_traffic", strconv.FormatUint(uint64(v), 10), src, cid, at))
	} else if (msvReadable || lsaReadable) && isNotExistError(err) {
		recordObs(&b, obsObserved(hostID, "win.auth.restrict_receiving_ntlm_traffic", "0", src, cid, at))
	} else {
		recordObs(&b, obsUnknown(hostID, "win.auth.restrict_receiving_ntlm_traffic", src, cid, "RestrictReceivingNTLMTraffic not observed", err, at))
	}

	if v, src, err := readRegDWORD(p, [][3]string{{winplat.HKLM, wdigestKey, "UseLogonCredential"}}); err == nil {
		recordObs(&b, obsObserved(hostID, "win.auth.wdigest_use_logon_credential", strconv.FormatUint(uint64(v), 10), src, cid, at))
	} else {
		recordObs(&b, obsUnknown(hostID, "win.auth.wdigest_use_logon_credential", src, cid, "WDigest UseLogonCredential not observed", err, at))
	}

	if v, src, err := readRegDWORD(p, [][3]string{
		{winplat.HKLM, lsaKey, "RunAsPPL"},
		{winplat.HKLM, lsaKey, "RunAsPPLBoot"},
	}); err == nil {
		recordObs(&b, obsBool(hostID, "win.auth.lsa_run_as_ppl", v == 1 || v == 2, src, cid, at))
	} else if lsaReadable && isNotExistError(err) {
		recordObs(&b, obsBool(hostID, "win.auth.lsa_run_as_ppl", false, src, cid, at))
	} else {
		recordObs(&b, obsUnknown(hostID, "win.auth.lsa_run_as_ppl", src, cid, "LSA RunAsPPL not observed", err, at))
	}

	// Kerberos SupportedEncryptionTypes: AES128 (0x8) | AES256 (0x10) | Future (0x7FFFFFE0); reject DES (0x1|0x2) or RC4 (0x4).
	if v, src, err := readRegDWORD(p, [][3]string{{winplat.HKLM, kerbPolKey, "SupportedEncryptionTypes"}}); err == nil {
		aesPresent := (v & 0x18) != 0
		weakPresent := (v & 0x07) != 0
		recordObs(&b, obsBool(hostID, "win.auth.kerberos_aes_only", aesPresent && !weakPresent, src, cid, at))
	} else {
		recordObs(&b, obsUnknown(hostID, "win.auth.kerberos_aes_only", src, cid, "Kerberos SupportedEncryptionTypes not observed", err, at))
	}

	// NTLM minimum session security: require NTLMv2 session security (0x00080000) + 128-bit encryption (0x20000000) on both client and server.
	const minNTLMMask uint32 = 0x20080000
	clientSec, cSrc, cErr := readRegDWORD(p, [][3]string{{winplat.HKLM, msv10Key, "NTLMMinClientSec"}})
	serverSec, sSrc, sErr := readRegDWORD(p, [][3]string{{winplat.HKLM, msv10Key, "NTLMMinServerSec"}})
	if cErr == nil && sErr == nil {
		hardened := (clientSec&minNTLMMask) == minNTLMMask && (serverSec&minNTLMMask) == minNTLMMask
		recordObs(&b, obsBool(hostID, "win.auth.ntlm_min_session_sec_hardened", hardened, cSrc+"; "+sSrc, cid, at))
	} else if cErr == nil && (clientSec&minNTLMMask) != minNTLMMask {
		recordObs(&b, obsBool(hostID, "win.auth.ntlm_min_session_sec_hardened", false, cSrc, cid, at))
	} else if sErr == nil && (serverSec&minNTLMMask) != minNTLMMask {
		recordObs(&b, obsBool(hostID, "win.auth.ntlm_min_session_sec_hardened", false, sSrc, cid, at))
	} else {
		err := cErr
		if err == nil {
			err = sErr
		}
		recordObs(&b, obsUnknown(hostID, "win.auth.ntlm_min_session_sec_hardened", cSrc, cid, "NTLMMinClientSec/NTLMMinServerSec not both observed", err, at))
	}

	if v, src, err := readRegDWORD(p, [][3]string{{winplat.HKLM, ldapKey, "LDAPClientIntegrity"}}); err == nil {
		recordObs(&b, obsObserved(hostID, "win.auth.ldap_client_signing", strconv.FormatUint(uint64(v), 10), src, cid, at))
	} else {
		recordObs(&b, obsUnknown(hostID, "win.auth.ldap_client_signing", src, cid, "LDAPClientIntegrity not observed", err, at))
	}

	if v, src, err := readRegDWORD(p, [][3]string{{winplat.HKLM, ntdsKey, "LdapEnforceChannelBinding"}}); err == nil {
		recordObs(&b, obsBool(hostID, "win.auth.ldap_channel_binding_hardened", v >= 1, src, cid, at))
	} else if isDCKnown && !isDC && isNotExistError(err) {
		recordObs(&b, obsNA(hostID, "win.auth.ldap_channel_binding_hardened", "not_domain_controller", src, cid, at))
	} else {
		recordObs(&b, obsUnknown(hostID, "win.auth.ldap_channel_binding_hardened", src, cid, "LdapEnforceChannelBinding not observed", err, at))
	}

	if s, src, err := readRegString(p, [][3]string{{winplat.HKLM, winlogonKey, "CachedLogonsCount"}}); err == nil {
		if n, perr := strconv.Atoi(strings.TrimSpace(s)); perr == nil && n >= 0 {
			recordObs(&b, obsInt(hostID, "win.auth.cached_logons_count", n, src, cid, at))
		} else {
			recordObs(&b, obsUnknown(hostID, "win.auth.cached_logons_count", src, cid, "CachedLogonsCount value was not a valid integer", nil, at))
		}
	} else {
		recordObs(&b, obsUnknown(hostID, "win.auth.cached_logons_count", src, cid, "CachedLogonsCount not observed", err, at))
	}

	if v, src, err := readRegDWORD(p, [][3]string{{winplat.HKLM, lsaKey, "DisableDomainCreds"}}); err == nil {
		recordObs(&b, obsBool(hostID, "win.auth.disable_domain_creds", v == 1, src, cid, at))
	} else if lsaReadable && isNotExistError(err) {
		recordObs(&b, obsBool(hostID, "win.auth.disable_domain_creds", false, src, cid, at))
	} else {
		recordObs(&b, obsUnknown(hostID, "win.auth.disable_domain_creds", src, cid, "DisableDomainCreds not observed", err, at))
	}

	if v, src, err := readRegDWORD(p, [][3]string{{winplat.HKLM, lsaKey, "DisableRestrictedAdmin"}}); err == nil {
		// 0 means Restricted Admin mode is permitted (not disabled).
		recordObs(&b, obsBool(hostID, "win.auth.restricted_admin_or_rcg", v == 0, src, cid, at))
	} else {
		recordObs(&b, obsUnknown(hostID, "win.auth.restricted_admin_or_rcg", src, cid, "DisableRestrictedAdmin not observed", err, at))
	}

	if v, src, err := readRegDWORD(p, [][3]string{{winplat.HKLM, credsspKey, "AllowEncryptionOracle"}}); err == nil {
		recordObs(&b, obsObserved(hostID, "win.auth.credssp_oracle_remediation", strconv.FormatUint(uint64(v), 10), src, cid, at))
	} else {
		recordObs(&b, obsUnknown(hostID, "win.auth.credssp_oracle_remediation", src, cid, "CredSSP AllowEncryptionOracle not observed", err, at))
	}

	if v, src, err := readRegDWORD(p, [][3]string{{winplat.HKLM, lsaKey, "RestrictAnonymousSAM"}}); err == nil {
		recordObs(&b, obsBool(hostID, "win.auth.restrict_anonymous_sam", v == 1, src, cid, at))
	} else {
		recordObs(&b, obsUnknown(hostID, "win.auth.restrict_anonymous_sam", src, cid, "RestrictAnonymousSAM not observed", err, at))
	}

	if v, src, err := readRegDWORD(p, [][3]string{{winplat.HKLM, lsaKey, "RestrictAnonymous"}}); err == nil {
		recordObs(&b, obsBool(hostID, "win.auth.restrict_anonymous", v >= 1, src, cid, at))
	} else {
		recordObs(&b, obsUnknown(hostID, "win.auth.restrict_anonymous", src, cid, "RestrictAnonymous not observed", err, at))
	}

	if v, src, err := readRegDWORD(p, [][3]string{{winplat.HKLM, lsaKey, "TurnOffAnonymousBlock"}}); err == nil {
		recordObs(&b, obsBool(hostID, "win.auth.anonymous_sid_translation_disabled", v == 0, src, cid, at))
	} else {
		recordObs(&b, obsUnknown(hostID, "win.auth.anonymous_sid_translation_disabled", src, cid, "TurnOffAnonymousBlock not observed", err, at))
	}

	if v, src, err := readRegDWORD(p, [][3]string{{winplat.HKLM, lsaKey, "EveryoneIncludesAnonymous"}}); err == nil {
		recordObs(&b, obsBool(hostID, "win.auth.everyone_includes_anonymous_disabled", v == 0, src, cid, at))
	} else {
		recordObs(&b, obsUnknown(hostID, "win.auth.everyone_includes_anonymous_disabled", src, cid, "EveryoneIncludesAnonymous not observed", err, at))
	}

	return b
}
