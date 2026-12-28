package domain

import (
	"regexp"
	"slices"
	"strings"
)

// RedactedValue is the canonical placeholder used when a sensitive observation
// value is replaced centrally prior to persistence, rendering, or export.
const RedactedValue = "[REDACTED]"

// PresenceConfigured and PresenceAbsent are non-sensitive presence states for
// credential-bearing directives (such as Redis requirepass).
const (
	PresenceConfigured = "configured"
	PresenceAbsent     = "absent"
)

// PresenceState returns a non-sensitive presence indicator without retaining
// raw secret material, reversible encodings, or unnecessary hashes.
func PresenceState(present bool) string {
	if present {
		return PresenceConfigured
	}
	return PresenceAbsent
}

// Only exact, known policy measurements are exempt. Matching substrings (for
// example "passwordauthentication.db_password") would allow a sensitive
// nested field to inherit an unrelated exception.
func policyMeasurement(k string) bool {
	switch k {
	case "auth.passwd_empty_field_accounts", "boot.grub_password_set", "cred.unsafe_secret_file_perms", "cred.unsafe_secret_file_perms_detail",
		"cred.unsafe_tls_private_keys", "cred.unsafe_tls_private_keys_detail", "fs.etc_passwd_backup.perm_valid", "lnx4.fmode.etc_passwd", "lnx4.fmode.etc_security_opasswd",
		"mac4.fmode.etc_master_passwd", "mac4.fmode.etc_passwd", "macos.accounts.etc_passwd_perm_valid", "macos.accounts.loginwindow.password_hints_enabled",
		"macos.accounts.screenlock.ask_password_delay_sec", "macos.browser.password_autofill_restricted", "macos.mdm.policy.password_managed",
		"macos.platform.efi.firmware_password_enabled", "macos.ssh.password_authentication", "macos.workloads.ssh.private_key_perm_issues",
		"ssh.password_authentication", "sudo.passwd_tries_bounded", "win.acct.laps_password_length", "win.acct.limit_blank_password_use",
		"win.acct.max_password_age_days", "win.acct.min_password_age_days", "win.acct.min_password_length", "win.acct.password_complexity",
		"win.acct.password_history_size", "win.acct.uac_filter_admin_token", "win.auth.local_account_token_filter_disabled", "win.auth.wdigest_use_logon_credential",
		"win.boot.credential_guard_running", "win.def.asr_lsass_credential_theft", "win.rem.openssh_password_auth_disabled", "win.rem.rdp_password_saving_disabled",
		"win.rem.rdp_prompt_password", "win.tls.weak_private_key_acls_count":
		return true
	}
	return false
}

// sensitiveKeyTokens match directive or observation keys that may contain
// raw credentials, tokens, private keys, or secrets.
var sensitiveKeyTokens = []string{
	"requirepass",
	"masterauth",
	"bindpw",
	"authtok",
	"passphrase",
	"private_key",
	"privatekey",
	"privkey",
	"api_key",
	"apikey",
	"access_key",
	"secret_key",
	"client_secret",
	"auth_token",
	"bearer_token",
	"session_token",
	"recovery_password",
	"recovery_key_value",
	"snmp_community",
	"community_string",
	"db_password",
	"ldap_password",
	"smtp_password",
	"wifi_psk",
	"wpa_psk",
	"shared_secret",
	"signing_secret",
	"webhook_secret",
	"password_value",
	"secret_value",
	"token_value",
}

// Discard the whole field on a match. Trying to find the end of an unknown
// credential syntax can leave a quoted suffix or multi-line key in a report.
var sensitivePattern = regexp.MustCompile(`(?i)\b(?:requirepass|masterauth|bindpw|passphrase|password|api[_-]?key|client[_-]?secret|access[_-]?key|secret[_-]?key|auth[_-]?token|session[_-]?token|bearer)["']?\s*[=:]\s*\S|\bbearer\s+\S|[a-z][a-z0-9+.-]*://[^/\s@]+@|-----BEGIN (?:[A-Z0-9]+ )*PRIVATE KEY-----|\b(?:gh[pousr]_[a-z0-9]{20,}|AKIA[0-9A-Z]{16}|sk-[A-Za-z0-9_\-]{20,})\b`)

// nonSecretProseWords are English documentation tokens allowed immediately after
// space-separated directives like "requirepass configured" or "requirepass presence".
var nonSecretProseWords = map[string]bool{
	"configured": true, "absent": true, "present": true, "presence": true,
	"missing": true, "enabled": true, "disabled": true, "required": true,
	"value": true, "directive": true, "setting": true, "settings": true,
	"must": true, "should": true, "is": true, "in": true, "or": true, "and": true,
	"not": true, "to": true, "for": true, "from": true, "with": true, "without": true,
	"policy": true, "check": true, "checks": true, "password": true, "auth": true,
}

var spaceDirectiveRE = regexp.MustCompile(`(?i)\b(?:requirepass|masterauth|bindpw)\s+(\S+)`)

var keySeparators = strings.NewReplacer("-", "_", ".", "_")

// IsSensitiveKey reports whether a directive could contain a credential.
func IsSensitiveKey(key string) bool {
	k := strings.ToLower(strings.TrimSpace(key))
	if k == "" || policyMeasurement(k) {
		return false
	}
	if strings.ContainsAny(k, "-.") {
		k = keySeparators.Replace(k)
	}
	for _, tok := range sensitiveKeyTokens {
		if strings.Contains(k, tok) {
			return true
		}
	}
	for _, p := range strings.FieldsFunc(k, func(r rune) bool { return r == '_' || r == '/' || r == '\\' || r == ' ' }) {
		switch p {
		case "password", "passwd", "secret", "token", "apikey", "bindpw", "requirepass", "masterauth", "passphrase", "credential", "psk":
			return true
		}
	}
	return false
}

func ContainsSensitivePattern(s string) bool {
	if s == "" {
		return false
	}
	if sensitivePattern.MatchString(s) {
		return true
	}
	for {
		loc := spaceDirectiveRE.FindStringSubmatchIndex(s)
		if loc == nil {
			return false
		}
		if !nonSecretProseWords[strings.ToLower(s[loc[2]:loc[3]])] {
			return true
		}
		s = s[loc[1]:]
	}
}

func ScrubText(s string) string {
	if ContainsSensitivePattern(s) {
		return RedactedValue
	}
	return s
}

// GitHelperKey contains one category, never a command or its arguments.
const GitHelperKey = "macos.workloads.git.credential_helper"

// IsGitHelperClass validates the serialized categories used by the collector.
func IsGitHelperClass(v string) bool {
	switch v {
	case "none", "store", "osxkeychain", "cache", "manager", "manager-core", "multiple":
		return true
	}
	return false
}

// SanitizeObservation never promotes an imported credential value into usable
// evidence. Presence remains visible for historical reports only.
func SanitizeObservation(o *Observation) {
	if o == nil {
		return
	}
	original := o.Value
	if IsSensitiveKey(o.Key) && !(o.Key == GitHelperKey && IsGitHelperClass(o.Value)) {
		switch o.Value {
		case "", PresenceConfigured, PresenceAbsent, "true", "false", "0", "1", RedactedValue:
		default:
			o.Value = PresenceConfigured
		}
	} else {
		o.Value = ScrubText(o.Value)
	}
	if original != o.Value {
		o.Redacted = true
		o.State = Unknown
		o.ReasonCode = ReasonMissingEvidence
		o.Confidence = "unknown"
	}
	o.Limitations = scrubStrings(o.Limitations)
}

func scrubStrings(in []string) []string {
	var out []string
	for i, str := range in {
		if v := ScrubText(str); v != str {
			if out == nil {
				out = slices.Clone(in)
			}
			out[i] = v
		}
	}
	if out == nil {
		return in
	}
	return out
}
