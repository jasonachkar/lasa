package domain

import (
	"regexp"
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

// safePolicyTokens lists policy booleans, counters, or non-secret configuration
// names that contain words like "password" or "key" but never hold secret values.
var safePolicyTokens = []string{
	"passwordauthentication",
	"passwordhints",
	"passwordlength",
	"passwordmanagerenabled",
	"passwordexpirywarning",
	"passwordcomplexity",
	"passwordhistorysize",
	"passwordage",
	"allowpassword",
	"askforpassword",
	"importsavedpasswords",
	"permitemptypasswords",
	"kerberosorlocalpasswd",
	"gssapikeyexchange",
	"allowcloudkeychainsync",
	"encryptcertpayloaduuid",
	"prefkeyservicesenabled",
	"urlkeyed",
	"visiblepw",
	"pwfeedback",
	"verifypw",
	"ssh_pwauth",
	"pass_max_",
	"pass_min_",
	"pass_warn_",
	"cache_credentials",
	"use_fully_qualified_names",
	"authorizedkeysfile",
	"authorizedkeyscommand",
	"pubkeyauthentication",
	"hostkeyalgorithms",
	"pubkeyaccepted",
	"ignoreuserknownhosts",
	"strictmodes",
	"server_tokens",
	"etc_passwd",
	"etc_security_opasswd",
	"credentialguard",
	"credentials_delegation",
	"enablevirtualizationbasedsecurity",
	"limitblankpassworduse",
	"minimumpasswordlength",
	"maximumpasswordage",
	"minimumpasswordage",
	"passwordmustmeetcomplexity",
	"clearTextPassword",
	"cleartextpassword",
	"disabledomaincreds",
	"donotstorelanmanagerhash",
	"lmcompatibilitylevel",
	"restrictnullsessaccess",
	"enableguestaccount",
	"disableguestaccount",
	"recoverykeyescrow",
	"recoverykeybackup",
	"osrecoverypassword",
	"osrecoverykey",
	"fdvrecoverypassword",
	"rdvrecoverypassword",
	"requireactivedirectorybackup",
	"oshiderecoverypage",
	"keyrotation",
	"keylength",
	"keysize",
	"usefipscompliantalgorithms",
	"signed_count",
	"unsigned_count",
	"keys_count",
	"token_elevation",
	"tokencount",
	"require_auth",
	"auth_required",
	"auth_method",
	"auth_mechanism",
	"pam_pwquality",
	"pwquality",
	"passwdqc",
	"password_policy",
	"password_present",
	"requirepass_present",
	"acl_configured",
	"encryption_method",
	"has_tpm_protector",
	"tpm_protector",
	"log_unkfail_enab",
	"compact_unevictable_allowed",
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

// sensitiveValuePatterns catch well-known secret formats or key=value pairs
// accidentally passed into observation values, findings, or diagnostics.
var sensitiveValuePatterns = []*regexp.Regexp{
	regexp.MustCompile(`(?i)\b(requirepass|masterauth|bindpw|passphrase|api[_-]?key|client[_-]?secret|access[_-]?key|secret[_-]?key|auth[_-]?token|bearer)\s*[=:]\s*["']?[^\s"']{4,}`),
	regexp.MustCompile(`(?i)\b(requirepass|masterauth|bindpw)\s+["']?[^\s"']{4,}`),
	regexp.MustCompile(`(?i)\bbearer\s+[A-Za-z0-9._\-+/=]{16,}`),
	regexp.MustCompile(`-----BEGIN\s+(?:RSA\s+|EC\s+|DSA\s+|OPENSSH\s+|ENCRYPTED\s+)?PRIVATE\s+KEY-----`),
	regexp.MustCompile(`\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b`),
	regexp.MustCompile(`\bAKIA[0-9A-Z]{16}\b`),
	regexp.MustCompile(`\bsk-[A-Za-z0-9_\-]{20,}\b`),
}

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

var spaceDirectiveRE = regexp.MustCompile(`(?i)\b(requirepass|masterauth|bindpw)\s+["']?([^\s"']{4,})["']?`)

// IsSensitiveKey reports whether an observation key or config directive name
// can hold a raw credential/secret value (excluding safe policy booleans/counts).
func IsSensitiveKey(key string) bool {
	k := strings.ToLower(strings.TrimSpace(key))
	if k == "" {
		return false
	}
	// Exact presence markers are never sensitive values.
	if strings.HasSuffix(k, ".present") || strings.HasSuffix(k, "_present") || strings.HasSuffix(k, ".configured") {
		return false
	}
	for _, safe := range safePolicyTokens {
		if strings.Contains(k, strings.ToLower(safe)) {
			return false
		}
	}
	for _, tok := range sensitiveKeyTokens {
		if strings.Contains(k, tok) {
			return true
		}
	}
	// Catch standalone directive names such as "password", "passwd", "secret", "token".
	parts := strings.FieldsFunc(k, func(r rune) bool {
		return r == '.' || r == '_' || r == '-' || r == '/' || r == '\\' || r == ' '
	})
	for _, p := range parts {
		switch p {
		case "password", "passwd", "secret", "token", "apikey", "bindpw", "requirepass", "masterauth", "passphrase", "credential":
			return true
		}
	}
	return false
}

// ContainsSensitivePattern reports whether free-form text matches a known secret
// or credential assignment pattern.
func ContainsSensitivePattern(s string) bool {
	if s == "" {
		return false
	}
	for _, m := range spaceDirectiveRE.FindAllStringSubmatch(s, -1) {
		if len(m) >= 3 && !nonSecretProseWords[strings.ToLower(m[2])] {
			return true
		}
	}
	for i, re := range sensitiveValuePatterns {
		if i == 1 {
			continue // handled prose-aware above
		}
		if re.MatchString(s) {
			return true
		}
	}
	return false
}

// ScrubText replaces sensitive secret patterns in free-form strings without
// retaining raw credential values.
func ScrubText(s string) string {
	if s == "" {
		return s
	}
	out := spaceDirectiveRE.ReplaceAllStringFunc(s, func(match string) string {
		m := spaceDirectiveRE.FindStringSubmatch(match)
		if len(m) >= 3 && nonSecretProseWords[strings.ToLower(m[2])] {
			return match
		}
		return m[1] + " " + RedactedValue
	})
	for i, re := range sensitiveValuePatterns {
		if i == 1 {
			continue
		}
		out = re.ReplaceAllString(out, RedactedValue)
	}
	return out
}

// SanitizeObservation enforces centralized non-leakage on an observation.
// For sensitive keys, raw non-presence values are replaced with PresenceConfigured
// (never retaining raw text or reversible encodings/hashes) and marked Redacted.
func SanitizeObservation(o *Observation) {
	if o == nil {
		return
	}
	if IsSensitiveKey(o.Key) {
		switch strings.ToLower(strings.TrimSpace(o.Value)) {
		case "", PresenceConfigured, PresenceAbsent, "true", "false", "0", "1", RedactedValue:
			// Already a non-sensitive state/boolean.
		default:
			o.Value = PresenceConfigured
			o.Redacted = true
		}
	} else if ContainsSensitivePattern(o.Value) {
		o.Value = ScrubText(o.Value)
		o.Redacted = true
	}
	for i := range o.Limitations {
		o.Limitations[i] = ScrubText(o.Limitations[i])
	}
}

func sanitizeObservations(in []Observation) []Observation {
	if len(in) == 0 {
		return in
	}
	obs := append([]Observation(nil), in...)
	for i := range obs {
		obs[i].Limitations = append([]string(nil), obs[i].Limitations...)
		SanitizeObservation(&obs[i])
	}
	return obs
}

// SanitizeSnapshot returns a sanitized shallow-cloned Snapshot suitable for
// persistence, rendering, or external export without mutating caller slices
// containing sensitive values.
func SanitizeSnapshot(s Snapshot) Snapshot {
	s.Observations = sanitizeObservations(s.Observations)
	s.HistoricalObservations = sanitizeObservations(s.HistoricalObservations)
	if len(s.Findings) > 0 {
		fs := make([]Finding, len(s.Findings))
		copy(fs, s.Findings)
		for i := range fs {
			fs[i].Description = ScrubText(fs[i].Description)
			fs[i].Title = ScrubText(fs[i].Title)
			fs[i].Remediation = ScrubText(fs[i].Remediation)
			if len(fs[i].Warnings) > 0 {
				w := append([]string(nil), fs[i].Warnings...)
				for j := range w {
					w[j] = ScrubText(w[j])
				}
				fs[i].Warnings = w
			}
		}
		s.Findings = fs
	}
	if len(s.Diagnostics) > 0 {
		ds := make([]Diagnostic, len(s.Diagnostics))
		copy(ds, s.Diagnostics)
		for i := range ds {
			ds[i].Cause = ScrubText(ds[i].Cause)
			ds[i].Impact = ScrubText(ds[i].Impact)
			ds[i].Remediation = ScrubText(ds[i].Remediation)
		}
		s.Diagnostics = ds
	}
	if len(s.ControlResults) > 0 {
		crs := make([]ControlResult, len(s.ControlResults))
		copy(crs, s.ControlResults)
		for i := range crs {
			crs[i].Actual = ScrubText(crs[i].Actual)
			crs[i].Reason = ScrubText(crs[i].Reason)
			if len(crs[i].Limitations) > 0 {
				lims := append([]string(nil), crs[i].Limitations...)
				for j := range lims {
					lims[j] = ScrubText(lims[j])
				}
				crs[i].Limitations = lims
			}
		}
		s.ControlResults = crs
	}
	return s
}
