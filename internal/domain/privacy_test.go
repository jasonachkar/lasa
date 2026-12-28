package domain

import (
	"strings"
	"testing"
	"time"
)

func TestSensitiveCredentialFieldsFailClosed(t *testing.T) {
	for _, key := range []string{"api_key", "client-secret", "masterauth", "proxy.auth_token", "passwordauthentication.db_password", "backup.requirepass_present", "wifi.psk", "bindpw", "redis.requirepass.configured", "snmp.community_string"} {
		o := Fact("host", key, "FixtureCredential238761", "config", "collector", Observed, time.Unix(3, 0))
		SanitizeObservation(&o)
		if strings.Contains(o.Value, "FixtureCredential") || !o.Redacted || o.State == Observed {
			t.Errorf("raw credential for %s retained or became evidence", key)
		}
	}
	for _, v := range []string{"api_key=\"short long value\"", "client-secret: abc", "bindpw 'abc def'", "requirepass aa", "masterauth abc", "Authorization: Bearer short", "https://service:abc@internal.invalid/", "password='abc def'", "-----BEGIN PRIVATE " + "KEY-----\nabc\n-----END PRIVATE " + "KEY-----"} {
		if got := ScrubText(v); got == v || strings.Contains(got, "short") || strings.Contains(got, "def") || strings.Contains(got, "long") || strings.Contains(got, "abc") || got != ScrubText(got) {
			t.Error("incomplete or unstable text redaction")
		}
	}
}

func TestSanitizeManifestOnlyWhenChanged(t *testing.T) {
	for _, v := range []string{"benign", "api_key=FixtureCredential238761"} {
		s := Snapshot{EvidenceManifest: &EvidenceManifest{Schema: "test"}, Diagnostics: []Diagnostic{{Cause: v}}}
		if (SanitizeSnapshot(s).EvidenceManifest != nil) != (v == "benign") {
			t.Errorf("incorrect manifest handling for diagnostic")
		}
	}
}

func TestPolicyEvidenceIsNotReplacedWithPresence(t *testing.T) {
	for key, value := range map[string]string{"macos.ssh.password_authentication": "no", "ssh.password_authentication": "yes", "win.acct.min_password_length": "12", "win.tls.weak_private_key_acls_count": "2", "mac4.fmode.etc_master_passwd": "0600", "macos.workloads.ssh.private_key_perm_issues": "3", "auth.passwd_empty_field_accounts": "8"} {
		o := Observation{Key: key, Value: value, State: Observed}
		SanitizeObservation(&o)
		if o.Redacted || o.Value != value {
			t.Errorf("policy observation %s lost its value", key)
		}
	}
}
