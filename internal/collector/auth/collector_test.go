//go:build linux

package auth

import (
	"context"
	"io/fs"
	"strings"
	"testing"

	"github.com/jasonachkar/lasa/internal/domain"
)

type memReader struct {
	files map[string]string
	dirs  map[string][]string
}

func (m memReader) Read(p string) ([]byte, error) {
	if v, ok := m.files[p]; ok {
		return []byte(v), nil
	}
	return nil, fs.ErrNotExist
}
func (m memReader) Readlink(string) (string, error) { return "", fs.ErrNotExist }
func (m memReader) Names(p string, limit int) ([]string, bool, error) {
	if d, ok := m.dirs[p]; ok {
		return d[:min(limit, len(d))], len(d) > limit, nil
	}
	return nil, false, fs.ErrNotExist
}

func TestAuthCollectorDetectsIssuesAndNeverExportsHashes(t *testing.T) {
	secretHash := "$6$SUPERSECRETSALT$NEVEREXPORTTHISHASH1234567890"
	root := memReader{
		files: map[string]string{
			"etc/passwd":                  "root:x:0:0:root:/root:/bin/bash\nbackdoor:x:0:0::/root:/bin/sh\nsvc:x:105:105::/nonexistent:/bin/bash\nalice:x:1000:1000::/home/alice:/bin/bash\nbob::1000:1001::/home/bob:/bin/bash\n",
			"etc/group":                   "root:x:0:\nsudo:x:27:alice\ndupgrp:x:27:bob\n",
			"etc/shadow":                  "root:" + secretHash + ":19000:0:99999:7:::\nalice::19000:0:99999:7:::\n",
			"etc/login.defs":              "PASS_MAX_DAYS 90\nPASS_MIN_DAYS 1\nUMASK 027\n",
			"etc/pam.d/common-auth":       "auth required pam_unix.so nullok\nauth required pam_faillock.so deny=5\n",
			"etc/pam.d/common-password":   "password requisite pam_pwquality.so retry=3\n",
			"etc/security/pwquality.conf": "minlen = 14\n",
		},
		dirs: map[string][]string{
			"etc/pam.d": {"common-auth", "common-password"},
		},
	}
	stat := func(path string) (uint32, uint32, uint32, error) {
		switch path {
		case "/etc/shadow":
			return 0o644, 0, 0, nil // world-readable shadow -> unsafe!
		case "/home/alice":
			return 0o777, 1000, 1000, nil // world-writable home -> unsafe!
		default:
			return 0o644, 0, 0, nil
		}
	}
	b := (Collector{Root: root, Stat: stat, HostID: "h1"}).Collect(context.Background())
	obs := map[string]domain.Observation{}
	for _, o := range b.Observations {
		if strings.Contains(o.Value, secretHash) || strings.Contains(o.Value, "SUPERSECRET") {
			t.Fatalf("password hash leaked into observation %+v!", o)
		}
		obs[o.Key] = o
	}
	if obs["auth.uid0_extra_accounts"].Value != "1" {
		t.Fatalf("expected 1 extra UID 0 account, got %+v", obs["auth.uid0_extra_accounts"])
	}
	if obs["auth.shadow_empty_passwords"].Value != "1" {
		t.Fatalf("expected 1 empty shadow password, got %+v", obs["auth.shadow_empty_passwords"])
	}
	if obs["auth.pam_nullok"].Value != "true" {
		t.Fatalf("expected pam_nullok=true, got %+v", obs["auth.pam_nullok"])
	}
	if obs["auth.pam_pwquality"].Value != "true" || obs["auth.pam_faillock"].Value != "true" {
		t.Fatalf("expected pwquality & faillock detected: %+v %+v", obs["auth.pam_pwquality"], obs["auth.pam_faillock"])
	}
}

func TestAuthCollectorPAMAndConfigCommentsAccuracy(t *testing.T) {
	root := memReader{
		files: map[string]string{
			"etc/login.defs":              "PASS_MAX_DAYS 90#days\nPASS_MIN_DAYS 1 # min\n",
			"etc/pam.d/common-auth":       "auth required pam_unix.so # nullok removed\nauth required pam_permit.so # pam_faillock.so disabled\n",
			"etc/pam.d/common-password":   "password requisite pam_unix.so # pam_pwquality.so disabled\n",
			"etc/pam.d/su":                "auth sufficient pam_rootok.so # pam_wheel.so commented\n",
			"etc/security/pwquality.conf": "MINLEN = 16 # CIS\n",
			"etc/security/faillock.conf":  "DENY = 5 # lockout\n",
		},
	}
	b := (Collector{Root: root, Stat: func(string) (uint32, uint32, uint32, error) { return 0o644, 0, 0, nil }, HostID: "h1"}).Collect(context.Background())
	obs := map[string]domain.Observation{}
	for _, o := range b.Observations {
		obs[o.Key] = o
	}
	if obs["auth.pass_max_days"].Value != "90" {
		t.Errorf("auth.pass_max_days = %q, want \"90\"", obs["auth.pass_max_days"].Value)
	}
	if obs["auth.pam_nullok"].Value != "false" {
		t.Errorf("auth.pam_nullok = %q, want \"false\"", obs["auth.pam_nullok"].Value)
	}
	if obs["auth.pam_pwquality"].Value != "false" {
		t.Errorf("auth.pam_pwquality = %q, want \"false\"", obs["auth.pam_pwquality"].Value)
	}
	if obs["auth.pam_faillock"].Value != "true" {
		t.Errorf("auth.pam_faillock = %q, want \"true\" (from faillock.conf DENY = 5 # lockout)", obs["auth.pam_faillock"].Value)
	}
	if obs["auth.pam_su_wheel"].Value != "false" {
		t.Errorf("auth.pam_su_wheel = %q, want \"false\"", obs["auth.pam_su_wheel"].Value)
	}
	if obs["auth.pwquality_minlen"].Value != "16" {
		t.Errorf("auth.pwquality_minlen = %q, want \"16\"", obs["auth.pwquality_minlen"].Value)
	}
}
