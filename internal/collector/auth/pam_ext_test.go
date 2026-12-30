//go:build linux

package auth

import (
	"context"
	"os"
	"testing"
)

type fakeAuthFS map[string][]byte

func (f fakeAuthFS) Read(p string) ([]byte, error) {
	if b, ok := f[p]; ok {
		return b, nil
	}
	return nil, os.ErrNotExist
}
func (f fakeAuthFS) Readlink(string) (string, error) { return "", os.ErrNotExist }
func (f fakeAuthFS) Names(string, int) ([]string, bool, error) {
	return nil, false, os.ErrNotExist
}

func TestRecursivePAMStackAndSSSDExtensions(t *testing.T) {
	fs := fakeAuthFS{
		"etc/pam.d/sshd":        []byte("@include common-auth\n"),
		"etc/pam.d/common-auth": []byte("auth required pam_unix.so nullok\nauth required pam_u2f.so\n"),
		"etc/pam.d/su":          []byte("auth required pam_wheel.so use_uid\n"),
		"etc/sssd/sssd.conf":    []byte("[domain/corp]\nldap_tls_reqcert = never\n"),
	}
	statFn := func(p string) (uint32, uint32, uint32, error) {
		switch p {
		case "/etc/krb5.keytab":
			return 0o100644, 0, 0, nil // world-readable keytab!
		case "/etc/skel":
			return 0o040777, 0, 0, nil // world-writable skel!
		default:
			return 0, 0, 0, os.ErrNotExist
		}
	}
	c := Collector{Root: fs, Stat: statFn, HostID: "h-auth"}
	b := c.Collect(context.Background())

	got := map[string]string{}
	for _, o := range b.Observations {
		got[o.Key] = o.Value
	}
	want := map[string]string{
		"auth.pam_nullok_present":       "1",
		"auth.pam_mfa_configured":       "1",
		"auth.pam_su_wheel_restricted":  "1",
		"auth.sssd_ldap_tls_weak":       "1",
		"auth.krb5_keytab_unsafe_perms": "1",
		"auth.skel_unsafe_perms":        "1",
	}
	for k, w := range want {
		if got[k] != w {
			t.Errorf("key %s = %q, want %q", k, got[k], w)
		}
	}
}

func TestPAMCommentedNullokAndMultiDomainSSSD(t *testing.T) {
	fs := fakeAuthFS{
		"etc/pam.d/common-auth": []byte("auth required pam_unix.so # nullok disabled\n"),
		"etc/sssd/sssd.conf": []byte(
			"[domain/legacy]\nldap_tls_reqcert = never # legacy\n" +
				"[domain/modern]\nldap_tls_reqcert = demand\n",
		),
	}
	statFn := func(string) (uint32, uint32, uint32, error) { return 0, 0, 0, os.ErrNotExist }
	b := (Collector{Root: fs, Stat: statFn, HostID: "h-auth2"}).Collect(context.Background())
	got := map[string]string{}
	for _, o := range b.Observations {
		got[o.Key] = o.Value
	}
	if got["auth.pam_nullok_present"] != "0" {
		t.Errorf("commented nullok must not trigger auth.pam_nullok_present=1, got %q", got["auth.pam_nullok_present"])
	}
	if got["auth.sssd_ldap_tls_weak"] != "1" {
		t.Errorf("insecure first SSSD domain must set auth.sssd_ldap_tls_weak=1, got %q", got["auth.sssd_ldap_tls_weak"])
	}
}

func TestPAMBracketedControlFlags(t *testing.T) {
	fs := fakeAuthFS{
		"etc/pam.d/common-auth": []byte(
			"auth [success=1 default=ignore] pam_u2f.so nouserok\n" +
				"auth [default=1 ignore=ignore success=ok] pam_unix.so nullok\n",
		),
		"etc/pam.d/su": []byte("auth [default=bad success=ok] pam_wheel.so use_uid\n"),
	}
	statFn := func(string) (uint32, uint32, uint32, error) { return 0, 0, 0, os.ErrNotExist }
	b := (Collector{Root: fs, Stat: statFn, HostID: "h-pam-brk"}).Collect(context.Background())
	got := map[string]string{}
	for _, o := range b.Observations {
		got[o.Key] = o.Value
	}
	for k, w := range map[string]string{
		"auth.pam_mfa_configured":      "1",
		"auth.pam_mfa_modules":         "pam_u2f.so",
		"auth.pam_nullok_present":      "1",
		"auth.pam_su_wheel_restricted": "1",
	} {
		if got[k] != w {
			t.Errorf("%s = %q, want %q", k, got[k], w)
		}
	}
}
