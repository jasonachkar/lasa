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
