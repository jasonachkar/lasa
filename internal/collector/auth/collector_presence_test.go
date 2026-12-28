//go:build linux

package auth

import (
	"context"
	"os"
	"testing"

	"github.com/jasonachkar/lasa/internal/domain"
)

type permAuthFS struct {
	files map[string][]byte
	deny  map[string]bool
}

func (f permAuthFS) Read(p string) ([]byte, error) {
	if f.deny[p] {
		return nil, os.ErrPermission
	}
	if b, ok := f.files[p]; ok {
		return b, nil
	}
	return nil, os.ErrNotExist
}
func (f permAuthFS) Readlink(string) (string, error) { return "", os.ErrNotExist }
func (f permAuthFS) Names(string, int) ([]string, bool, error) {
	return nil, false, os.ErrNotExist
}

func TestAuthCollectorEmitsDirectoryServiceAbsenceAndKeepsPermissionUnknown(t *testing.T) {
	absent := Collector{Root: permAuthFS{files: map[string][]byte{}}, HostID: "h-auth", Stat: func(string) (uint32, uint32, uint32, error) {
		return 0, 0, 0, os.ErrNotExist
	}}
	got := map[string]domain.Observation{}
	for _, o := range absent.Collect(context.Background()).Observations {
		got[o.Key] = o
	}
	for _, key := range []string{"auth.sssd_present", "auth.krb5_present", "auth.ldap_present"} {
		o, ok := got[key]
		if !ok || o.State != domain.Observed || o.Value != "0" {
			t.Fatalf("confirmed absence must emit %s=0, got %+v", key, o)
		}
	}

	denied := Collector{
		Root: permAuthFS{
			files: map[string][]byte{},
			deny:  map[string]bool{"etc/sssd/sssd.conf": true, "etc/krb5.conf": true, "etc/ldap/ldap.conf": true, "etc/openldap/ldap.conf": true},
		},
		HostID: "h-auth",
		Stat: func(p string) (uint32, uint32, uint32, error) {
			if p == "/etc/krb5.keytab" {
				return 0, 0, 0, os.ErrPermission
			}
			return 0, 0, 0, os.ErrNotExist
		},
	}
	got = map[string]domain.Observation{}
	for _, o := range denied.Collect(context.Background()).Observations {
		got[o.Key] = o
	}
	for _, key := range []string{"auth.sssd_present", "auth.krb5_present", "auth.ldap_present"} {
		o, ok := got[key]
		if !ok || o.State != domain.Unknown || o.Value == "0" {
			t.Fatalf("permission-denied %s must stay UNKNOWN, got %+v", key, o)
		}
	}
}
