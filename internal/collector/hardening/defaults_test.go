//go:build linux

package hardening

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/jasonachkar/lasa/internal/domain"
	"github.com/jasonachkar/lasa/internal/platform/linux"
)

func collectFiles(t *testing.T, files map[string]string) map[string]domain.Observation {
	t.Helper()
	root := t.TempDir()
	for name, text := range files {
		path := filepath.Join(root, name)
		if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	got := map[string]domain.Observation{}
	for _, o := range (V4Collector{Root: linux.FS{Root: root}}).Collect(context.Background()).Observations {
		got[o.Key] = o
	}
	return got
}

func TestDocumentedDefaultsApplyOnlyWhenNothingSetsTheValue(t *testing.T) {
	absent := collectFiles(t, map[string]string{
		"etc/ssh/sshd_config": "Port 22\n",
		"etc/ldap/ldap.conf":  "BASE dc=example\n",
	})
	for key, want := range map[string]string{
		"lnx4.ssh.passwordauthentication": "yes",
		"lnx4.ssh.permitemptypasswords":   "no",
		"lnx4.cfg.ldap_conf.tls_reqcert":              "demand",
	} {
		if o := absent[key]; o.State != domain.Observed || o.Value != want || !o.Derived || len(o.Limitations) == 0 {
			t.Errorf("%s = %+v, want the documented default %q", key, o, want)
		}
	}
	set := collectFiles(t, map[string]string{
		"etc/krb5.conf":             "includedir /etc/krb5.conf.d/\n[libdefaults]\n",
		"etc/krb5.conf.d/weak.conf": "[libdefaults]\nallow_weak_crypto = true\n",
	})
	if o := set["lnx4.cfg.krb5_conf.allow_weak_crypto"]; o.Value != "true" || o.Derived {
		t.Errorf("allow_weak_crypto from krb5.conf.d = %+v", o)
	}
}
