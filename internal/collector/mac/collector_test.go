//go:build linux

package mac

import (
	"context"
	"io/fs"
	"testing"

	"github.com/jasonachkar/lasa/internal/domain"
)

type memReader struct {
	files map[string]string
}

func (m memReader) Read(p string) ([]byte, error) {
	if v, ok := m.files[p]; ok {
		return []byte(v), nil
	}
	return nil, fs.ErrNotExist
}
func (m memReader) Readlink(string) (string, error)           { return "", fs.ErrNotExist }
func (m memReader) Names(string, int) ([]string, bool, error) { return nil, false, fs.ErrNotExist }

func TestMACCollectorAppArmorAndUnconfinedListener(t *testing.T) {
	root := memReader{
		files: map[string]string{
			"sys/kernel/security/lsm":                "lockdown,capability,yama,apparmor",
			"sys/module/apparmor/parameters/enabled": "Y\n",
			"sys/kernel/security/apparmor/profiles":  "/usr/sbin/sshd (enforce)\n/usr/bin/custom (complain)\n",
			"proc/42/attr/current":                   "unconfined\n",
		},
	}
	procs := []domain.Process{{ID: "p42", PID: 42, Name: "nginx"}}
	socks := []domain.Socket{{State: "LISTEN", Address: "0.0.0.0", Port: 80, Owners: []string{"p42"}}}
	b := (Collector{Root: root, Processes: procs, Sockets: socks, HostID: "h1"}).Collect(context.Background())
	obs := map[string]domain.Observation{}
	for _, o := range b.Observations {
		obs[o.Key] = o
	}
	if obs["mac.enforcing"].Value != "1" || obs["mac.apparmor_profiles_enforce"].Value != "1" || obs["mac.apparmor_profiles_complain"].Value != "1" {
		t.Fatalf("unexpected AppArmor observations: %+v", obs)
	}
	if obs["mac.unconfined_listeners"].Value != "1" {
		t.Fatalf("expected 1 unconfined listener, got %+v", obs["mac.unconfined_listeners"])
	}
}

func TestIsUnconfinedMACLabel(t *testing.T) {
	cases := []struct {
		label string
		want  bool
	}{
		{"", true},
		{"unconfined\n", true},
		{"/usr/sbin/nginx (unconfined)", true},
		{"unconfined_u:unconfined_r:unconfined_t:s0", true},
		{"unconfined_u:unconfined_r:unconfined_t:s0-s0:c0.c1023", true},
		{"system_u:system_r:httpd_t:s0", false},
		{"system_u:system_r:my_unconfined_test_t:s0", false},
		{"/usr/sbin/sshd (enforce)", false},
	}
	for _, tc := range cases {
		if got := isUnconfinedMACLabel(tc.label); got != tc.want {
			t.Errorf("isUnconfinedMACLabel(%q) = %v, want %v", tc.label, got, tc.want)
		}
	}
}

type errReader struct {
	memReader
	errs map[string]error
}

func (e errReader) Read(p string) ([]byte, error) {
	if err, ok := e.errs[p]; ok {
		return nil, err
	}
	return e.memReader.Read(p)
}

func TestSELinuxConfigLastWinsCommentAndNonPermError(t *testing.T) {
	root := errReader{
		memReader: memReader{
			files: map[string]string{
				"etc/selinux/config": "SELINUX=disabled\nSELINUX=enforcing # production policy\n",
			},
		},
		errs: map[string]error{
			"sys/module/apparmor/parameters/enabled": fs.ErrInvalid,
			"sys/fs/selinux/enforce":                 fs.ErrInvalid,
		},
	}
	b := (Collector{Root: root, HostID: "h1"}).Collect(context.Background())

	var selinuxCfg []domain.Observation
	obs := map[string]domain.Observation{}
	for _, o := range b.Observations {
		obs[o.Key] = o
		if o.Key == "mac.selinux_config" {
			selinuxCfg = append(selinuxCfg, o)
		}
	}
	if len(selinuxCfg) != 1 || selinuxCfg[0].Value != "enforcing" {
		t.Fatalf("expected single mac.selinux_config=enforcing, got %+v", selinuxCfg)
	}
	if obs["mac.apparmor_enabled"].ErrorCode == "PERMISSION_DENIED" {
		t.Errorf("non-permission error on apparmor_enabled must not set PERMISSION_DENIED, got %+v", obs["mac.apparmor_enabled"])
	}
	if obs["mac.selinux_mode"].ErrorCode == "PERMISSION_DENIED" {
		t.Errorf("non-permission error on selinux/enforce must not set PERMISSION_DENIED, got %+v", obs["mac.selinux_mode"])
	}
}
