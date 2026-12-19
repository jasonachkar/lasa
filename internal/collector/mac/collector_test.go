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
