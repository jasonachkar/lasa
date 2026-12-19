//go:build linux

package cloud

import (
	"context"
	"os"
	"testing"
)

type fakeFS map[string][]byte

func (f fakeFS) Read(p string) ([]byte, error) {
	if b, ok := f[p]; ok {
		return b, nil
	}
	return nil, os.ErrNotExist
}
func (f fakeFS) Readlink(string) (string, error)           { return "", os.ErrNotExist }
func (f fakeFS) Names(string, int) ([]string, bool, error) { return nil, false, os.ErrNotExist }

func TestCloudLocalOnlyDetection(t *testing.T) {
	c := Collector{
		Sys:    fakeFS{"class/dmi/id/sys_vendor": []byte("Amazon EC2\n")},
		Root:   fakeFS{"etc/cloud/cloud.cfg": []byte("ssh_pwauth: true\ndisable_root: false\n")},
		HostID: "h-cld",
	}
	b := c.Collect(context.Background())
	got := map[string]string{}
	for _, o := range b.Observations {
		got[o.Key] = o.Value
	}
	if got["cloud.provider"] != "aws" {
		t.Fatalf("expected aws, got %q", got["cloud.provider"])
	}
	if got["cloud.cloud_init_insecure_ssh"] != "1" {
		t.Fatalf("expected insecure cloud-init ssh=1, got %q", got["cloud.cloud_init_insecure_ssh"])
	}
}
