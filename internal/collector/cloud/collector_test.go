//go:build linux

package cloud

import (
	"context"
	"os"
	"testing"

	"github.com/jasonachkar/lasa/internal/domain"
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

type permDeniedFS struct{}

func (permDeniedFS) Read(string) ([]byte, error)               { return nil, os.ErrPermission }
func (permDeniedFS) Readlink(string) (string, error)           { return "", os.ErrPermission }
func (permDeniedFS) Names(string, int) ([]string, bool, error) { return nil, false, os.ErrPermission }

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

func TestParseCloudInitFlags(t *testing.T) {
	cases := []struct {
		name     string
		cfg      string
		wantSSH  bool
		wantSudo bool
	}{
		{
			name: "commented insecure directives ignored",
			cfg: `# ssh_pwauth: true
# disable_root: false
# sudo: ALL=(ALL) NOPASSWD: ALL
ssh_pwauth: false
disable_root: true
sudo: ["ALL=(ALL) NOPASSWD: /usr/bin/systemctl"]
`,
		},
		{
			name:    "whitespace and yes ssh_pwauth",
			cfg:     "ssh_pwauth:   yes # legacy\n",
			wantSSH: true,
		},
		{
			name:    "quoted disable_root no",
			cfg:     "disable_root: \"no\"\n",
			wantSSH: true,
		},
		{
			name:    "later override wins",
			cfg:     "ssh_pwauth: true\nssh_pwauth: false\n",
			wantSSH: false,
		},
		{
			name:     "nopasswd all with space",
			cfg:      "sudo: ALL=(ALL) NOPASSWD: ALL\n",
			wantSudo: true,
		},
		{
			name:     "nopasswd all in YAML list",
			cfg:      "sudo: [\"ALL=(ALL) NOPASSWD: /bin/ls, ALL\"]\n",
			wantSudo: true,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			gotSSH, gotSudo := parseCloudInitFlags([]byte(tc.cfg))
			if gotSSH != tc.wantSSH || gotSudo != tc.wantSudo {
				t.Fatalf("parseCloudInitFlags() = (%v, %v), want (%v, %v)", gotSSH, gotSudo, tc.wantSSH, tc.wantSudo)
			}
		})
	}
}

func TestParseWAAGENTAndGCPAgentConfigs(t *testing.T) {
	if parseWAAGENTAllowResetSysUser([]byte("# Provisioning.AllowResetSysUser=y\nProvisioning.AllowResetSysUser=n\n")) {
		t.Fatal("commented waagent directive should be ignored")
	}
	if !parseWAAGENTAllowResetSysUser([]byte("Provisioning.AllowResetSysUser = y # enabled\n")) {
		t.Fatal("expected whitespace-padded AllowResetSysUser = y to match")
	}
	if !parseWAAGENTAllowResetSysUser([]byte("Provisioning.AllowResetSysUser=yes\n")) {
		t.Fatal("expected AllowResetSysUser=yes to match")
	}
	if parseGCPOSLoginDisabled([]byte("; enable-oslogin = false\n# enable-oslogin=false\nenable-oslogin = true\n")) {
		t.Fatal("commented GCP oslogin directive should be ignored")
	}
	if !parseGCPOSLoginDisabled([]byte("enable-oslogin=false\n")) {
		t.Fatal("expected compact enable-oslogin=false to match")
	}
	if !parseGCPOSLoginDisabled([]byte("enable-oslogin = false # disabled\n")) {
		t.Fatal("expected spaced enable-oslogin = false to match")
	}
}

func TestCloudPermissionDeniedDMISuspendsObserved(t *testing.T) {
	c := Collector{
		Sys:    permDeniedFS{},
		HostID: "h-perm",
	}
	b := c.Collect(context.Background())
	if b.Coverage.Inconclusive != 1 || b.Coverage.Successful != 0 {
		t.Fatalf("expected 1 inconclusive / 0 successful, got %+v", b.Coverage)
	}
	var found bool
	for _, o := range b.Observations {
		if o.Key == "cloud.provider" {
			found = true
			if o.State != domain.Unknown || o.ReasonCode != domain.ReasonPermissionDenied {
				t.Fatalf("expected unknown/permission_denied, got state=%v reason=%v", o.State, o.ReasonCode)
			}
		}
	}
	if !found {
		t.Fatal("missing cloud.provider observation")
	}
}
