//go:build linux

package hardening

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/jasonachkar/lasa/internal/controlspec"
	"github.com/jasonachkar/lasa/internal/domain"
	linux "github.com/jasonachkar/lasa/internal/platform/linux"
)

func TestV4CollectorLinuxFixture(t *testing.T) {
	tmp := t.TempDir()
	write := func(rel, body string, mode os.FileMode) {
		p := filepath.Join(tmp, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(body), mode); err != nil {
			t.Fatal(err)
		}
	}
	write("etc/modprobe.d/disable.conf", "install adfs /bin/false\n", 0o644)
	write("etc/ssh/sshd_config", "AllowTcpForwarding no\n", 0o644)
	write("proc/sys/kernel/core_pipe_limit", "4\n", 0o644)

	c := V4Collector{
		Root:     linux.FS{Root: tmp, Limit: 1 << 20},
		Proc:     linux.FS{Root: filepath.Join(tmp, "proc"), Limit: 1 << 20},
		RootPath: tmp,
		HostID:   "lnx-v4",
	}
	b := c.Collect(context.Background())
	if len(b.Observations) != len(controlspec.LinuxV4) {
		t.Fatalf("expected %d observations, got %d", len(controlspec.LinuxV4), len(b.Observations))
	}
	byKey := map[string]domain.Observation{}
	for _, o := range b.Observations {
		byKey[o.Key] = o
	}
	if o := byKey["lnx4.modprobe.adfs_disabled"]; o.State != domain.Observed || o.Value != "true" {
		t.Errorf("adfs_disabled got %+v", o)
	}
	if o := byKey["lnx4.sysctl.kernel.core_pipe_limit"]; o.State != domain.Observed || o.Value != "4" {
		t.Errorf("core_pipe_limit got %+v", o)
	}
}
