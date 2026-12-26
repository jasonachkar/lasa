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

func TestV4CollectorLinuxFixtureAndEffectiveSemantics(t *testing.T) {
	const synthSecret = "LASA_SYNTH_REDIS_SECRET_9f8e7d6c"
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
	// adfs: install /bin/false (truly blocked)
	// cramfs: blacklist only (MUST NOT report true)
	// freevxfs: install /bin/false BUT currently loaded in /proc/modules (MUST report false)
	write("etc/modprobe.d/disable.conf", "install adfs /bin/false\nblacklist cramfs\ninstall freevxfs /bin/false\n", 0o644)
	write("proc/modules", "freevxfs 16384 0 - Live 0x0000000000000000\n", 0o444)
	// OpenSSH: first-match-wins + Match block isolation
	write("etc/ssh/sshd_config", "Include /etc/ssh/sshd_config.d/*.conf\nAllowTcpForwarding yes\nMatch User admin\n\tAllowTcpForwarding no\n", 0o644)
	write("etc/ssh/sshd_config.d/01-hardening.conf", "AllowTcpForwarding no\n", 0o644)
	// Redis requirepass: MUST emit "configured", NEVER the raw secret!
	write("etc/redis/redis.conf", "requirepass "+synthSecret+"\n", 0o640)
	write("proc/sys/kernel/core_pipe_limit", "4\n", 0o644)

	c := V4Collector{
		Root:   linux.FS{Root: tmp, Limit: 1 << 20},
		Proc:   linux.FS{Root: filepath.Join(tmp, "proc"), Limit: 1 << 20},
		HostID: "lnx-v4",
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
		t.Errorf("adfs_disabled (install /bin/false, unloaded) got %+v", o)
	}
	if o := byKey["lnx4.modprobe.cramfs_disabled"]; o.State != domain.Unknown || o.ReasonCode != domain.ReasonPartialEvidence {
		t.Errorf("cramfs_disabled (blacklist only) must be Unknown(PARTIAL_EVIDENCE), got %+v", o)
	}
	if o := byKey["lnx4.modprobe.freevxfs_disabled"]; o.State != domain.Observed || o.Value != "false" {
		t.Errorf("freevxfs_disabled (loaded in /proc/modules) must be false, got %+v", o)
	}
	if o := byKey["lnx4.ssh.allowtcpforwarding"]; o.State != domain.Observed || o.Value != "no" {
		t.Errorf("ssh Include first-match-wins failed: got %+v", o)
	}
	if o := byKey["lnx4.cfg.redis_conf.requirepass"]; o.State != domain.Observed || o.Value != domain.PresenceConfigured {
		t.Errorf("redis requirepass must emit %q only, got %+v", domain.PresenceConfigured, o)
	}
	for _, o := range b.Observations {
		if o.Value == synthSecret {
			t.Fatalf("SECURITY REGRESSION: raw secret emitted in %s", o.Key)
		}
	}
	if o := byKey["lnx4.sysctl.kernel.core_pipe_limit"]; o.State != domain.Observed || o.Value != "4" {
		t.Errorf("core_pipe_limit got %+v", o)
	}
}
