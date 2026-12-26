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
	// affs: blacklist only (MUST NOT report true)
	// befs: install /bin/false BUT currently loaded in /proc/modules (MUST report false)
	write("etc/modprobe.d/disable.conf", "install adfs /bin/false\nblacklist affs\ninstall befs /bin/false\n", 0o644)
	write("proc/modules", "befs 16384 0 - Live 0x0000000000000000\n", 0o444)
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
	if o := byKey["lnx4.modprobe.affs_disabled"]; o.State != domain.Unknown || o.ReasonCode != domain.ReasonPartialEvidence {
		t.Errorf("affs_disabled (blacklist only) must be Unknown(PARTIAL_EVIDENCE), got %+v", o)
	}
	if o := byKey["lnx4.modprobe.befs_disabled"]; o.State != domain.Observed || o.Value != "false" {
		t.Errorf("befs_disabled (loaded in /proc/modules) must be false, got %+v", o)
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

func TestLinuxConfigTextAloneDoesNotEstablishEffectiveEnforcement(t *testing.T) {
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
	write("etc/ssh/sshd_config", "Include /etc/ssh/sshd_config.d/*.conf\nAllowTcpForwarding no\n", 0o644)
	write("etc/ssh/sshd_config.d/99-runtime.conf.disabled", "AllowTcpForwarding yes\n", 0o644)
	c := V4Collector{
		Root:   linux.FS{Root: tmp, Limit: 1 << 20},
		HostID: "lnx-v4-config",
	}
	b := c.Collect(context.Background())
	byKey := map[string]domain.Observation{}
	for _, o := range b.Observations {
		byKey[o.Key] = o
	}
	if o := byKey["lnx4.ssh.allowtcpforwarding"]; o.State != domain.Observed || o.Value != "no" {
		t.Fatalf("disabled drop-in must not override effective sshd configuration, got %+v", o)
	}

	if err := os.RemoveAll(filepath.Join(tmp, "etc/ssh/sshd_config.d")); err != nil {
		t.Fatal(err)
	}
	write("etc/ssh/sshd_config", "Include /etc/ssh/missing_sshd.conf\nAllowTcpForwarding no\n", 0o644)
	b = c.Collect(context.Background())
	for _, o := range b.Observations {
		if o.Key == "lnx4.ssh.allowtcpforwarding" {
			if o.State == domain.Observed {
				t.Fatalf("unreadable or missing Include must not let configuration text establish effective enforcement, got %+v", o)
			}
			if o.State != domain.Unknown {
				t.Fatalf("missing Include must remain UNKNOWN, got %+v", o)
			}
			return
		}
	}
	t.Fatal("missing lnx4.ssh.allowtcpforwarding observation")
}

type fmodeFS struct {
	deny map[string]bool
}

func (f fmodeFS) Read(string) ([]byte, error) { return nil, os.ErrNotExist }
func (f fmodeFS) Readlink(string) (string, error) {
	return "", os.ErrNotExist
}
func (f fmodeFS) Names(string, int) ([]string, bool, error) {
	return nil, false, os.ErrNotExist
}
func (f fmodeFS) StatMeta(p string) (linux.FileMeta, error) {
	if f.deny[p] {
		return linux.FileMeta{}, os.ErrPermission
	}
	return linux.FileMeta{}, os.ErrNotExist
}

func TestLinuxOptionalFileModeAbsenceIsNotApplicable(t *testing.T) {
	absent := V4Collector{Root: fmodeFS{}, HostID: "lnx-v4-fmode"}
	byKey := map[string]domain.Observation{}
	for _, o := range absent.Collect(context.Background()).Observations {
		byKey[o.Key] = o
	}
	for _, key := range []string{"lnx4.fmode.etc_hosts_allow", "lnx4.fmode.etc_bashrc", "lnx4.fmode.etc_securetty", "lnx4.fmode.etc_systemd_system_conf", "lnx4.fmode.etc_systemd_coredump_conf", "lnx4.fmode.etc_systemd_logind_conf", "lnx4.fmode.etc_systemd_resolved_conf"} {
		o := byKey[key]
		if o.State != domain.NotApplicable {
			t.Fatalf("confirmed absence of optional path must make %s NOT_APPLICABLE, got %+v", key, o)
		}
	}
	if o := byKey["lnx4.fmode.etc_passwd"]; o.State != domain.Unknown {
		t.Fatalf("missing required /etc/passwd must stay UNKNOWN, got %+v", o)
	}

	denied := V4Collector{Root: fmodeFS{deny: map[string]bool{"etc/hosts.allow": true}}, HostID: "lnx-v4-fmode"}
	for _, o := range denied.Collect(context.Background()).Observations {
		if o.Key == "lnx4.fmode.etc_hosts_allow" {
			if o.State != domain.Unknown || o.Value == "path_absent" {
				t.Fatalf("permission-denied optional file mode must stay UNKNOWN, got %+v", o)
			}
			return
		}
	}
	t.Fatal("missing lnx4.fmode.etc_hosts_allow observation")
}
