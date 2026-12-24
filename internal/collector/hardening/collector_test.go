//go:build linux

package hardening

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/jasonachkar/lasa/internal/domain"
	linux "github.com/jasonachkar/lasa/internal/platform/linux"
)

func TestHardeningCollectorFixture(t *testing.T) {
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

	write("etc/modprobe.d/hardening.conf", "install cramfs /bin/true\nblacklist usb-storage\ninstall dccp /bin/false\n", 0o644)
	write("etc/ssh/sshd_config", "AllowAgentForwarding no\nPermitTunnel no\nCompression no\nHostbasedAuthentication no\nIgnoreRhosts yes\nStrictModes yes\nPermitUserEnvironment no\nUsePAM yes\nDisableForwarding yes\nBanner /etc/issue.net\nMaxSessions 4\nLoginGraceTime 60\n", 0o644)
	write("etc/security/pwquality.conf", "minlen = 14\nminclass = 3\nmaxrepeat = 3\nmaxsequence = 3\ndictcheck = 1\nenforcing = 1\nusercheck = 1\n", 0o644)
	write("etc/security/faillock.conf", "deny = 5\nunlock_time = 900\neven_deny_root\n", 0o644)
	write("etc/login.defs", "PASS_MIN_DAYS 1\nPASS_MAX_DAYS 90\nPASS_WARN_AGE 7\nUMASK 027\nENCRYPT_METHOD SHA512\n", 0o644)
	write("etc/security/limits.conf", "* hard core 0\n", 0o644)
	write("etc/systemd/coredump.conf", "Storage=none\nProcessSizeMax=0\n", 0o644)
	write("etc/systemd/journald.conf", "Storage=persistent\nCompress=yes\nSeal=yes\nSystemMaxUse=500M\n", 0o644)
	write("etc/systemd/resolved.conf", "DNSSEC=yes\nLLMNR=no\nMulticastDNS=no\nDNSOverTLS=opportunistic\n", 0o644)
	write("etc/systemd/system.conf", "CtrlAltDelBurstAction=none\nDumpCore=no\nDefaultLimitCORE=0\n", 0o644)
	write("etc/systemd/logind.conf", "KillUserProcesses=yes\n", 0o644)
	write("etc/audit/rules.d/hardening.rules", "-a always,exit -S adjtimex,settimeofday,clock_settime\n-w /etc/passwd -p wa\n-a always,exit -S sethostname\n-w /etc/apparmor -p wa\n-w /var/log/faillog -p wa\n-w /var/run/utmp -p wa\n-a always,exit -S chmod\n-a always,exit -F exit=-EACCES\n-a always,exit -S mount\n-a always,exit -S unlink\n-w /etc/sudoers -p wa\n-a always,exit -S init_module\n", 0o644)
	write("etc/fstab", "/dev/sda2 /var/tmp ext4 rw,nosuid,nodev,noexec 0 2\ntmpfs /dev/shm tmpfs defaults,nodev,nosuid,noexec 0 0\n/dev/sda3 /home ext4 defaults,nodev 0 2\n/dev/sda4 /var/log/audit ext4 defaults 0 2\n", 0o644)
	write("etc/passwd", "root:x:0:0:root:/root:/bin/bash\n", 0o644)
	write("etc/group", "root:x:0:\n", 0o644)
	write("etc/shadow", "root:*:19000:0:99999:7:::\n", 0o640)
	write("etc/sudoers", "Defaults use_pty\nDefaults logfile=\"/var/log/sudo.log\"\nDefaults timestamp_timeout=5\n", 0o640)
	write("etc/ssl/openssl.cnf", "MinProtocol = TLSv1.2\n", 0o644)
	write("etc/crypto-policies/config", "DEFAULT\n", 0o644)
	write("etc/apt/apt.conf.d/20auto-upgrades", "APT::Periodic::Unattended-Upgrade \"1\";\n", 0o644)

	c := Collector{
		Root:     linux.FS{Root: tmp, Limit: 1 << 20},
		RootPath: tmp,
		HostID:   "host-test",
	}
	b := c.Collect(context.Background())
	if len(b.Observations) < 80 {
		t.Fatalf("expected >=80 observations, got %d", len(b.Observations))
	}
	byKey := map[string]domain.Observation{}
	for _, o := range b.Observations {
		byKey[o.Key] = o
	}
	for _, wantOne := range []string{
		"kernel.modprobe.cramfs_disabled",
		"ssh.allow_agent_forwarding_no",
		"auth.pwquality.dictcheck",
		"auth.faillock.even_deny_root",
		"auth.limits.hard_core_zero",
		"systemd.coredump.storage_none",
		"audit.rule.sudoers",
		"mount.dev_shm.noexec",
		"sudo.use_pty",
		"tls.openssl.min_protocol_hardened",
		"pkg.auto_updates_enabled",
	} {
		if o, ok := byKey[wantOne]; !ok || o.State != domain.Observed || o.Value != "1" {
			t.Errorf("key %s = %+v, want Observed=1", wantOne, o)
		}
	}
}
