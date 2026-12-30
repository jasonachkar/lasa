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
	write("etc/ssh/sshd_config", "LogLevel VERBOSE\nMaxStartups 10:30:60\nCompression no\nClientAliveCountMax 2\nIgnoreRhosts yes\nKerberosAuthentication no\nGSSAPIAuthentication no\nUsePAM yes\nDisableForwarding yes\nBanner /etc/issue.net\nMaxSessions 4\nRekeyLimit 512M 1h\n", 0o644)
	write("etc/security/pwquality.conf", "minlen = 14\nminclass = 3\nmaxrepeat = 3\nmaxsequence = 3\ndictcheck = 1\nenforcing = 1\nusercheck = 1\n", 0o644)
	write("etc/security/faillock.conf", "deny = 5\nunlock_time = 900\neven_deny_root\n", 0o644)
	write("etc/login.defs", "PASS_MIN_DAYS 1\nPASS_MAX_DAYS 90\nPASS_WARN_AGE 7\nFAIL_DELAY 4\nENCRYPT_METHOD SHA512\n", 0o644)
	write("etc/security/limits.conf", "* hard core 0\n", 0o644)
	write("etc/systemd/coredump.conf", "Storage=none\nProcessSizeMax=0\n", 0o644)
	write("etc/systemd/journald.conf", "SplitMode=uid\nCompress=yes\nSeal=yes\nSystemMaxUse=500M\n", 0o644)
	write("etc/systemd/resolved.conf", "DNSSEC=yes\nLLMNR=no\nMulticastDNS=no\nDNSOverTLS=opportunistic\n", 0o644)
	write("etc/systemd/system.conf", "CtrlAltDelBurstAction=none\nDumpCore=no\nDefaultLimitCORE=0\n", 0o644)
	write("etc/systemd/logind.conf", "KillUserProcesses=yes\n", 0o644)
	write("etc/audit/rules.d/hardening.rules", "-a always,exit -S adjtimex,settimeofday,clock_settime\n-w /etc/passwd -p wa\n-a always,exit -S sethostname\n-w /etc/apparmor -p wa\n-w /var/log/faillog -p wa\n-w /var/run/utmp -p wa\n-a always,exit -S chmod\n-a always,exit -F exit=-EACCES\n-a always,exit -S mount\n-a always,exit -S unlink\n-w /etc/sudoers -p wa\n-a always,exit -S init_module\n", 0o644)
	write("etc/fstab", "/dev/sda2 /var ext4 rw,nodev 0 2\n/dev/sda3 /var/log ext4 defaults,nodev,nosuid,noexec 0 2\n/dev/sda4 /home ext4 defaults,nodev,nosuid 0 2\n/dev/sda1 /boot ext4 defaults,nodev,nosuid 0 2\n/dev/sda5 /var/log/audit ext4 defaults 0 2\n", 0o644)
	write("etc/issue", "Authorized use only.\n", 0o644)
	write("etc/sudoers", "Defaults passwd_tries=3\nDefaults log_output\nDefaults timestamp_timeout=5\n", 0o640)
	write("etc/ssl/openssl.cnf", "MinProtocol = TLSv1.2\n", 0o644)
	write("etc/crypto-policies/config", "DEFAULT\n", 0o644)
	write("etc/apt/apt.conf.d/99security", "Acquire::AllowDowngradeToInsecureRepositories \"false\";\n", 0o644)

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
		"ssh.hardening.loglevel_verbose",
		"ssh.hardening.max_startups_bounded",
		"ssh.hardening.rekey_limit_configured",
		"auth.pwquality.dictcheck",
		"auth.faillock.even_deny_root",
		"auth.limits.hard_core_zero",
		"systemd.coredump.storage_none",
		"systemd.journald.split_mode_uid",
		"audit.rule.sudoers",
		"mount.var_log.hardened_opts",
		"mount.home.nosuid",
		"mount.boot.nodev_nosuid",
		"sudo.passwd_tries_bounded",
		"sudo.log_io_enabled",
		"tls.openssl.min_protocol_hardened",
		"pkg.localpkg_gpgcheck",
		"pkg.no_legacy_apt_trusted_gpg",
	} {
		if o, ok := byKey[wantOne]; !ok || o.State != domain.Observed || o.Value != "1" {
			t.Errorf("key %s = %+v, want Observed=1", wantOne, o)
		}
	}
}

func TestHardeningCollectorEmptyAndInsecure(t *testing.T) {
	// 1. Empty root: missing files must produce Unknown or NotApplicable, never false "1".
	emptyDir := t.TempDir()
	cEmpty := Collector{
		Root:     linux.FS{Root: emptyDir, Limit: 1 << 20},
		RootPath: emptyDir,
		HostID:   "host-empty",
	}
	if cEmpty.Descriptor().ID != "hardening" {
		t.Fatalf("unexpected descriptor: %+v", cEmpty.Descriptor())
	}
	bEmpty := cEmpty.Collect(context.Background())
	if len(bEmpty.Observations) < 80 {
		t.Fatalf("expected >=80 observations on empty root, got %d", len(bEmpty.Observations))
	}
	for _, o := range bEmpty.Observations {
		if o.State == domain.Observed && o.Value == "1" {
			t.Errorf("unexpected Observed=1 on empty root for %s: %+v", o.Key, o)
		}
	}

	// 2. Cancelled context returns cleanly.
	cCtx, cancel := context.WithCancel(context.Background())
	cancel()
	bCancel := cEmpty.Collect(cCtx)
	if bCancel.Coverage.Inconclusive == 0 {
		t.Fatalf("expected inconclusive coverage on cancelled context")
	}

	// 3. Insecure + drop-in + DNF/YUM root covers alternate branches.
	badDir := t.TempDir()
	write := func(rel, body string, mode os.FileMode) {
		p := filepath.Join(badDir, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(body), mode); err != nil {
			t.Fatal(err)
		}
	}
	write("etc/modprobe.d/empty.conf", "# comment\n", 0o644)
	write("etc/ssh/sshd_config", "LogLevel QUIET\nMaxStartups 100\nCompression yes\nClientAliveCountMax bad\nIgnoreRhosts no\nKerberosAuthentication yes\nGSSAPIAuthentication yes\nUsePAM no\nDisableForwarding no\nBanner none\nMaxSessions bad\nRekeyLimit default none\nMatch User foo\nLogLevel VERBOSE\n", 0o644)
	write("etc/ssh/sshd_config.d/99-extra.conf", "# dropin\n", 0o644)
	write("etc/security/pwquality.conf", "minlen = 8\ndictcheck = 0\n", 0o644)
	write("etc/security/pwquality.conf.d/10-override.conf", "enforcing = 0\n", 0o644)
	write("etc/security/faillock.conf", "deny = 20\n", 0o644)
	write("etc/login.defs", "ENCRYPT_METHOD MD5\n", 0o644)
	write("etc/security/limits.d/10-empty.conf", "# none\n", 0o644)
	write("etc/systemd/coredump.conf", "Storage=external\nProcessSizeMax=2G\n", 0o644)
	write("etc/systemd/coredump.conf.d/10-dropin.conf", "# dropin\n", 0o644)
	write("etc/systemd/journald.conf", "SplitMode=none\nCompress=no\n", 0o644)
	write("etc/systemd/resolved.conf", "DNSSEC=no\nLLMNR=yes\nMulticastDNS=yes\nDNSOverTLS=no\n", 0o644)
	write("etc/systemd/system.conf", "CtrlAltDelBurstAction=reboot-force\nDumpCore=yes\n", 0o644)
	write("etc/systemd/logind.conf", "KillUserProcesses=no\n", 0o644)
	write("etc/audit/audit.rules", "# empty rules\n", 0o644)
	write("etc/fstab", "/dev/sda1 / ext4 defaults 0 1\n/dev/sda2 /var/log ext4 defaults 0 2\n", 0o644)
	write("etc/sudoers", "Defaults passwd_tries=5\n", 0o640)
	write("etc/sudoers.d/10-extra", "Defaults !log_output\n", 0o640)
	write("etc/ssl/openssl.cnf", "MinProtocol = TLSv1.0\n", 0o644)
	write("etc/crypto-policies/config", "LEGACY\n", 0o644)
	write("etc/dnf/dnf.conf", "[main]\nlocalpkg_gpgcheck=0\n", 0o644)
	write("etc/ssl/certs/ca.crt", "cert\n", 0o644)

	cBad := Collector{
		Root:     linux.FS{Root: badDir, Limit: 1 << 20},
		RootPath: badDir,
		HostID:   "host-bad",
	}
	bBad := cBad.Collect(context.Background())
	byKey := map[string]domain.Observation{}
	for _, o := range bBad.Observations {
		byKey[o.Key] = o
	}
	for _, wantZero := range []string{
		"ssh.hardening.loglevel_verbose",
		"ssh.hardening.max_startups_bounded",
		"auth.pwquality.dictcheck",
		"auth.faillock.even_deny_root",
		"auth.login_defs.strong_encrypt",
		"auth.limits.hard_core_zero",
		"systemd.coredump.storage_none",
		"audit.rule.sudoers",
		"mount.var_log.hardened_opts",
		"sudo.passwd_tries_bounded",
		"sudo.log_io_enabled",
		"tls.openssl.min_protocol_hardened",
		"tls.crypto_policy.not_legacy",
		"pkg.localpkg_gpgcheck",
	} {
		if o, ok := byKey[wantZero]; !ok || o.State != domain.Observed || o.Value != "0" {
			t.Errorf("key %s = %+v, want Observed=0", wantZero, o)
		}
	}
}

func TestHardeningModprobeSSHAndFaillockAccuracy(t *testing.T) {
	tmp := t.TempDir()
	write := func(rel, body string) {
		p := filepath.Join(tmp, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	write("etc/modprobe.d/test.conf", "install cramfs /usr/local/bin/evil # /bin/true\ninstall udf /bin/true\n")
	write("etc/ssh/sshd_config", "MaxStartups -5\nCompression=no # disabled\nBanner \"/etc/#banner\"\n")
	write("etc/security/faillock.conf", "even_deny_root = false\n")

	b := (Collector{Root: linux.FS{Root: tmp, Limit: 1 << 20}, RootPath: tmp, HostID: "h-acc"}).Collect(context.Background())
	byKey := map[string]domain.Observation{}
	for _, o := range b.Observations {
		byKey[o.Key] = o
	}
	if got := byKey["kernel.modprobe.cramfs_disabled"].Value; got != "0" {
		t.Errorf("cramfs_disabled with inline comment # /bin/true = %q, want \"0\"", got)
	}
	if got := byKey["kernel.modprobe.udf_disabled"].Value; got != "1" {
		t.Errorf("udf_disabled = %q, want \"1\"", got)
	}
	if got := byKey["ssh.hardening.max_startups_bounded"].Value; got != "0" {
		t.Errorf("max_startups_bounded with -5 = %q, want \"0\"", got)
	}
	if got := byKey["ssh.hardening.compression_no"].Value; got != "1" {
		t.Errorf("compression_no with Compression=no = %q, want \"1\"", got)
	}
	if got := byKey["ssh.hardening.banner_configured"].Value; got != "1" {
		t.Errorf("banner_configured with quoted # = %q, want \"1\"", got)
	}
	if got := byKey["auth.faillock.even_deny_root"].Value; got != "0" {
		t.Errorf("even_deny_root = false reported %q, want \"0\"", got)
	}
}
