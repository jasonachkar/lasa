package assessment

import (
	"testing"
	"time"

	"github.com/jasonachkar/lasa/internal/domain"
)

func TestOpenSSHZeroTimersDoNotPassBoundedControls(t *testing.T) {
	byID := map[string]ControlSpec{}
	for _, spec := range CatalogForOS("linux") {
		byID[spec.ID] = spec
	}
	eval := func(id, key, value string) evalOutcome {
		spec, ok := byID[id]
		if !ok {
			t.Fatalf("%s is missing from the Linux catalog", id)
		}
		return spec.Evaluate(&EvalContext{Obs: map[string]domain.Observation{
			key:             {ID: key, Key: key, Value: value, State: domain.Observed},
			"ssh.installed": {ID: "ssh", Key: "ssh.installed", Value: "true", State: domain.Observed},
		}})
	}
	if out := eval("LASA-LNX-SSH-0330", "lnx4.ssh.logingracetime", "0"); out.Status != domain.ControlFail {
		t.Fatalf("LoginGraceTime 0 means no time limit and must not pass: %s %s", out.Status, out.Reason)
	}
	for _, value := range []string{"1", "60"} {
		if out := eval("LASA-LNX-SSH-0330", "lnx4.ssh.logingracetime", value); out.Status != domain.ControlPass {
			t.Errorf("LoginGraceTime %s must pass, got %s %s", value, out.Status, out.Reason)
		}
	}
	if out := eval("LASA-LNX-SSH-0330", "lnx4.ssh.logingracetime", "61"); out.Status != domain.ControlFail {
		t.Errorf("LoginGraceTime 61 must fail, got %s %s", out.Status, out.Reason)
	}
	if out := eval("LASA-LNX-SSH-0332", "lnx4.ssh.clientaliveinterval", "0"); out.Status != domain.ControlFail {
		t.Fatalf("ClientAliveInterval 0 disables keepalives and must not pass: %s %s", out.Status, out.Reason)
	}
	for _, value := range []string{"1", "300"} {
		if out := eval("LASA-LNX-SSH-0332", "lnx4.ssh.clientaliveinterval", value); out.Status != domain.ControlPass {
			t.Errorf("ClientAliveInterval %s must pass, got %s %s", value, out.Status, out.Reason)
		}
	}
	if out := eval("LASA-LNX-SSH-0332", "lnx4.ssh.clientaliveinterval", "301"); out.Status != domain.ControlFail {
		t.Errorf("ClientAliveInterval 301 must fail, got %s %s", out.Status, out.Reason)
	}
}

func TestDisabledZeroBoundsDoNotPassLinuxMaximumControls(t *testing.T) {
	byID := map[string]ControlSpec{}
	for _, spec := range CatalogForOS("linux") {
		byID[spec.ID] = spec
	}
	cases := []struct {
		id, key, passLow, passHigh, over string
	}{
		{"LASA-AUTH-019", "auth.pwquality.maxrepeat", "1", "3", "4"},
		{"LASA-AUTH-020", "auth.pwquality.maxsequence", "1", "3", "4"},
		{"LASA-AUTH-024", "auth.faillock.deny", "1", "5", "6"},
		{"LASA-LNX-CFG-0366", "lnx4.cfg.pwquality_conf.maxclassrepeat", "1", "4", "5"},
		{"LASA-LNX-CFG-0377", "lnx4.cfg.faillock_conf.fail_interval", "1", "900", "901"},
	}
	for _, tc := range cases {
		spec, ok := byID[tc.id]
		if !ok {
			t.Fatalf("%s is missing from the Linux catalog", tc.id)
		}
		eval := func(value string) evalOutcome {
			return spec.Evaluate(&EvalContext{Obs: map[string]domain.Observation{
				tc.key: {ID: tc.key, Key: tc.key, Value: value, State: domain.Observed},
			}})
		}
		if out := eval("0"); out.Status != domain.ControlFail {
			t.Errorf("%s value 0 disables the bound and must not pass: %s %s", tc.id, out.Status, out.Reason)
		}
		for _, value := range []string{tc.passLow, tc.passHigh} {
			if out := eval(value); out.Status != domain.ControlPass {
				t.Errorf("%s value %s must pass, got %s %s", tc.id, value, out.Status, out.Reason)
			}
		}
		if out := eval(tc.over); out.Status != domain.ControlFail {
			t.Errorf("%s value %s must fail, got %s %s", tc.id, tc.over, out.Status, out.Reason)
		}
	}
}

func TestLinuxV4ApplicabilityRequiresPositiveAbsence(t *testing.T) {
	now := time.Now().UTC()
	cases := []struct {
		id, presence, presentVal, absentVal, key, passVal string
	}{
		{"LASA-LNX-SSH-0327", "ssh.installed", "true", "false", "lnx4.ssh.permitemptypasswords", "no"},
		{"LASA-LNX-SUDO-0659", "sudo.installed", "true", "false", "lnx4.sudo.requiretty", "1"},
		{"LASA-LNX-CFG-0498", "workload.redis.present", "1", "0", "lnx4.cfg.redis_conf.requirepass", "configured"},
		{"LASA-LNX-CFG-0490", "workload.nginx.present", "1", "0", "lnx4.cfg.nginx_conf.server_tokens", "off"},
		{"LASA-LNX-FS-0583", "boot.grub_present", "1", "0", "lnx4.fmode.etc_default_grub", "true"},
		{"LASA-LNX-CFG-0452", "audit.installed", "1", "0", "lnx4.cfg.auditd_conf.log_format", "ENRICHED"},
		{"LASA-LNX-CFG-0422", "journald.present", "1", "0", "lnx4.cfg.journald_conf.forwardtosyslog", "yes"},
		{"LASA-LNX-FS-0607", "audit.installed", "1", "0", "lnx4.fmode.var_log_audit", "true"},
		{"LASA-LNX-CFG-0465", "auth.sssd_present", "1", "0", "lnx4.cfg.sssd_conf.enumerate", "false"},
		{"LASA-LNX-CFG-0470", "auth.krb5_present", "1", "0", "lnx4.cfg.krb5_conf.dns_lookup_realm", "false"},
		{"LASA-LNX-FS-0602", "auth.krb5_present", "1", "0", "lnx4.fmode.etc_krb5_conf", "true"},
		{"LASA-LNX-CFG-0475", "auth.ldap_present", "1", "0", "lnx4.cfg.ldap_conf.tls_reqcert", "demand"},
		{"LASA-LNX-CFG-0502", "time.chrony_present", "1", "0", "lnx4.cfg.chrony_conf.cmdport", "0"},
		{"LASA-LNX-FS-0605", "workload.docker.present", "1", "0", "lnx4.fmode.etc_docker_daemon_json", "true"},
		{"LASA-LNX-FS-0606", "workload.containerd.present", "1", "0", "lnx4.fmode.etc_containerd_config_toml", "true"},
	}
	for _, tc := range cases {
		t.Run(tc.id, func(t *testing.T) {
			base := func(obs ...domain.Observation) *domain.Snapshot {
				return &domain.Snapshot{
					Host:         domain.Host{ID: "h", OS: "linux"},
					Completed:    now,
					Platform:     &domain.PlatformInfo{Environment: "native"},
					Observations: obs,
				}
			}
			missing := resultFor(t, base(domain.Fact("h", tc.key, tc.passVal, "fixture", "hardening-v4", domain.Observed, now)), tc.id, Options{})
			if missing.Status != domain.ControlUnknown {
				t.Fatalf("missing presence must stay UNKNOWN, got %s (%s)", missing.Status, missing.Reason)
			}
			absent := resultFor(t, base(
				domain.Fact("h", tc.presence, tc.absentVal, "fixture", "inventory", domain.Observed, now),
				domain.Fact("h", tc.key, tc.passVal, "fixture", "hardening-v4", domain.Observed, now),
			), tc.id, Options{})
			if absent.Status != domain.ControlNotApplicable {
				t.Fatalf("proven absence must be NOT_APPLICABLE, got %s (%s)", absent.Status, absent.Reason)
			}
			pass := resultFor(t, base(
				domain.Fact("h", tc.presence, tc.presentVal, "fixture", "inventory", domain.Observed, now),
				domain.Fact("h", tc.key, tc.passVal, "fixture", "hardening-v4", domain.Observed, now),
			), tc.id, Options{})
			if pass.Status != domain.ControlPass {
				t.Fatalf("present software with secure evidence must PASS, got %s (%s)", pass.Status, pass.Reason)
			}
		})
	}
}

func TestLinuxSudoV3ControlsRequireSudoPresence(t *testing.T) {
	now := time.Now().UTC()
	absent := &domain.Snapshot{
		Host:      domain.Host{ID: "h", OS: "linux"},
		Completed: now,
		Platform:  &domain.PlatformInfo{Environment: "native"},
		Observations: []domain.Observation{
			domain.Fact("h", "sudo.installed", "false", "/etc/sudoers", "sudo", domain.Observed, now),
			domain.Fact("h", "sudo.passwd_tries_bounded", "1", "/etc/sudoers", "hardening", domain.Observed, now),
		},
	}
	if got := resultFor(t, absent, "LASA-SUDO-013", Options{}); got.Status != domain.ControlNotApplicable {
		t.Fatalf("sudo controls must be NOT_APPLICABLE when sudo is proven absent, got %s (%s)", got.Status, got.Reason)
	}
	missing := &domain.Snapshot{
		Host:      domain.Host{ID: "h", OS: "linux"},
		Completed: now,
		Platform:  &domain.PlatformInfo{Environment: "native"},
		Observations: []domain.Observation{
			domain.Fact("h", "sudo.passwd_tries_bounded", "1", "/etc/sudoers", "hardening", domain.Observed, now),
		},
	}
	if got := resultFor(t, missing, "LASA-SUDO-013", Options{}); got.Status != domain.ControlUnknown {
		t.Fatalf("missing sudo.installed must keep sudo controls UNKNOWN, got %s (%s)", got.Status, got.Reason)
	}
}

func TestLinuxV4PackageManagerApplicability(t *testing.T) {
	now := time.Now().UTC()
	apt := &domain.Snapshot{
		Host:      domain.Host{ID: "h", OS: "linux"},
		Completed: now,
		Platform:  &domain.PlatformInfo{Environment: "native"},
		Observations: []domain.Observation{
			domain.Fact("h", "pkg.manager", "apt", "native-pkgdb", "packages", domain.Observed, now),
			domain.Fact("h", "lnx4.cfg.dnf_conf.gpgcheck", "1", "/etc/dnf/dnf.conf", "hardening-v4", domain.Observed, now),
			domain.Fact("h", "lnx4.pkg.yum_conf.gpgcheck", "1", "/etc/yum.conf", "hardening-v4", domain.Observed, now),
			domain.Fact("h", "lnx4.pkg.zypp_conf.gpgcheck", "true", "/etc/zypp/zypp.conf", "hardening-v4", domain.Observed, now),
		},
	}
	for _, id := range []string{"LASA-LNX-CFG-0460", "LASA-LNX-PKG-0653", "LASA-LNX-PKG-0656"} {
		got := resultFor(t, apt, id, Options{})
		if got.Status != domain.ControlNotApplicable {
			t.Errorf("%s on apt must be NOT_APPLICABLE, got %s (%s)", id, got.Status, got.Reason)
		}
	}

	missing := &domain.Snapshot{
		Host:      domain.Host{ID: "h", OS: "linux"},
		Completed: now,
		Platform:  &domain.PlatformInfo{Environment: "native"},
		Observations: []domain.Observation{
			domain.Fact("h", "lnx4.cfg.dnf_conf.gpgcheck", "1", "/etc/dnf/dnf.conf", "hardening-v4", domain.Observed, now),
		},
	}
	if got := resultFor(t, missing, "LASA-LNX-CFG-0460", Options{}); got.Status != domain.ControlUnknown {
		t.Fatalf("missing package manager must keep DNF controls UNKNOWN, got %s (%s)", got.Status, got.Reason)
	}
}

func TestJournaldPersistenceRequiresJournaldPresence(t *testing.T) {
	now := time.Now().UTC()
	missing := &domain.Snapshot{
		Host:      domain.Host{ID: "h", OS: "linux"},
		Completed: now,
		Platform:  &domain.PlatformInfo{Environment: "native"},
		Observations: []domain.Observation{
			domain.Fact("h", "svc.systemd_present", "1", "/etc/systemd/system", "services", domain.Observed, now),
			domain.Fact("h", "log.journald_persistent", "1", "/etc/systemd/journald.conf", "logging", domain.Observed, now),
		},
	}
	if got := resultFor(t, missing, "LASA-LOG-005", Options{}); got.Status != domain.ControlUnknown {
		t.Fatalf("missing journald.present must keep LASA-LOG-005 UNKNOWN, got %s (%s)", got.Status, got.Reason)
	}
	absent := &domain.Snapshot{
		Host:      domain.Host{ID: "h", OS: "linux"},
		Completed: now,
		Platform:  &domain.PlatformInfo{Environment: "native"},
		Observations: []domain.Observation{
			domain.Fact("h", "journald.present", "0", "/usr/lib/systemd/systemd-journald", "logging", domain.Observed, now),
			domain.Fact("h", "log.journald_persistent", "1", "/etc/systemd/journald.conf", "logging", domain.Observed, now),
		},
	}
	if got := resultFor(t, absent, "LASA-LOG-005", Options{}); got.Status != domain.ControlNotApplicable {
		t.Fatalf("proven journald absence must make LASA-LOG-005 NOT_APPLICABLE, got %s (%s)", got.Status, got.Reason)
	}
}

func TestCloudAndDesktopApplicabilityRequiresPositiveAbsence(t *testing.T) {
	now := time.Now().UTC()
	for _, tc := range []struct{ id, presence string }{
		{"LASA-CLD-001", "cloud.cloud_init_present"},
		{"LASA-DSK-001", "desktop.display_manager_present"},
	} {
		t.Run(tc.id, func(t *testing.T) {
			missing := &domain.Snapshot{
				Host:      domain.Host{ID: "h", OS: "linux"},
				Completed: now,
				Platform:  &domain.PlatformInfo{Environment: "native"},
			}
			if got := resultFor(t, missing, tc.id, Options{}); got.Status != domain.ControlUnknown {
				t.Fatalf("missing %s must stay UNKNOWN, got %s (%s)", tc.presence, got.Status, got.Reason)
			}
			absent := &domain.Snapshot{
				Host:      domain.Host{ID: "h", OS: "linux"},
				Completed: now,
				Platform:  &domain.PlatformInfo{Environment: "native"},
				Observations: []domain.Observation{
					domain.Fact("h", tc.presence, "0", "fixture", "inventory", domain.Observed, now),
				},
			}
			if got := resultFor(t, absent, tc.id, Options{}); got.Status != domain.ControlNotApplicable {
				t.Fatalf("proven absence of %s must be NOT_APPLICABLE, got %s (%s)", tc.presence, got.Status, got.Reason)
			}
		})
	}
}

func TestLinuxPwqualityAndFaillockRequirePAMModules(t *testing.T) {
	now := time.Now().UTC()
	base := func(obs ...domain.Observation) *domain.Snapshot {
		return &domain.Snapshot{
			Host:         domain.Host{ID: "h", OS: "linux"},
			Completed:    now,
			Platform:     &domain.PlatformInfo{Environment: "native"},
			Observations: obs,
		}
	}
	cases := []struct {
		id, presence, key, passVal string
	}{
		{"LASA-AUTH-017", "auth.pam_pwquality", "auth.pwquality.minlen", "14"},
		{"LASA-AUTH-024", "auth.pam_faillock", "auth.faillock.deny", "5"},
		{"LASA-LNX-CFG-0361", "auth.pam_pwquality", "lnx4.cfg.pwquality_conf.dcredit", "-1"},
		{"LASA-LNX-CFG-0377", "auth.pam_faillock", "lnx4.cfg.faillock_conf.fail_interval", "900"},
	}
	for _, tc := range cases {
		t.Run(tc.id, func(t *testing.T) {
			missing := resultFor(t, base(domain.Fact("h", tc.key, tc.passVal, "fixture", "hardening", domain.Observed, now)), tc.id, Options{})
			if missing.Status != domain.ControlUnknown {
				t.Fatalf("missing %s must stay UNKNOWN, got %s (%s)", tc.presence, missing.Status, missing.Reason)
			}
			absent := resultFor(t, base(
				domain.Fact("h", tc.presence, "false", "/etc/pam.d", "auth", domain.Observed, now),
				domain.Fact("h", tc.key, tc.passVal, "fixture", "hardening", domain.Observed, now),
			), tc.id, Options{})
			if absent.Status != domain.ControlNotApplicable {
				t.Fatalf("proven PAM module absence must be NOT_APPLICABLE, got %s (%s)", absent.Status, absent.Reason)
			}
			pass := resultFor(t, base(
				domain.Fact("h", tc.presence, "true", "/etc/pam.d", "auth", domain.Observed, now),
				domain.Fact("h", tc.key, tc.passVal, "fixture", "hardening", domain.Observed, now),
			), tc.id, Options{})
			if pass.Status != domain.ControlPass {
				t.Fatalf("enabled PAM module with secure evidence must PASS, got %s (%s)", pass.Status, pass.Reason)
			}
		})
	}
}

func TestLinuxV4CollectorsIncludePresenceSources(t *testing.T) {
	want := map[string][]string{
		"LASA-LNX-SSH-0327":  {"hardening-v4", "platform", "process", "ssh"},
		"LASA-LNX-SUDO-0659": {"hardening-v4", "platform", "sudo"},
		"LASA-LNX-CFG-0498":  {"hardening-v4", "network", "packages", "platform", "process", "services", "workloads"},
		"LASA-LNX-CFG-0460":  {"hardening-v4", "packages", "platform"},
		"LASA-LNX-FS-0583":   {"hardening-v4", "platform", "storage"},
		"LASA-LNX-CFG-0452":  {"hardening-v4", "logging", "platform"},
		"LASA-LNX-CFG-0422":  {"hardening-v4", "logging", "platform"},
		"LASA-LNX-CFG-0465":  {"auth", "hardening-v4", "platform"},
		"LASA-LNX-CFG-0470":  {"auth", "hardening-v4", "platform"},
		"LASA-LNX-CFG-0502":  {"hardening-v4", "logging", "platform", "process"},
		"LASA-LNX-FS-0605":   {"hardening-v4", "packages", "platform", "process", "services", "workloads"},
		"LASA-LNX-CFG-0361":  {"auth", "hardening-v4", "platform"},
		"LASA-LNX-CFG-0377":  {"auth", "hardening-v4", "platform"},
		"LASA-AUTH-017":      {"auth", "hardening", "platform"},
		"LASA-AUTH-024":      {"auth", "hardening", "platform"},
	}
	for id, collectors := range want {
		got := (ControlSpec{ID: id}).Collectors()
		if len(got) != len(collectors) {
			t.Errorf("%s collectors = %q, want %q", id, got, collectors)
			continue
		}
		for i := range collectors {
			if got[i] != collectors[i] {
				t.Errorf("%s collectors = %q, want %q", id, got, collectors)
				break
			}
		}
	}
}
