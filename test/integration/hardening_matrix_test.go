package integration

import (
	"bytes"
	"encoding/json"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/jasonachkar/lasa/internal/assessment"
	"github.com/jasonachkar/lasa/internal/cli"
	"github.com/jasonachkar/lasa/internal/controlspec"
	"github.com/jasonachkar/lasa/internal/correlation"
	"github.com/jasonachkar/lasa/internal/domain"
	"github.com/jasonachkar/lasa/internal/graph"
)

func makeHostObs(hostID string, kv map[string]string, states map[string]domain.State, errCodes map[string]string) []domain.Observation {
	now := time.Date(2026, 12, 12, 12, 0, 0, 0, time.UTC)
	var out []domain.Observation
	for k, v := range kv {
		st := domain.Observed
		if s, ok := states[k]; ok {
			st = s
		}
		o := domain.Fact(hostID, k, v, "fixture", "fixture", st, now)
		if ec, ok := errCodes[k]; ok {
			o.ErrorCode = ec
		}
		out = append(out, o)
	}
	return out
}

func hardenedLinuxKV() map[string]string {
	m := map[string]string{
		"platform.environment":                       "native",
		"kernel.randomize_va_space":                  "2",
		"kernel.kptr_restrict":                       "2",
		"kernel.dmesg_restrict":                      "1",
		"kernel.yama.ptrace_scope":                   "1",
		"kernel.unprivileged_bpf_disabled":           "1",
		"net.core.bpf_jit_harden":                    "2",
		"fs.protected_symlinks":                      "1",
		"fs.protected_hardlinks":                     "1",
		"fs.protected_fifos":                         "2",
		"fs.protected_regular":                       "2",
		"fs.suid_dumpable":                           "0",
		"vm.mmap_min_addr":                           "65536",
		"kernel.perf_event_paranoid":                 "3",
		"kernel.cpu_vulns_unmitigated":               "0",
		"kernel.sysctl_persistent_conflicts":         "0",
		"firewall.active":                            "true",
		"firewall.default_input_deny":                "true",
		"firewall.drift_count":                       "0",
		"firewall.listeners_allowed_count":           "0",
		"net.ipv4.ip_forward":                        "0",
		"net.ipv6.conf.all.forwarding":               "0",
		"net.ipv4.conf.all.accept_source_route":      "0",
		"net.ipv4.conf.default.accept_source_route":  "0",
		"net.ipv6.conf.all.accept_source_route":      "0",
		"net.ipv4.conf.all.accept_redirects":         "0",
		"net.ipv4.conf.default.accept_redirects":     "0",
		"net.ipv6.conf.all.accept_redirects":         "0",
		"net.ipv4.conf.all.secure_redirects":         "0",
		"net.ipv4.conf.all.send_redirects":           "0",
		"net.ipv4.conf.all.rp_filter":                "1",
		"net.ipv4.tcp_syncookies":                    "1",
		"net.ipv4.icmp_echo_ignore_broadcasts":       "1",
		"net.ipv4.icmp_ignore_bogus_error_responses": "1",
		"auth.uid0_extra_accounts":                   "0",
		"auth.shadow_empty_passwords":                "0",
		"auth.passwd_empty_field_accounts":           "0",
		"auth.duplicate_uids":                        "0",
		"auth.duplicate_gids":                        "0",
		"auth.system_accounts_interactive_shell":     "0",
		"auth.account_db_unsafe_perms":               "0",
		"auth.unsafe_home_dirs":                      "0",
		"auth.pam_nullok":                            "false",
		"auth.pam_pwquality":                         "true",
		"auth.pam_faillock":                          "true",
		"auth.umask":                                 "027",
		"ssh.installed":                              "true",
		"ssh.permit_root_login":                      "no",
		"ssh.password_authentication":                "no",
		"ssh.permit_empty_passwords":                 "no",
		"ssh.pubkey_authentication":                  "yes",
		"ssh.max_auth_tries":                         "3",
		"ssh.login_grace_time":                       "60",
		"ssh.client_alive_interval":                  "300",
		"ssh.x11_forwarding":                         "no",
		"ssh.allow_agent_forwarding":                 "no",
		"ssh.allow_tcp_forwarding":                   "no",
		"ssh.permit_user_environment":                "no",
		"ssh.hostbased_authentication":               "no",
		"ssh.strict_modes":                           "yes",
		"ssh.access_restricted":                      "true",
		"ssh.weak_crypto_count":                      "0",
		"ssh.unsafe_file_perms":                      "0",
		"sudo.installed":                             "true",
		"sudo.unsafe_file_perms":                     "0",
		"sudo.nopasswd_all":                          "0",
		"sudo.no_authenticate":                       "false",
		"sudo.use_pty":                               "true",
		"sudo.logfile":                               "true",
		"sudo.env_reset":                             "true",
		"sudo.unsafe_env_keep":                       "0",
		"sudo.secure_path":                           "true",
		"fs.tmp_missing_sticky":                      "0",
		"fs.writable_sensitive_count":                "0",
		"fs.unexpected_suid_count":                   "0",
		"mount.tmp.separate":                         "1",
		"mount.tmp.nodev":                            "1",
		"mount.tmp.nosuid":                           "1",
		"mount.dev_shm.nodev":                        "1",
		"mount.dev_shm.nosuid":                       "1",
		"mount.dev_shm.noexec":                       "1",
		"pkg.manager":                                "apt",
		"pkg.count":                                  "120",
		"pkg.repo_unsigned_count":                    "0",
		"pkg.repo_gpgcheck_global":                   "1",
		"pkg.auto_updates_enabled":                   "1",
		"pkg.cache_age_hours":                        "24",
		"svc.systemd_present":                        "1",
		"svc.writable_exec_count":                    "0",
		"svc.writable_unit_files":                    "0",
		"svc.permissive_env_files":                   "0",
		"cron.present":                               "1",
		"cron.unsafe_perms_count":                    "0",
		"cron.allow_present":                         "1",
		"persist.ld_so_preload_present":              "0",
		"persist.writable_hooks_count":               "0",
		"mac.enforcing":                              "1",
		"audit.running":                              "1",
		"audit.covers_identity":                      "1",
		"audit.covers_sudo":                          "1",
		"audit.covers_modules":                       "1",
		"log.any_logging_active":                     "1",
		"log.journald_persistent":                    "1",
		"log.var_log_world_writable":                 "0",
		"time.sync_running":                          "1",
		"boot.grub_present":                          "1",
		"boot.grub_perms_ok":                         "1",
		"boot.cmdline_mitigations_off":               "0",
		"boot.cmdline_mac_disabled":                  "0",
		"fim.pkg_provider":                           "dpkg",
		"fim.pkg_complete":                           "true",
		"fim.pkg_verified_count":                     "24",
		"fim.pkg_mismatch_count":                     "0",
		"fim.pkg_missing_count":                      "0",
		"auth.pam_nullok_present":                    "0",
		"auth.skel_unsafe_perms":                     "0",
		"ssh.permit_tunnel":                          "no",
		"ssh.gateway_ports":                          "no",
		"ssh.client_weak_trust_count":                "0",
		"svc.writable_init_scripts":                  "0",
		"persist.writable_extended_hooks":            "0",
		"audit.kernel_enabled":                       "1",
		"proc.deleted_executables_count":             "0",
		"cred.unsafe_tls_private_keys":               "0",
		"cred.unsafe_secret_file_perms":              "0",
		"cred.world_readable_coredumps":              "0",
		"tls.plaintext_sensitive_listeners":          "0",
		"desktop.display_manager_present":            "0",
		"desktop.peripheral_daemons_count":           "0",
		"desktop.remote_desktop_daemons_count":       "0",
		"cloud.cloud_init_present":                   "0",
		"cloud.waagent_present":                      "0",
		"cloud.gcp_agent_present":                    "0",
		"audit.installed":                            "1",
		"journald.present":                           "1",
		"auth.sssd_present":                          "1",
		"auth.krb5_present":                          "1",
		"auth.ldap_present":                          "1",
		"time.chrony_present":                        "1",
		"workload.docker.present":                    "1",
		"workload.containerd.present":                "1",
		"kernel.cpu_vulns_unmitigated_count":         "0",
		"mac.yama_enabled":                           "1",
		"anomaly.ld_so_preload_entries":              "0",
		"anomaly.volatile_path_processes":            "0",
		// Linux v3 catalog server/host/all mandatory observations
		"vm.unprivileged_userfaultfd":                  "0",
		"dev.tty.ldisc_autoload":                       "0",
		"kernel.ctrl-alt-del":                          "0",
		"kernel.core_uses_pid":                         "1",
		"kernel.tainted":                               "0",
		"kernel.apparmor_restrict_unprivileged_userns": "1",
		"dev.tty.legacy_tiocsti":                       "0",
		"kernel.modprobe.cramfs_disabled":              "1",
		"kernel.modprobe.freevxfs_disabled":            "1",
		"kernel.modprobe.hfs_disabled":                 "1",
		"kernel.modprobe.hfsplus_disabled":             "1",
		"kernel.modprobe.jffs2_disabled":               "1",
		"kernel.modprobe.udf_disabled":                 "1",
		"kernel.modprobe.dccp_disabled":                "1",
		"kernel.modprobe.sctp_disabled":                "1",
		"kernel.modprobe.rds_disabled":                 "1",
		"kernel.modprobe.tipc_disabled":                "1",
		"net.ipv4.conf.default.secure_redirects":       "0",
		"net.ipv4.conf.default.send_redirects":         "0",
		"net.ipv4.conf.default.log_martians":           "1",
		"net.ipv4.tcp_rfc1337":                         "1",
		"net.ipv4.conf.all.route_localnet":             "0",
		"net.ipv4.conf.default.route_localnet":         "0",
		"net.ipv6.conf.default.accept_redirects":       "0",
		"net.ipv6.conf.default.accept_source_route":    "0",
		"ssh.hardening.loglevel_verbose":               "1",
		"ssh.hardening.max_startups_bounded":           "1",
		"ssh.hardening.client_alive_count_max":         "2",
		"ssh.hardening.ignore_rhosts_yes":              "1",
		"ssh.hardening.kerberos_auth_no":               "1",
		"ssh.hardening.gssapi_auth_no":                 "1",
		"ssh.hardening.use_pam_yes":                    "1",
		"ssh.hardening.banner_configured":              "1",
		"ssh.hardening.max_sessions":                   "4",
		"auth.pwquality.minlen":                        "14",
		"auth.pwquality.minclass":                      "3",
		"auth.pwquality.dictcheck":                     "1",
		"auth.pwquality.enforcing":                     "1",
		"auth.pwquality.usercheck":                     "1",
		"auth.faillock.deny":                           "5",
		"auth.faillock.unlock_time":                    "900",
		"auth.login_defs.pass_min_days":                "1",
		"auth.login_defs.pass_max_days":                "90",
		"auth.login_defs.pass_warn_age":                "7",
		"auth.login_defs.strong_encrypt":               "1",
		"auth.limits.hard_core_zero":                   "1",
		"systemd.coredump.storage_none":                "1",
		"systemd.coredump.process_size_zero":           "1",
		"systemd.journald.compress_yes":                "1",
		"systemd.journald.max_use_set":                 "1",
		"systemd.resolved.llmnr_no":                    "1",
		"systemd.resolved.mdns_no":                     "1",
		"systemd.system.ctrl_alt_del_none":             "1",
		"systemd.system.dump_core_no":                  "1",
		"systemd.system.default_limit_core_zero":       "1",
		"audit.rule.time_change":                       "1",
		"audit.rule.identity":                          "1",
		"audit.rule.network_env":                       "1",
		"audit.rule.mac_policy":                        "1",
		"audit.rule.logins":                            "1",
		"audit.rule.session":                           "1",
		"audit.rule.perm_mod":                          "1",
		"audit.rule.unauth_access":                     "1",
		"audit.rule.mounts":                            "1",
		"audit.rule.sudoers":                           "1",
		"audit.rule.modules":                           "1",
		"mount.var_log.hardened_opts":                  "1",
		"mount.home.nosuid":                            "1",
		"mount.boot.nodev_nosuid":                      "1",
		"fs.etc_passwd_backup.perm_valid":              "1",
		"fs.etc_shadow_backup.perm_valid":              "1",
		"fs.etc_group_backup.perm_valid":               "1",
		"fs.etc_issue.perm_valid":                      "1",
		"fs.etc_crontab.perm_valid":                    "1",
		"fs.etc_cron_d.perm_valid":                     "1",
		"sudo.passwd_tries_bounded":                    "1",
		"sudo.timestamp_timeout_min":                   "5",
		"tls.openssl.min_protocol_hardened":            "1",
		"tls.crypto_policy.not_legacy":                 "1",
		"tls.ca_trust_dir.perm_valid":                  "1",
		"pkg.localpkg_gpgcheck":                        "1",
		"pkg.no_legacy_apt_trusted_gpg":                "1",
	}
	for _, w := range []string{
		"nginx", "apache", "caddy", "haproxy", "traefik",
		"postgresql", "mysql", "mongodb", "redis", "memcached",
		"elasticsearch", "opensearch", "rabbitmq", "kafka", "mosquitto",
		"samba", "nfs", "vsftpd", "bind", "unbound", "dnsmasq",
		"postfix", "dovecot", "exim", "grafana", "prometheus",
		"jenkins", "gitlab_runner", "github_runner", "azdo_agent", "libvirt",
	} {
		m["workload."+w+".present"] = "false"
	}
	for _, it := range controlspec.LinuxV4 {
		switch it.Eval {
		case controlspec.EvalBool:
			m[it.Key] = it.Want
		case controlspec.EvalNotEq:
			if it.Want == "" {
				m[it.Key] = "configured"
			} else {
				m[it.Key] = it.Want + "-hardened"
			}
		case controlspec.EvalMin:
			m[it.Key] = strconv.Itoa(it.Num + 1)
		case controlspec.EvalMax:
			m[it.Key] = strconv.Itoa(it.Num)
		case controlspec.EvalRange:
			m[it.Key] = strconv.Itoa(it.Num)
		default:
			if it.Want == "" {
				m[it.Key] = "configured"
			} else {
				m[it.Key] = it.Want
			}
		}
	}
	return m
}

func cloneKV(in map[string]string) map[string]string {
	out := make(map[string]string, len(in))
	for k, v := range in {
		out[k] = v
	}
	return out
}

// TestHardeningMatrixEightScenarios validates all 8 required hardening and
// incomplete-evidence scenarios end-to-end.
func TestHardeningMatrixEightScenarios(t *testing.T) {
	freshDB := &domain.VulnDBStatus{Available: true, Stale: false, DistroCovered: true, AdvisoryCount: 5000, AgeHours: 2, Source: "OSV"}
	baseFiles := []domain.File{{ID: "f1", Path: "/usr/bin", Device: 1, Inode: 100, Mode: 0o755, UID: 0, GID: 0, ACL: domain.NotObserved}}
	obsTime := time.Date(2026, 12, 12, 12, 0, 0, 0, time.UTC)

	evalScenario := func(name, baseline, env string, kv map[string]string, states map[string]domain.State, errs map[string]string, db *domain.VulnDBStatus, vulns []domain.Vulnerability) (domain.BaselineAssessment, []domain.Finding) {
		obs := append(makeHostObs("host1", kv, states, errs),
			domain.Fact("f1", "file.metadata", "mode=0755 uid=0 gid=0 inode=100 device=1", "/usr/bin", "filesystem", domain.Observed, obsTime),
		)
		snap := &domain.Snapshot{
			Host:            domain.Host{ID: "host1", OS: "linux", Architecture: "amd64"},
			Platform:        &domain.PlatformInfo{Environment: env, DistroID: "ubuntu", DistroVersion: "24.04", PackageManager: "apt"},
			Files:           baseFiles,
			Packages:        []domain.Package{{Name: "openssl", Version: "3.0.13-0ubuntu3.4", Manager: "apt"}},
			VulnDB:          db,
			Vulnerabilities: vulns,
			Observations:    obs,
			Coverage:        []domain.Coverage{{Collector: "filesystem", Complete: true}},
			Processes:       []domain.Process{{ID: "p1", PID: 100, Name: "sshd"}},
			Sockets:         []domain.Socket{{ID: "s1", State: "LISTEN", Address: "0.0.0.0", Port: 22, Owners: []string{"p1"}}},
		}
		_, _ = graph.Build(snap)
		correlation.EvaluateCrossDomain(snap)
		_, a, fs := assessment.Evaluate(snap, assessment.Options{Baseline: baseline, EmitFindings: true})
		return a, append(snap.Findings, fs...)
	}

	// 1. Fresh unhardened Linux -> FAIL
	freshKV := cloneKV(hardenedLinuxKV())
	freshKV["firewall.active"] = "false"
	freshKV["kernel.kptr_restrict"] = "0"
	freshKV["kernel.dmesg_restrict"] = "0"
	freshKV["ssh.password_authentication"] = "yes"
	freshKV["audit.running"] = "0"
	a1, f1 := evalScenario("fresh-linux", "server", "native", freshKV, nil, nil, freshDB, nil)
	if a1.Verdict != domain.VerdictFail || a1.MandatoryFailed < 4 {
		t.Fatalf("scenario 1 (fresh Linux): expected FAIL with >=4 mandatory failures, got %+v", a1)
	}
	foundXDom := false
	for _, f := range f1 {
		if f.RuleID == "LASA-XDOM-001" {
			foundXDom = true
		}
	}
	if !foundXDom {
		t.Fatal("scenario 1: expected cross-domain unfirewalled listener finding LASA-XDOM-001")
	}

	// 2. Intentionally insecure Linux -> FAIL (critical/high controls + CVE)
	insecKV := cloneKV(freshKV)
	insecKV["auth.uid0_extra_accounts"] = "1"
	insecKV["ssh.permit_root_login"] = "yes"
	insecKV["pkg.repo_unsigned_count"] = "2"
	insecKV["persist.ld_so_preload_present"] = "1"
	a2, _ := evalScenario("insecure-linux", "server", "native", insecKV, nil, nil, freshDB, []domain.Vulnerability{
		{ID: "CVE-2025-0001", Package: "openssl", InstalledVersion: "3.0.13-0ubuntu3.1", FixedVersion: "3.0.13-0ubuntu3.4", Severity: "critical", Ecosystem: "Ubuntu:24.04", AdvisorySource: "OSV/Ubuntu:24.04"},
	})
	if a2.Verdict != domain.VerdictFail || a2.MandatoryFailed <= a1.MandatoryFailed {
		t.Fatalf("scenario 2 (insecure Linux): expected more failures than fresh Linux (%d vs %d)", a2.MandatoryFailed, a1.MandatoryFailed)
	}

	// 3. Partially hardened Linux -> FAIL (fewer failures than fresh)
	partKV := cloneKV(freshKV)
	partKV["firewall.active"] = "true"
	partKV["kernel.kptr_restrict"] = "2"
	partKV["kernel.dmesg_restrict"] = "1"
	a3, _ := evalScenario("partial-linux", "server", "native", partKV, nil, nil, freshDB, nil)
	if a3.Verdict != domain.VerdictFail || a3.MandatoryFailed >= a1.MandatoryFailed {
		t.Fatalf("scenario 3 (partial Linux): expected FAIL with fewer failures than fresh (%d vs %d)", a3.MandatoryFailed, a1.MandatoryFailed)
	}

	// 4. Hardened Linux with fresh vuln DB -> PASS
	a4, _ := evalScenario("hardened-linux", "server", "native", hardenedLinuxKV(), nil, nil, freshDB, nil)
	if a4.Verdict != domain.VerdictPass || a4.MandatoryFailed != 0 || a4.MandatoryUnknown != 0 {
		t.Fatalf("scenario 4 (hardened Linux): expected PASS, got %+v", a4)
	}

	// 5. Fresh unhardened WSL2 -> FAIL (interop, Windows PATH, DrvFs without metadata)
	wslFreshKV := cloneKV(hardenedLinuxKV())
	wslFreshKV["platform.environment"] = "wsl2"
	wslFreshKV["platform.wsl_version"] = "2"
	wslFreshKV["wsl.interop_enabled"] = "true"
	wslFreshKV["wsl.append_windows_path"] = "true"
	wslFreshKV["wsl.automount_enabled"] = "true"
	wslFreshKV["wsl.automount_metadata"] = "false"
	wslFreshKV["wsl.windows_mounts_without_metadata"] = "1"
	a5, _ := evalScenario("fresh-wsl2", "auto", "wsl2", wslFreshKV, nil, nil, freshDB, nil)
	if a5.Baseline != "wsl" || a5.Verdict != domain.VerdictFail || a5.MandatoryFailed < 3 {
		t.Fatalf("scenario 5 (fresh WSL2): expected auto-detected wsl FAIL with >=3 WSL failures, got %+v", a5)
	}

	// 6. Hardened/restricted WSL2 with fresh vuln DB -> PASS
	wslHardKV := cloneKV(wslFreshKV)
	wslHardKV["wsl.interop_enabled"] = "false"
	wslHardKV["wsl.runtime_interop_enabled"] = "false"
	wslHardKV["wsl.append_windows_path"] = "false"
	wslHardKV["wsl.runtime_windows_path_entries"] = "0"
	wslHardKV["wsl.automount_metadata"] = "true"
	wslHardKV["wsl.windows_mounts"] = "1"
	wslHardKV["wsl.windows_mounts_without_metadata"] = "0"
	wslHardKV["wsl.config_runtime_drift_count"] = "0"
	a6, _ := evalScenario("hardened-wsl2", "auto", "wsl2", wslHardKV, nil, nil, freshDB, nil)
	if a6.Baseline != "wsl" || a6.Verdict != domain.VerdictPass {
		t.Fatalf("scenario 6 (hardened WSL2): expected auto-detected wsl PASS, got %+v", a6)
	}

	// 7. Missing vulnerability DB -> INCONCLUSIVE (never PASS!)
	a7, _ := evalScenario("missing-vulndb", "server", "native", hardenedLinuxKV(), nil, nil, &domain.VulnDBStatus{Available: false, Reason: "not found"}, nil)
	if a7.Verdict != domain.VerdictInconclusive || a7.MandatoryUnknown == 0 {
		t.Fatalf("scenario 7 (missing vuln DB): expected INCONCLUSIVE, got %+v", a7)
	}

	// 8. Insufficient scanner privileges -> INCONCLUSIVE (never PASS!)
	unprivStates := map[string]domain.State{
		"auth.shadow_empty_passwords": domain.Unknown,
		"sudo.nopasswd_all":           domain.Unknown,
	}
	unprivErrs := map[string]string{
		"auth.shadow_empty_passwords": "PERMISSION_DENIED",
		"sudo.nopasswd_all":           "PERMISSION_DENIED",
	}
	a8, _ := evalScenario("unprivileged", "server", "native", hardenedLinuxKV(), unprivStates, unprivErrs, freshDB, nil)
	if a8.Verdict != domain.VerdictInconclusive || a8.MandatoryUnknown < 2 {
		t.Fatalf("scenario 8 (insufficient privileges): expected INCONCLUSIVE with >=2 unknown mandatory controls, got %+v", a8)
	}
}

func TestCLIControlsListAndDBStatus(t *testing.T) {
	var out, errOut bytes.Buffer
	cmd := cli.New(&out, &errOut)
	cmd.SetArgs([]string{"controls", "list", "--format", "json"})
	if err := cmd.Execute(); err != nil {
		t.Fatalf("controls list failed: %v (%s)", err, errOut.String())
	}
	var payload struct {
		Count int `json:"count"`
	}
	if err := json.Unmarshal(out.Bytes(), &payload); err != nil {
		t.Fatalf("invalid controls JSON: %v", err)
	}
	if payload.Count < 100 {
		t.Fatalf("expected >= 100 controls from CLI, got %d", payload.Count)
	}

	out.Reset()
	errOut.Reset()
	cmd2 := cli.New(&out, &errOut)
	cmd2.SetArgs([]string{"db", "status", "--input", "/nonexistent/lasa/vulndb.json", "--format", "json"})
	if err := cmd2.Execute(); err != nil {
		t.Fatalf("db status failed: %v", err)
	}
	if !strings.Contains(out.String(), `"available": false`) {
		t.Fatalf("expected missing DB status JSON, got %s", out.String())
	}
}
