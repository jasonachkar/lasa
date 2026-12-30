package darwin

import (
	"context"
	"errors"
	"net"
	"os"
	"path"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/jasonachkar/lasa/internal/collector"
	"github.com/jasonachkar/lasa/internal/domain"
	darwinplat "github.com/jasonachkar/lasa/internal/platform/darwin"
)

// ExtendedHardeningCollector collects 128 additional read-only, zero-subprocess
// macOS security controls across XNU AMFI/MACF/Lockdown sysctls, IPv4/IPv6/TCP/PF
// network hardening, OpenSSH deep directives, PAM/sudo/account file integrity,
// PowerManagement/mount/sticky-bit storage hardening, filesystem permissions,
// logging/newsyslog/ASL/daemons, sharing/CUPS/NFS/FTP exposure, app/Mach-O/Finder/Terminal
// hardening, exposed workload ports, and software update/runtime hygiene.
type ExtendedHardeningCollector struct {
	Host   darwinplat.HostReader
	HostID string
}

func (c ExtendedHardeningCollector) Descriptor() collector.Descriptor {
	return collector.Descriptor{
		ID:       "darwin-extended-hardening",
		Version:  "1",
		Features: []string{"macos-platform", "macos-firewall", "macos-ssh", "macos-accounts", "macos-storage", "macos-filesystem", "macos-logging", "macos-sharing", "macos-apps", "macos-workloads", "macos-software"},
	}
}

func (c ExtendedHardeningCollector) Collect(ctx context.Context) (b domain.Batch) {
	const cid = "darwin-extended-hardening"
	b = collector.Begin(cid, "macOS extended XNU AMFI/MACF/network sysctls, SSH, PAM, sudo, mounts, filesystem perms, daemons, and workload ports")
	defer collector.Finish(&b)

	if c.Host == nil {
		b.Coverage.Inconclusive++
		return b
	}
	if cancelled(ctx) {
		b.Coverage.Skipped++
		return b
	}

	now := time.Now().UTC()
	hostID := c.HostID
	if hostID == "" {
		hostID = c.Host.HostID()
	}
	gaps := &gapHost{HostReader: c.Host}
	c.Host = gaps
	emit := func(o domain.Observation) {
		o = gaps.guard(o)
		b.Observations = append(b.Observations, o)
		recordCoverage(&b.Coverage, o)
	}

	sys, sysErr := c.Host.Sysctl()
	procs, procTruncated, procErr := c.Host.Processes(MaxProcesses)
	if procTruncated && procErr == nil {
		procErr = errEnumerationLimit
		b.Coverage.Skipped++
	}
	procSet := map[string]bool{}
	for _, p := range procs {
		procSet[strings.ToLower(p.Comm)] = true
	}
	socks, sockErr := completeSockets(c.Host)

	// 1. XNU AMFI, MACF, Lockdown Mode, Boot.plist & RSR (18)
	emitSysctl := func(sysKey string) {
		emit(emitDarwinSysctl(hostID, "macos.sysctl."+sysKey, sysKey, cid, sys, sysErr, now))
	}
	for _, sk := range []string{
		"security.mac.amfi.force_policy",
		"security.mac.amfi.developer_mode_status",
		"security.mac.amfi.launch_constraints_enforced",
		"security.mac.amfi.hsp_enable",
		"security.mac.amfi.allow_only_platform_code",
		"security.mac.lockdown_mode_state_public",
		"security.mac.vnode_enforce",
		"security.mac.proc_enforce",
		"security.mac.socket_enforce",
		"security.mac.vm_enforce",
		"security.mac.system_enforce",
		"security.mac.device_enforce",
		"security.mac.pipe_enforce",
		"security.mac.posixshm_enforce",
		"security.mac.sysvshm_enforce",
		"kern.safeboot",
	} {
		emitSysctl(sk)
	}

	suDict, suSrc, suErr := readPlistWithManaged(
		c.Host,
		"/Library/Managed Preferences/com.apple.SoftwareUpdate.plist",
		"/Library/Preferences/com.apple.SoftwareUpdate.plist",
	)
	if v, ok := plistBoolAny(suDict, "SplatEnabled"); ok {
		emit(obsBool(hostID, "macos.platform.rapid_security_response_enabled", v, suSrc, cid, now))
	} else {
		emit(obsUnknown(hostID, "macos.platform.rapid_security_response_enabled", suSrc, cid, "SplatEnabled not observed in SoftwareUpdate plist", suErr, now))
	}
	if bootDict, berr := c.Host.ReadPlist("/Library/Preferences/SystemConfiguration/com.apple.Boot.plist"); berr == nil {
		kf, _ := darwinplat.PlistString(bootDict, "Kernel Flags")
		emit(obsBool(hostID, "macos.platform.boot_plist_flags_clean", countUnsafeBootArgs(kf) == 0, "/Library/Preferences/SystemConfiguration/com.apple.Boot.plist", cid, now))
	} else {
		emit(obsUnknown(hostID, "macos.platform.boot_plist_flags_clean", "/Library/Preferences/SystemConfiguration/com.apple.Boot.plist", cid, "com.apple.Boot.plist unreadable", berr, now))
	}

	// 2. XNU Network Stack & PF Deep Hardening (16)
	for _, sk := range []string{
		"net.inet.ip.forwarding",
		"net.inet6.ip6.forwarding",
		"net.inet.ip.redirect",
		"net.inet6.ip6.redirect",
		"net.inet.icmp.drop_redirect",
		"net.inet.ip.sourceroute",
		"net.inet.ip.accept_sourceroute",
		"net.inet.tcp.blackhole",
		"net.inet.udp.blackhole",
		"net.inet.tcp.randomize_timestamps",
		"net.inet.tcp.rfc1323",
	} {
		emitSysctl(sk)
	}
	if pfRaw, err := c.Host.ReadFile("/etc/pf.conf", MaxConfigBytes); err == nil {
		hasScrub, hasAntispoof := false, false
		for _, raw := range strings.Split(string(pfRaw), "\n") {
			l := strings.ToLower(strings.TrimSpace(stripInlineHashComment(raw)))
			if l == "" {
				continue
			}
			fields := strings.Fields(l)
			if len(fields) == 0 {
				continue
			}
			switch fields[0] {
			case "scrub", "scrub-anchor":
				hasScrub = true
			case "antispoof":
				hasAntispoof = true
			}
		}
		emit(obsBool(hostID, "macos.firewall.pf.scrub_configured", hasScrub, "/etc/pf.conf", cid, now))
		emit(obsBool(hostID, "macos.firewall.pf.antispoof_configured", hasAntispoof, "/etc/pf.conf", cid, now))
	} else {
		emit(obsUnknown(hostID, "macos.firewall.pf.scrub_configured", "/etc/pf.conf", cid, "/etc/pf.conf unreadable", err, now))
		emit(obsUnknown(hostID, "macos.firewall.pf.antispoof_configured", "/etc/pf.conf", cid, "/etc/pf.conf unreadable", err, now))
	}
	c.emitPermCheck(hostID, cid, now, "/etc/pf.conf", "macos.firewall.pf.conf_perm_valid", 0o022, false, emit)
	if sockErr == nil {
		emit(obsInt(hostID, "macos.firewall.sockets.telnet_ftp_rsh_count", countNonLoopbackPorts(socks, 21, 23, 513, 514), "sysctl:pcblist_n", cid, now))
		emit(obsInt(hostID, "macos.firewall.sockets.vnc_rdp_exposed_count", countNonLoopbackPorts(socks, 5900, 3389), "sysctl:pcblist_n", cid, now))
	} else {
		emit(obsUnknown(hostID, "macos.firewall.sockets.telnet_ftp_rsh_count", "sysctl:pcblist_n", cid, "socket table unavailable", sockErr, now))
		emit(obsUnknown(hostID, "macos.firewall.sockets.vnc_rdp_exposed_count", "sysctl:pcblist_n", cid, "socket table unavailable", sockErr, now))
	}

	// 3. OpenSSH Deep Directives (14)
	c.collectSSHDeep(hostID, cid, now, emit)

	// 4. PAM, LoginWindow, Sudoers & Account Files (14)
	c.collectAccountsPAMDeep(hostID, cid, now, emit)

	// 5. Storage PowerManagement, Mounts & Sticky Bits (10)
	c.collectStorageDeep(hostID, cid, now, emit)

	// 6. Filesystem Permissions (14)
	fsChecks := []struct {
		p        string
		key      string
		badMask  uint32
		optional bool
	}{
		{"/etc/hosts", "macos.fs.etc_hosts_perm_valid", 0o022, false},
		{"/etc/resolv.conf", "macos.fs.etc_resolv_perm_valid", 0o002, false},
		{"/etc/newsyslog.conf", "macos.fs.newsyslog_conf_perm_valid", 0o022, false},
		{"/etc/asl.conf", "macos.fs.asl_conf_perm_valid", 0o022, true},
		{"/etc/cups/cupsd.conf", "macos.fs.cupsd_conf_perm_valid", 0o002, true},
		{"/Library/Preferences", "macos.fs.lib_prefs_perm_valid", 0o002, false},
		{"/Library/Application Support", "macos.fs.lib_appsupport_perm_valid", 0o002, false},
		{"/Library/Extensions", "macos.fs.lib_extensions_perm_valid", 0o002, false},
		{"/Library/LaunchDaemons", "macos.fs.lib_launchdaemons_perm_valid", 0o022, false},
		{"/Library/LaunchAgents", "macos.fs.lib_launchagents_perm_valid", 0o022, false},
		{"/Library/PrivilegedHelperTools", "macos.fs.lib_helpers_perm_valid", 0o022, true},
		{"/Library/Security", "macos.fs.lib_security_perm_valid", 0o002, false},
		{"/Applications", "macos.fs.applications_dir_perm_valid", 0o002, false},
		{"/usr/local/bin", "macos.fs.usr_local_bin_perm_valid", 0o002, true},
	}
	for _, fc := range fsChecks {
		c.emitPermCheck(hostID, cid, now, fc.p, fc.key, fc.badMask, fc.optional, emit)
	}

	// 7. Logging, Newsyslog, ASL & Daemons (8)
	c.collectLoggingDeep(hostID, cid, now, procSet, procErr == nil, emit)

	// 8. Sharing & Legacy Network Daemons (8)
	c.collectSharingDeep(hostID, cid, now, procSet, procErr, socks, sockErr, emit)

	// 9. Apps, Mach-O, Finder & Terminal (10)
	c.collectAppsDeep(hostID, cid, now, emit)

	// 10. Exposed Workload Ports (8)
	wklPorts := []struct {
		key   string
		ports []uint16
	}{
		{"macos.workloads.docker_api_unexposed", []uint16{2375, 2376}},
		{"macos.workloads.k8s_api_unexposed", []uint16{6443, 10250}},
		{"macos.workloads.elasticsearch_unexposed", []uint16{9200, 9300}},
		{"macos.workloads.memcached_unexposed", []uint16{11211}},
		{"macos.workloads.mongodb_unexposed", []uint16{27017}},
		{"macos.workloads.postgres_unexposed", []uint16{5432}},
		{"macos.workloads.redis_unexposed", []uint16{6379}},
		{"macos.workloads.mysql_unexposed", []uint16{3306}},
	}
	for _, wp := range wklPorts {
		if sockErr == nil {
			emit(obsBool(hostID, wp.key, countNonLoopbackPorts(socks, wp.ports...) == 0, "sysctl:pcblist_n", cid, now))
		} else {
			emit(obsUnknown(hostID, wp.key, "sysctl:pcblist_n", cid, "socket table unavailable", sockErr, now))
		}
	}

	// 11. Software Updates & Runtime Hygiene (8)
	c.collectSoftwareDeep(hostID, cid, now, suDict, suSrc, suErr, emit)

	return b
}

func (c ExtendedHardeningCollector) emitPermCheck(hostID, cid string, now time.Time, p, key string, badMask uint32, optional bool, emit func(domain.Observation)) {
	st, err := c.Host.Stat(p)
	if err != nil {
		if optional && errors.Is(err, os.ErrNotExist) {
			emit(obsNA(hostID, key, "not_present", p, cid, now))
		} else {
			emit(obsUnknown(hostID, key, p, cid, p+" stat unavailable", err, now))
		}
		return
	}
	if st.IsSymlink {
		// Resolve common macOS symlinks like /etc/resolv.conf -> /var/run/resolv.conf.
		if st.SymlinkTarget != "" && strings.HasPrefix(st.SymlinkTarget, "/") {
			if tst, terr := c.Host.Stat(st.SymlinkTarget); terr == nil {
				st = tst
			}
		}
	}
	valid := st.UID == 0 && (st.Mode&badMask) == 0
	emit(obsBool(hostID, key, valid, p, cid, now))
}

func (c ExtendedHardeningCollector) collectSSHDeep(hostID, cid string, now time.Time, emit func(domain.Observation)) {
	resetGaps(c.Host)
	opts := map[string]string{}
	configRead := false
	if raw, err := c.Host.ReadFile("/etc/ssh/sshd_config", MaxConfigBytes); err == nil {
		configRead = true
		parseSSHDConfig(string(raw), opts)
	}
	if entries, _, err := c.Host.ReadDir("/etc/ssh/sshd_config.d", 128); err == nil {
		sort.Strings(entries)
		for _, name := range entries {
			if strings.HasSuffix(name, ".conf") && !strings.HasPrefix(name, ".") {
				if raw, rerr := c.Host.ReadFile(path.Join("/etc/ssh/sshd_config.d", name), MaxConfigBytes); rerr == nil {
					configRead = true
					parseSSHDConfig(string(raw), opts)
				}
			}
		}
	}
	c.emitPermCheck(hostID, cid, now, "/etc/ssh/sshd_config", "macos.ssh.sshd_config_perm_valid", 0o022, false, emit)

	if !configRead {
		for _, k := range []string{
			"macos.ssh.allow_agent_forwarding_no", "macos.ssh.permit_tunnel_no",
			"macos.ssh.compression_no", "macos.ssh.hostbased_auth_no",
			"macos.ssh.ignore_rhosts_yes", "macos.ssh.strict_modes_yes",
			"macos.ssh.permit_user_env_no", "macos.ssh.use_pam_yes",
			"macos.ssh.disable_forwarding_yes", "macos.ssh.banner_configured",
			"macos.ssh.max_sessions", "macos.ssh.login_grace_time",
			"macos.ssh.log_level_info_or_verbose",
		} {
			emit(obsUnknown(hostID, k, "/etc/ssh/sshd_config", cid, "/etc/ssh/sshd_config unreadable", nil, now))
		}
		return
	}
	valOr := func(k, def string) string {
		if v, ok := opts[k]; ok && v != "" {
			return strings.ToLower(strings.TrimSpace(v))
		}
		return def
	}
	const src = "/etc/ssh/sshd_config"
	emit(obsBool(hostID, "macos.ssh.allow_agent_forwarding_no", valOr("allowagentforwarding", "yes") == "no", src, cid, now))
	emit(obsBool(hostID, "macos.ssh.permit_tunnel_no", valOr("permittunnel", "no") == "no", src, cid, now))
	emit(obsBool(hostID, "macos.ssh.compression_no", valOr("compression", "delayed") == "no", src, cid, now))
	emit(obsBool(hostID, "macos.ssh.hostbased_auth_no", valOr("hostbasedauthentication", "no") == "no", src, cid, now))
	emit(obsBool(hostID, "macos.ssh.ignore_rhosts_yes", valOr("ignorerhosts", "yes") == "yes", src, cid, now))
	emit(obsBool(hostID, "macos.ssh.strict_modes_yes", valOr("strictmodes", "yes") == "yes", src, cid, now))
	emit(obsBool(hostID, "macos.ssh.permit_user_env_no", valOr("permituserenvironment", "no") == "no", src, cid, now))
	emit(obsBool(hostID, "macos.ssh.use_pam_yes", valOr("usepam", "yes") == "yes", src, cid, now))
	emit(obsBool(hostID, "macos.ssh.disable_forwarding_yes", valOr("disableforwarding", "no") == "yes", src, cid, now))
	banner := valOr("banner", "none")
	emit(obsBool(hostID, "macos.ssh.banner_configured", banner != "" && banner != "none", src, cid, now))
	if n, err := strconv.Atoi(valOr("maxsessions", "10")); err == nil {
		emit(obsInt(hostID, "macos.ssh.max_sessions", n, src, cid, now))
	} else {
		emit(obsUnknown(hostID, "macos.ssh.max_sessions", src, cid, "invalid MaxSessions", err, now))
	}
	if n := parseDurationSec(valOr("logingracetime", "120")); n >= 0 {
		emit(obsInt(hostID, "macos.ssh.login_grace_time", n, src, cid, now))
	} else {
		emit(obsUnknown(hostID, "macos.ssh.login_grace_time", src, cid, "invalid LoginGraceTime", nil, now))
	}
	ll := valOr("loglevel", "info")
	emit(obsBool(hostID, "macos.ssh.log_level_info_or_verbose", ll == "info" || ll == "verbose", src, cid, now))
}

func stripInlineHashComment(line string) string {
	inQuote := byte(0)
	for i := 0; i < len(line); i++ {
		c := line[i]
		if inQuote != 0 {
			if c == '\\' && inQuote == '"' && i+1 < len(line) {
				i++
				continue
			}
			if c == inQuote {
				inQuote = 0
			}
			continue
		}
		if c == '"' || c == '\'' {
			inQuote = c
			continue
		}
		if c == '#' && (i == 0 || line[i-1] == ' ' || line[i-1] == '\t') {
			return line[:i]
		}
	}
	return line
}

func isLoopbackCUPSListen(addr string) bool {
	if strings.HasPrefix(addr, "/") {
		return true
	}
	host := addr
	if h, _, err := net.SplitHostPort(addr); err == nil {
		host = h
	}
	host = strings.ToLower(strings.Trim(strings.TrimSpace(host), "[]"))
	return host == "localhost" || domain.IsLoopbackAddr(host)
}

func isSudoDefaultsLine(l string) bool {
	if !strings.HasPrefix(l, "defaults") {
		return false
	}
	if len(l) == len("defaults") {
		return false
	}
	switch l[len("defaults")] {
	case ' ', '\t', ':', '>', '@', '!':
		return true
	default:
		return false
	}
}

func parseDurationSec(s string) int {
	s = strings.TrimSpace(strings.ToLower(s))
	if s == "" {
		return -1
	}
	total := 0
	i := 0
	for i < len(s) {
		numStart := i
		for i < len(s) && s[i] >= '0' && s[i] <= '9' {
			i++
		}
		if i == numStart {
			return -1
		}
		n, err := strconv.Atoi(s[numStart:i])
		if err != nil || n < 0 {
			return -1
		}
		mult := 1
		if i < len(s) {
			switch s[i] {
			case 's':
				mult = 1
			case 'm':
				mult = 60
			case 'h':
				mult = 3600
			case 'd':
				mult = 86400
			case 'w':
				mult = 604800
			default:
				return -1
			}
			i++
		}
		total += n * mult
	}
	return total
}

func (c ExtendedHardeningCollector) collectAccountsPAMDeep(hostID, cid string, now time.Time, emit func(domain.Observation)) {
	resetGaps(c.Host)
	// PAM sudo & authorization file permissions + content hygiene.
	c.emitPermCheck(hostID, cid, now, "/etc/pam.d/sudo", "macos.pam.sudo_local_perm_valid", 0o022, false, emit)
	c.emitPermCheck(hostID, cid, now, "/etc/pam.d/authorization", "macos.pam.authorization_perm_valid", 0o022, false, emit)

	pamSudoRead := false
	hasPermit := false
	for _, pp := range []string{"/etc/pam.d/sudo", "/etc/pam.d/sudo_local"} {
		if raw, err := c.Host.ReadFile(pp, MaxConfigBytes); err == nil {
			pamSudoRead = true
			for _, line := range strings.Split(string(raw), "\n") {
				l := strings.TrimSpace(stripInlineHashComment(line))
				if l != "" && strings.Contains(l, "pam_permit.so") {
					hasPermit = true
				}
			}
		}
	}
	if pamSudoRead {
		emit(obsBool(hostID, "macos.pam.no_pam_permit_in_sudo", !hasPermit, "/etc/pam.d/sudo", cid, now))
	} else {
		emit(obsUnknown(hostID, "macos.pam.no_pam_permit_in_sudo", "/etc/pam.d/sudo", cid, "/etc/pam.d/sudo unreadable", nil, now))
	}

	if entries, _, err := c.Host.ReadDir("/etc/pam.d", 128); err == nil {
		hasNullok := false
		for _, name := range entries {
			if strings.HasPrefix(name, ".") {
				continue
			}
			if raw, rerr := c.Host.ReadFile(path.Join("/etc/pam.d", name), MaxConfigBytes); rerr == nil {
				for _, line := range strings.Split(string(raw), "\n") {
					l := strings.TrimSpace(stripInlineHashComment(line))
					if l != "" && strings.Contains(strings.ToLower(l), "nullok") {
						hasNullok = true
					}
				}
			}
		}
		emit(obsBool(hostID, "macos.pam.no_nullok_in_auth", !hasNullok, "/etc/pam.d", cid, now))
	} else {
		emit(obsUnknown(hostID, "macos.pam.no_nullok_in_auth", "/etc/pam.d", cid, "/etc/pam.d unreadable", err, now))
	}

	resetGaps(c.Host)
	// LoginWindow console access & banner.
	lwDict, lwSrc, lwErr := readPlistWithManaged(c.Host, "/Library/Managed Preferences/com.apple.loginwindow.plist", "/Library/Preferences/com.apple.loginwindow.plist")
	if lwDict != nil {
		if v, ok := plistBoolAny(lwDict, "DisableConsoleAccess"); ok {
			emit(obsBool(hostID, "macos.accounts.loginwindow_console_disabled", v, lwSrc, cid, now))
		} else {
			emit(obsBool(hostID, "macos.accounts.loginwindow_console_disabled", false, lwSrc, cid, now))
		}
		txt, _ := darwinplat.PlistString(lwDict, "LoginwindowText")
		emit(obsBool(hostID, "macos.accounts.loginwindow_banner_set", strings.TrimSpace(txt) != "", lwSrc, cid, now))
	} else {
		emit(obsUnknown(hostID, "macos.accounts.loginwindow_console_disabled", lwSrc, cid, "loginwindow plist unreadable", lwErr, now))
		emit(obsUnknown(hostID, "macos.accounts.loginwindow_banner_set", lwSrc, cid, "loginwindow plist unreadable", lwErr, now))
	}

	resetGaps(c.Host)
	// /etc/passwd, /etc/group, /etc/shells, /etc/sudoers, /etc/sudoers.d permissions.
	c.emitPermCheck(hostID, cid, now, "/etc/passwd", "macos.accounts.etc_passwd_perm_valid", 0o022, false, emit)
	c.emitPermCheck(hostID, cid, now, "/etc/group", "macos.accounts.etc_group_perm_valid", 0o022, false, emit)
	if raw, err := c.Host.ReadFile("/etc/shells", MaxConfigBytes); err == nil {
		validShells := true
		if st, serr := c.Host.Stat("/etc/shells"); serr == nil && (st.UID != 0 || (st.Mode&0o022) != 0) {
			validShells = false
		}
		for _, line := range strings.Split(string(raw), "\n") {
			l := strings.TrimSpace(line)
			if l == "" || strings.HasPrefix(l, "#") {
				continue
			}
			if st, serr := c.Host.Stat(l); serr == nil && (st.Mode&0o002) != 0 {
				validShells = false
			}
		}
		emit(obsBool(hostID, "macos.accounts.etc_shells_valid", validShells, "/etc/shells", cid, now))
	} else {
		emit(obsUnknown(hostID, "macos.accounts.etc_shells_valid", "/etc/shells", cid, "/etc/shells unreadable", err, now))
	}
	c.emitPermCheck(hostID, cid, now, "/etc/sudoers", "macos.accounts.sudoers_perm_valid", 0o137, false, emit)
	c.emitPermCheck(hostID, cid, now, "/etc/sudoers.d", "macos.accounts.sudoers_d_perm_valid", 0o027, true, emit)

	resetGaps(c.Host)
	// Sudo deep defaults (use_pty, logfile, env_reset).
	var sudoLines []string
	sudoOK := false
	var sudoErr error
	if raw, err := c.Host.ReadFile("/etc/sudoers", MaxConfigBytes); err == nil {
		sudoOK = true
		sudoLines = append(sudoLines, strings.Split(string(raw), "\n")...)
	} else {
		sudoErr = err
	}
	if entries, _, derr := c.Host.ReadDir("/etc/sudoers.d", 128); derr == nil {
		for _, name := range entries {
			if !strings.HasPrefix(name, ".") && !strings.Contains(name, ".") {
				if raw, rerr := c.Host.ReadFile(path.Join("/etc/sudoers.d", name), MaxConfigBytes); rerr == nil {
					sudoOK = true
					sudoLines = append(sudoLines, strings.Split(string(raw), "\n")...)
				} else if sudoErr == nil {
					sudoErr = rerr
				}
			}
		}
	}
	if sudoOK {
		usePty, hasLog, envReset := false, false, false
		for _, raw := range sudoLines {
			l := strings.ToLower(strings.TrimSpace(stripInlineHashComment(raw)))
			if !isSudoDefaultsLine(l) {
				continue
			}
			// Drop leading "Defaults[scope]" keyword token.
			fields := strings.Fields(l)
			if len(fields) < 2 {
				continue
			}
			rest := strings.Join(fields[1:], " ")
			for _, tok := range strings.Split(rest, ",") {
				tok = strings.TrimSpace(tok)
				switch {
				case tok == "use_pty":
					usePty = true
				case tok == "!use_pty":
					usePty = false
				case tok == "env_reset":
					envReset = true
				case tok == "!env_reset":
					envReset = false
				case strings.HasPrefix(tok, "logfile=") && len(tok) > len("logfile="):
					hasLog = true
				}
			}
		}
		emit(obsBool(hostID, "macos.accounts.sudo_use_pty", usePty, "/etc/sudoers", cid, now))
		emit(obsBool(hostID, "macos.accounts.sudo_logfile_configured", hasLog, "/etc/sudoers", cid, now))
		emit(obsBool(hostID, "macos.accounts.sudo_env_reset", envReset, "/etc/sudoers", cid, now))
	} else {
		emit(obsUnknown(hostID, "macos.accounts.sudo_use_pty", "/etc/sudoers", cid, "/etc/sudoers unreadable without elevated privileges", sudoErr, now))
		emit(obsUnknown(hostID, "macos.accounts.sudo_logfile_configured", "/etc/sudoers", cid, "/etc/sudoers unreadable without elevated privileges", sudoErr, now))
		emit(obsUnknown(hostID, "macos.accounts.sudo_env_reset", "/etc/sudoers", cid, "/etc/sudoers unreadable without elevated privileges", sudoErr, now))
	}
}

func (c ExtendedHardeningCollector) collectStorageDeep(hostID, cid string, now time.Time, emit func(domain.Observation)) {
	resetGaps(c.Host)
	power := readPowerConfig(c.Host)
	powerInt := func(v int64) string { return strconv.FormatInt(v, 10) }
	enabledIsWeak := func(a, b int64) bool { return a != 0 && b == 0 }
	disabledIsWeak := func(a, b int64) bool { return a == 0 && b != 0 }
	for _, setting := range []struct {
		key, name string
		normalize func(int64) string
		worse     func(a, b int64) bool
		weak      func(int64) bool
	}{
		{"display_sleep_min", "Display Sleep Timer", powerInt,
			func(a, b int64) bool { return (a < 1 || a > 15) && b >= 1 && b <= 15 }, func(v int64) bool { return v < 1 || v > 15 }},
		{"system_sleep_configured", "System Sleep Timer", func(v int64) string { return strconv.FormatBool(v > 0) },
			func(a, b int64) bool { return a <= 0 && b > 0 }, func(v int64) bool { return v <= 0 }},
		{"standby_enabled", "Standby Enabled", boolSetting, disabledIsWeak, func(v int64) bool { return v == 0 }},
		{"tcp_keepalive_off", "TCPKeepAlivePref", invertedBoolSetting, enabledIsWeak, func(v int64) bool { return v != 0 }},
		{"prioritize_net_sleep_off", "PrioritizeNetworkReachabilityOverSleep", invertedBoolSetting, enabledIsWeak, func(v int64) bool { return v != 0 }},
	} {
		for _, o := range powerObservations(power, hostID, "macos.storage.pmset."+setting.key, setting.name, cid, now, setting.normalize, setting.worse, setting.weak) {
			emit(o)
		}
	}

	if mounts, err := c.Host.Mounts(); err == nil && len(mounts) > 0 {
		rootRO := false
		rootSeen := false
		dataFound := false
		dataProtected := false
		for _, m := range mounts {
			if m.MountPoint == "/" {
				rootSeen = true
				rootRO = m.ReadOnly
			}
			if m.MountPoint == "/System/Volumes/Data" {
				dataFound = true
				dataProtected = m.FSType == "apfs"
			}
		}
		if rootSeen {
			emit(obsBool(hostID, "macos.storage.root_readonly", rootRO, "getfsstat:/", cid, now))
		} else {
			emit(obsUnknown(hostID, "macos.storage.root_readonly", "getfsstat:/", cid, "root mount not observed", nil, now))
		}
		if dataFound {
			emit(obsBool(hostID, "macos.storage.data_volume_apfs", dataProtected, "getfsstat:/System/Volumes/Data", cid, now))
		} else {
			emit(obsUnknown(hostID, "macos.storage.data_volume_apfs", "getfsstat:/System/Volumes/Data", cid, "APFS Data volume mount not observed", nil, now))
		}
	} else {
		emit(obsUnknown(hostID, "macos.storage.root_readonly", "getfsstat:/", cid, "mount table unavailable", err, now))
		emit(obsUnknown(hostID, "macos.storage.data_volume_apfs", "getfsstat:/System/Volumes/Data", cid, "mount table unavailable", err, now))
	}

	checkSticky := func(p, key string) {
		if st, err := c.Host.Stat(p); err == nil {
			emit(obsBool(hostID, key, (st.Mode&0o1000) != 0, p, cid, now))
		} else {
			emit(obsUnknown(hostID, key, p, cid, p+" stat unavailable", err, now))
		}
	}
	checkSticky("/private/tmp", "macos.storage.tmp_sticky_bit")
	checkSticky("/private/var/tmp", "macos.storage.var_tmp_sticky_bit")
	c.emitPermCheck(hostID, cid, now, "/cores", "macos.storage.cores_dir_not_world_writable", 0o002, true, emit)
}

func (c ExtendedHardeningCollector) collectLoggingDeep(hostID, cid string, now time.Time, procSet map[string]bool, procsOK bool, emit func(domain.Observation)) {
	resetGaps(c.Host)
	if raw, err := c.Host.ReadFile("/etc/newsyslog.conf", MaxConfigBytes); err == nil {
		rules := 0
		for _, l := range strings.Split(string(raw), "\n") {
			t := strings.TrimSpace(l)
			if t != "" && !strings.HasPrefix(t, "#") {
				rules++
			}
		}
		emit(obsBool(hostID, "macos.logging.newsyslog_configured", rules > 0, "/etc/newsyslog.conf", cid, now))
	} else {
		emit(obsUnknown(hostID, "macos.logging.newsyslog_configured", "/etc/newsyslog.conf", cid, "/etc/newsyslog.conf unreadable", err, now))
	}
	if entries, _, err := c.Host.ReadDir("/etc/newsyslog.d", 128); err == nil {
		ww := 0
		for _, n := range entries {
			if !strings.HasPrefix(n, ".") {
				if st, serr := c.Host.Stat(path.Join("/etc/newsyslog.d", n)); serr == nil && (st.UID != 0 || (st.Mode&0o002) != 0) {
					ww++
				}
			}
		}
		emit(obsBool(hostID, "macos.logging.newsyslog_d_perm_valid", ww == 0, "/etc/newsyslog.d", cid, now))
	} else if errors.Is(err, os.ErrNotExist) {
		emit(obsNA(hostID, "macos.logging.newsyslog_d_perm_valid", "not_present", "/etc/newsyslog.d", cid, now))
	} else {
		emit(obsUnknown(hostID, "macos.logging.newsyslog_d_perm_valid", "/etc/newsyslog.d", cid, "/etc/newsyslog.d unreadable", err, now))
	}
	if raw, err := c.Host.ReadFile("/etc/asl.conf", MaxConfigBytes); err == nil {
		hasRetention := false
		for _, line := range strings.Split(string(raw), "\n") {
			l := strings.ToLower(strings.TrimSpace(stripInlineHashComment(line)))
			if l != "" && (strings.Contains(l, "ttl=") || strings.Contains(l, "all_max=")) {
				hasRetention = true
				break
			}
		}
		emit(obsBool(hostID, "macos.logging.asl_retention_configured", hasRetention, "/etc/asl.conf", cid, now))
	} else if errors.Is(err, os.ErrNotExist) {
		emit(obsNA(hostID, "macos.logging.asl_retention_configured", "asl_removed", "/etc/asl.conf", cid, now))
	} else {
		emit(obsUnknown(hostID, "macos.logging.asl_retention_configured", "/etc/asl.conf", cid, "/etc/asl.conf unreadable", err, now))
	}
	if tzDict, err := c.Host.ReadPlist("/Library/Preferences/com.apple.timezone.auto.plist"); err == nil {
		if act, ok := plistBoolAny(tzDict, "Active"); ok {
			emit(obsBool(hostID, "macos.logging.auto_timezone_enabled", act, "/Library/Preferences/com.apple.timezone.auto.plist", cid, now))
		} else {
			emit(obsUnknown(hostID, "macos.logging.auto_timezone_enabled", "/Library/Preferences/com.apple.timezone.auto.plist", cid, "Active key missing", nil, now))
		}
	} else {
		emit(obsUnknown(hostID, "macos.logging.auto_timezone_enabled", "/Library/Preferences/com.apple.timezone.auto.plist", cid, "timezone.auto plist unreadable", err, now))
	}
	if procsOK {
		emit(obsBool(hostID, "macos.logging.logd_running", procSet["logd"], "sysctl:kern.proc.all", cid, now))
		emit(obsBool(hostID, "macos.logging.syslogd_running", procSet["syslogd"], "sysctl:kern.proc.all", cid, now))
		emit(obsBool(hostID, "macos.logging.timed_running", procSet["timed"], "sysctl:kern.proc.all", cid, now))
	} else {
		emit(obsUnknown(hostID, "macos.logging.logd_running", "sysctl:kern.proc.all", cid, "process list unavailable", nil, now))
		emit(obsUnknown(hostID, "macos.logging.syslogd_running", "sysctl:kern.proc.all", cid, "process list unavailable", nil, now))
		emit(obsUnknown(hostID, "macos.logging.timed_running", "sysctl:kern.proc.all", cid, "process list unavailable", nil, now))
	}
	c.emitPermCheck(hostID, cid, now, "/private/var/log", "macos.logging.var_log_perm_valid", 0o002, false, emit)
}

func (c ExtendedHardeningCollector) collectSharingDeep(hostID, cid string, now time.Time, procSet map[string]bool, procErr error, socks []darwinplat.SocketEntry, sockErr error, emit func(domain.Observation)) {
	resetGaps(c.Host)
	if procErr == nil && sockErr == nil {
		emit(obsBool(hostID, "macos.sharing.ftp_disabled", !procSet["ftpd"] && countNonLoopbackPorts(socks, 21) == 0, "sysctl:pcblist_n", cid, now))
		emit(obsBool(hostID, "macos.sharing.tftp_disabled", !procSet["tftpd"] && countNonLoopbackPorts(socks, 69) == 0, "sysctl:pcblist_n", cid, now))
		emit(obsBool(hostID, "macos.sharing.nfsd_disabled", !procSet["nfsd"] && countNonLoopbackPorts(socks, 2049) == 0, "sysctl:pcblist_n", cid, now))
		emit(obsBool(hostID, "macos.sharing.httpd_disabled", !procSet["httpd"], "sysctl:kern.proc.all", cid, now))
		emit(obsBool(hostID, "macos.sharing.smb_netbios_restricted", !procSet["smbd"] && countNonLoopbackPorts(socks, 139, 445) == 0, "sysctl:pcblist_n", cid, now))
		emit(obsBool(hostID, "macos.sharing.vnc_not_listening", countNonLoopbackPorts(socks, 5900) == 0, "sysctl:pcblist_n", cid, now))
	} else {
		for _, k := range []string{
			"macos.sharing.ftp_disabled", "macos.sharing.tftp_disabled",
			"macos.sharing.nfsd_disabled", "macos.sharing.httpd_disabled",
			"macos.sharing.smb_netbios_restricted", "macos.sharing.vnc_not_listening",
		} {
			emit(obsUnknown(hostID, k, "sysctl:pcblist_n", cid, "process or socket enumeration unavailable", errors.Join(procErr, sockErr), now))
		}
	}
	if cupsRaw, err := c.Host.ReadFile("/etc/cups/cupsd.conf", MaxConfigBytes); err == nil {
		webOn := false
		nonLocalListen := false
		for _, raw := range strings.Split(string(cupsRaw), "\n") {
			l := strings.TrimSpace(stripInlineHashComment(raw))
			if l == "" {
				continue
			}
			f := strings.Fields(l)
			if len(f) >= 2 && strings.EqualFold(f[0], "WebInterface") {
				if strings.EqualFold(f[1], "Yes") || strings.EqualFold(f[1], "On") {
					webOn = true
				}
			}
			if len(f) >= 2 && strings.EqualFold(f[0], "Listen") {
				if !isLoopbackCUPSListen(f[1]) {
					nonLocalListen = true
				}
			}
		}
		emit(obsBool(hostID, "macos.sharing.cups_web_interface_disabled", !webOn, "/etc/cups/cupsd.conf", cid, now))
		emit(obsBool(hostID, "macos.sharing.cups_localhost_only", !nonLocalListen, "/etc/cups/cupsd.conf", cid, now))
	} else {
		emit(obsUnknown(hostID, "macos.sharing.cups_web_interface_disabled", "/etc/cups/cupsd.conf", cid, "/etc/cups/cupsd.conf unreadable", err, now))
		emit(obsUnknown(hostID, "macos.sharing.cups_localhost_only", "/etc/cups/cupsd.conf", cid, "/etc/cups/cupsd.conf unreadable", err, now))
	}
}

func (c ExtendedHardeningCollector) collectAppsDeep(hostID, cid string, now time.Time, emit func(domain.Observation)) {
	resetGaps(c.Host)
	// 1. Core system daemon signature check (/sbin/launchd).
	if mi, err := c.Host.InspectMachO("/sbin/launchd"); err == nil {
		emit(obsBool(hostID, "macos.apps.system_core_daemons_signed", mi.HasCodeSignature && !mi.CodeSignature.AdHoc, "/sbin/launchd", cid, now))
	} else {
		emit(obsUnknown(hostID, "macos.apps.system_core_daemons_signed", "/sbin/launchd", cid, "/sbin/launchd Mach-O unreadable", err, now))
	}

	resetGaps(c.Host)
	// 2. Homebrew bin & Cellar world-writable check.
	brewBinChecked, brewBinWW := false, 0
	brewCelChecked, brewCelWW := false, 0
	for _, pref := range []string{"/opt/homebrew", "/usr/local"} {
		if st, err := c.Host.Stat(path.Join(pref, "bin")); err == nil {
			brewBinChecked = true
			if (st.Mode & 0o002) != 0 {
				brewBinWW++
			}
		}
		if st, err := c.Host.Stat(path.Join(pref, "Cellar")); err == nil {
			brewCelChecked = true
			if (st.Mode & 0o002) != 0 {
				brewCelWW++
			}
		}
	}
	if brewBinChecked {
		emit(obsInt(hostID, "macos.apps.homebrew_bin_world_writable_count", brewBinWW, "/opt/homebrew/bin", cid, now))
	} else {
		emit(obsNA(hostID, "macos.apps.homebrew_bin_world_writable_count", "no_local_bin", "/opt/homebrew/bin", cid, now))
	}
	if brewCelChecked {
		emit(obsInt(hostID, "macos.apps.homebrew_cellar_world_writable_count", brewCelWW, "/opt/homebrew/Cellar", cid, now))
	} else {
		emit(obsNA(hostID, "macos.apps.homebrew_cellar_world_writable_count", "no_homebrew_cellar", "/opt/homebrew/Cellar", cid, now))
	}

	resetGaps(c.Host)
	// 3. Finder AppleShowAllExtensions & Terminal SecureKeyboardEntry.
	gpDict, gpSrc, gpErr := readPlistHierarchy(c.Host, ".GlobalPreferences")
	if v, ok := plistBoolAny(gpDict, "AppleShowAllExtensions"); ok {
		emit(obsBool(hostID, "macos.apps.finder_show_all_extensions", v, gpSrc, cid, now))
	} else if gpDict != nil {
		emit(obsBool(hostID, "macos.apps.finder_show_all_extensions", false, gpSrc, cid, now))
	} else {
		emit(obsUnknown(hostID, "macos.apps.finder_show_all_extensions", gpSrc, cid, "AppleShowAllExtensions not observed", gpErr, now))
	}
	termDict, termSrc, termErr := readPlistHierarchy(c.Host, "com.apple.Terminal")
	if v, ok := plistBoolAny(termDict, "SecureKeyboardEntry"); ok {
		emit(obsBool(hostID, "macos.apps.terminal_secure_keyboard_entry", v, termSrc, cid, now))
	} else if termDict != nil {
		emit(obsBool(hostID, "macos.apps.terminal_secure_keyboard_entry", false, termSrc, cid, now))
	} else {
		emit(obsUnknown(hostID, "macos.apps.terminal_secure_keyboard_entry", termSrc, cid, "Terminal SecureKeyboardEntry not observed", termErr, now))
	}

	resetGaps(c.Host)
	// 4. XProtect bundle & Xcode CLT permissions.
	c.emitPermCheck(hostID, cid, now, "/Library/Apple/System/Library/CoreServices/XProtect.bundle", "macos.apps.xprotect_meta_perm_valid", 0o022, false, emit)
	c.emitPermCheck(hostID, cid, now, "/Library/Developer/CommandLineTools", "macos.apps.xcode_tools_perm_valid", 0o022, true, emit)

	resetGaps(c.Host)
	// 5. Safari Mach-O signature & PIE.
	safariExecs := []string{
		"/System/Volumes/Preboot/Cryptexes/App/System/Applications/Safari.app/Contents/MacOS/Safari",
		"/Applications/Safari.app/Contents/MacOS/Safari",
	}
	safariChecked := false
	for _, sp := range safariExecs {
		if mi, err := c.Host.InspectMachO(sp); err == nil {
			safariChecked = true
			emit(obsBool(hostID, "macos.apps.safari_app_signed", mi.HasCodeSignature && !mi.CodeSignature.AdHoc, sp, cid, now))
			emit(obsBool(hostID, "macos.apps.safari_pie_enabled", mi.PIE, sp, cid, now))
			break
		}
	}
	if !safariChecked {
		emit(obsUnknown(hostID, "macos.apps.safari_app_signed", safariExecs[0], cid, "Safari Mach-O binary unreadable", nil, now))
		emit(obsUnknown(hostID, "macos.apps.safari_pie_enabled", safariExecs[0], cid, "Safari Mach-O binary unreadable", nil, now))
	}

	resetGaps(c.Host)
	// 6. /Applications symlink escape check.
	if entries, _, err := c.Host.ReadDir("/Applications", MaxAppBundles); err == nil {
		escapes := 0
		for _, n := range entries {
			if !strings.HasSuffix(n, ".app") {
				continue
			}
			if st, serr := c.Host.Stat(path.Join("/Applications", n)); serr == nil && st.IsSymlink {
				if isTempSymlinkTarget("/Applications", st.SymlinkTarget) {
					escapes++
				}
			}
		}
		emit(obsInt(hostID, "macos.apps.applications_symlink_escape_count", escapes, "/Applications", cid, now))
	} else {
		emit(obsUnknown(hostID, "macos.apps.applications_symlink_escape_count", "/Applications", cid, "/Applications unreadable", err, now))
	}
}

func (c ExtendedHardeningCollector) collectSoftwareDeep(hostID, cid string, now time.Time, suDict map[string]any, suSrc string, suErr error, emit func(domain.Observation)) {
	c.emitPermCheck(hostID, cid, now, "/Library/Preferences/com.apple.SoftwareUpdate.plist", "macos.software.update_prefs_perm_valid", 0o022, false, emit)
	if suDict != nil {
		_, hasFull := suDict["LastFullSuccessfulDate"]
		_, hasMSU := suDict["LastSuccessfulMSUScanDate"]
		emit(obsBool(hostID, "macos.software.recent_update_scan", hasFull || hasMSU, suSrc, cid, now))
		if okVal, ok := plistBoolAny(suDict, "LastSessionSuccessful"); ok {
			emit(obsBool(hostID, "macos.software.last_update_session_ok", okVal, suSrc, cid, now))
		} else {
			emit(obsUnknown(hostID, "macos.software.last_update_session_ok", suSrc, cid, "LastSessionSuccessful not observed", nil, now))
		}
	} else {
		emit(obsUnknown(hostID, "macos.software.recent_update_scan", suSrc, cid, "SoftwareUpdate plist unreadable", suErr, now))
		emit(obsUnknown(hostID, "macos.software.last_update_session_ok", suSrc, cid, "SoftwareUpdate plist unreadable", suErr, now))
	}

	_, xpErr := c.Host.Stat("/Library/Apple/System/Library/CoreServices/XProtect.app")
	switch {
	case xpErr == nil:
		emit(obsBool(hostID, "macos.software.xprotect_daemon_present", true, "/Library/Apple/System/Library/CoreServices/XProtect.app", cid, now))
	case errors.Is(xpErr, os.ErrNotExist):
		emit(obsBool(hostID, "macos.software.xprotect_daemon_present", false, "/Library/Apple/System/Library/CoreServices/XProtect.app", cid, now))
	default:
		emit(obsUnknown(hostID, "macos.software.xprotect_daemon_present", "/Library/Apple/System/Library/CoreServices/XProtect.app", cid, "XProtect.app stat unavailable", xpErr, now))
	}

	if st, err := c.Host.Stat("/Library/Apple/usr/libexec/oah/libRosettaRuntime"); err == nil {
		emit(obsBool(hostID, "macos.software.rosetta_runtime_perm_valid", st.UID == 0 && (st.Mode&0o022) == 0, "/Library/Apple/usr/libexec/oah/libRosettaRuntime", cid, now))
	} else if errors.Is(err, os.ErrNotExist) {
		emit(obsNA(hostID, "macos.software.rosetta_runtime_perm_valid", "rosetta_not_installed", "/Library/Apple/usr/libexec/oah/libRosettaRuntime", cid, now))
	} else {
		emit(obsUnknown(hostID, "macos.software.rosetta_runtime_perm_valid", "/Library/Apple/usr/libexec/oah/libRosettaRuntime", cid, "Rosetta runtime stat unavailable", err, now))
	}

	resetGaps(c.Host)
	// Homebrew prefix permissions + EOL Python / Node checks.
	brewFound := false
	brewPermValid := true
	pyEOL := false
	nodeEOL := false
	brewSrc := "/opt/homebrew/Cellar"
	for _, pref := range []string{"/opt/homebrew", "/usr/local"} {
		cellar := path.Join(pref, "Cellar")
		pkgs, _, err := c.Host.ReadDir(cellar, MaxHomebrewPkgs)
		if err != nil {
			continue
		}
		brewFound = true
		brewSrc = cellar
		if st, serr := c.Host.Stat(pref); serr == nil && (st.Mode&0o002) != 0 {
			brewPermValid = false
		}
		for _, pkg := range pkgs {
			low := strings.ToLower(pkg)
			if low == "python@2" || low == "python@3.7" || low == "python@3.8" || low == "python@3.9" {
				pyEOL = true
			}
			if low == "node@14" || low == "node@16" || low == "node@18" {
				nodeEOL = true
			}
		}
	}
	if brewFound {
		emit(obsBool(hostID, "macos.software.homebrew_prefix_perm_valid", brewPermValid, brewSrc, cid, now))
		emit(obsBool(hostID, "macos.software.python_eol_absent", !pyEOL, brewSrc, cid, now))
		emit(obsBool(hostID, "macos.software.node_eol_absent", !nodeEOL, brewSrc, cid, now))
	} else {
		emit(obsNA(hostID, "macos.software.homebrew_prefix_perm_valid", "homebrew_not_installed", brewSrc, cid, now))
		emit(obsNA(hostID, "macos.software.python_eol_absent", "homebrew_not_installed", brewSrc, cid, now))
		emit(obsNA(hostID, "macos.software.node_eol_absent", "homebrew_not_installed", brewSrc, cid, now))
	}
}

func isTempSymlinkTarget(linkDir, target string) bool {
	if target == "" {
		return false
	}
	resolved := target
	if !strings.HasPrefix(resolved, "/") {
		resolved = path.Join(linkDir, resolved)
	}
	resolved = path.Clean(resolved)
	for _, prefix := range []string{"/tmp", "/var/tmp", "/private/tmp", "/private/var/tmp"} {
		if resolved == prefix || strings.HasPrefix(resolved, prefix+"/") {
			return true
		}
	}
	return false
}
