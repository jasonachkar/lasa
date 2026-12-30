//go:build linux

// Package hardening collects extended, strictly read-only Linux host hardening
// telemetry covering kernel module blacklists, deep OpenSSH directives, PAM and
// login/pwquality/faillock/limits configuration, systemd daemon hardening,
// granular auditd rule categories, mount flags, critical /etc file modes,
// sudo deep defaults, OpenSSL/crypto-policy settings, and package GPG/update posture.
package hardening

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/jasonachkar/lasa/internal/collector"
	"github.com/jasonachkar/lasa/internal/domain"
	linux "github.com/jasonachkar/lasa/internal/platform/linux"
)

type Collector struct {
	Root     linux.Reader
	Proc     linux.Reader // optional: nil in offline-root mode
	RootPath string
	HostID   string
}

func (c Collector) Descriptor() collector.Descriptor {
	return collector.Descriptor{
		ID:       "hardening",
		Version:  "1",
		Features: []string{"modprobe", "ssh-deep", "pam-pwquality", "systemd-conf", "audit-rules", "mounts-deep", "etc-perms", "sudo-deep", "crypto-policy", "pkg-updates"},
	}
}

func (c Collector) Collect(ctx context.Context) (b domain.Batch) {
	b = collector.Begin("hardening", "read-only Linux module blacklists, SSH, PAM, systemd, auditd, mount, filesystem, sudo, TLS, and update hardening")
	defer collector.Finish(&b)
	if ctx.Err() != nil || c.Root == nil {
		b.Coverage.Inconclusive++
		return b
	}
	at := time.Now().UTC()
	fact := func(key, val, src string, st domain.State) {
		b.Coverage.Attempted++
		switch st {
		case domain.Observed, domain.NotApplicable:
			b.Coverage.Successful++
		default:
			b.Coverage.Inconclusive++
		}
		b.Observations = append(b.Observations, domain.Fact(c.HostID, key, val, src, "hardening", st, at))
	}

	c.collectModprobe(fact)
	c.collectSSHDeep(fact)
	c.collectAuthDeep(fact)
	c.collectSystemdDeep(fact)
	c.collectAuditDeep(fact)
	c.collectMountsDeep(fact)
	c.collectEtcPerms(fact)
	c.collectSudoDeep(fact)
	c.collectTLSDeep(fact)
	c.collectPkgDeep(fact)

	return b
}

func stripUnquotedHashComment(line string) string {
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
		if c == '#' {
			return line[:i]
		}
	}
	return line
}

func (c Collector) collectModprobe(fact func(string, string, string, domain.State)) {
	modules := []string{
		"cramfs", "freevxfs", "hfs", "hfsplus", "jffs2", "squashfs", "udf", "usb-storage",
		"dccp", "sctp", "rds", "tipc", "firewire-core", "thunderbolt",
	}
	loaded := map[string]bool{}
	procModsReadable := false
	if c.Proc != nil {
		if raw, err := c.Proc.Read("modules"); err == nil {
			procModsReadable = true
			for _, line := range strings.Split(string(raw), "\n") {
				if fields := strings.Fields(line); len(fields) > 0 {
					loaded[strings.ReplaceAll(strings.ToLower(fields[0]), "_", "-")] = true
				}
			}
		}
	}

	blacklisted := map[string]bool{}
	modprobeReadable := false
	if names, _, err := c.Root.Names("etc/modprobe.d", 256); err == nil {
		modprobeReadable = true
		sort.Strings(names)
		for _, n := range names {
			if !strings.HasSuffix(n, ".conf") {
				continue
			}
			raw, rerr := c.Root.Read("etc/modprobe.d/" + n)
			if rerr != nil {
				continue
			}
			for _, line := range strings.Split(string(raw), "\n") {
				l := strings.TrimSpace(stripUnquotedHashComment(line))
				if l == "" {
					continue
				}
				fields := strings.Fields(strings.ToLower(l))
				if len(fields) >= 2 && fields[0] == "blacklist" {
					blacklisted[strings.ReplaceAll(fields[1], "_", "-")] = true
				}
				if len(fields) >= 3 && fields[0] == "install" && (strings.Contains(l, "/bin/true") || strings.Contains(l, "/bin/false")) {
					blacklisted[strings.ReplaceAll(fields[1], "_", "-")] = true
				}
			}
		}
	}

	for _, mod := range modules {
		key := "kernel.modprobe." + strings.ReplaceAll(mod, "-", "_") + "_disabled"
		if loaded[mod] {
			fact(key, "0", "/proc/modules", domain.Observed)
		} else if blacklisted[mod] {
			fact(key, "1", "/etc/modprobe.d", domain.Observed)
		} else if modprobeReadable || procModsReadable {
			fact(key, "0", "/etc/modprobe.d", domain.Observed)
		} else {
			fact(key, "", "/etc/modprobe.d", domain.Unknown)
		}
	}
}

func (c Collector) collectSSHDeep(fact func(string, string, string, domain.State)) {
	opts := map[string]string{}
	readAny := false
	parse := func(raw string) {
		inMatch := false
		for _, line := range strings.Split(raw, "\n") {
			l := strings.TrimSpace(stripUnquotedHashComment(line))
			if l == "" {
				continue
			}
			sep := strings.IndexAny(l, " \t=")
			if sep <= 0 {
				continue
			}
			k := strings.ToLower(strings.TrimSpace(l[:sep]))
			val := strings.TrimSpace(l[sep:])
			if strings.HasPrefix(val, "=") {
				val = strings.TrimSpace(val[1:])
			}
			if k == "" || val == "" {
				continue
			}
			if k == "match" {
				inMatch = true
				continue
			}
			if inMatch {
				continue
			}
			if _, exists := opts[k]; !exists {
				opts[k] = strings.Join(strings.Fields(val), " ")
			}
		}
	}
	allKeys := []string{
		"ssh.hardening.loglevel_verbose", "ssh.hardening.max_startups_bounded", "ssh.hardening.compression_no",
		"ssh.hardening.client_alive_count_max", "ssh.hardening.ignore_rhosts_yes", "ssh.hardening.kerberos_auth_no",
		"ssh.hardening.gssapi_auth_no", "ssh.hardening.use_pam_yes", "ssh.hardening.disable_forwarding_yes",
		"ssh.hardening.banner_configured", "ssh.hardening.max_sessions", "ssh.hardening.rekey_limit_configured",
	}
	if raw, err := c.Root.Read("etc/ssh/sshd_config"); err == nil {
		readAny = true
		parse(string(raw))
	} else if errors.Is(err, os.ErrNotExist) {
		for _, k := range allKeys {
			fact(k, "sshd_not_installed", "/etc/ssh/sshd_config", domain.NotApplicable)
		}
		return
	}
	if names, _, err := c.Root.Names("etc/ssh/sshd_config.d", 128); err == nil {
		sort.Strings(names)
		for _, n := range names {
			if strings.HasSuffix(n, ".conf") {
				if raw, rerr := c.Root.Read("etc/ssh/sshd_config.d/" + n); rerr == nil {
					readAny = true
					parse(string(raw))
				}
			}
		}
	}
	if !readAny {
		for _, k := range allKeys {
			fact(k, "", "/etc/ssh/sshd_config", domain.Unknown)
		}
		return
	}
	get := func(k, def string) string {
		if v, ok := opts[k]; ok && v != "" {
			return strings.ToLower(strings.TrimSpace(v))
		}
		return def
	}
	b01 := func(v bool) string {
		if v {
			return "1"
		}
		return "0"
	}
	const src = "/etc/ssh/sshd_config"
	logLevel := get("loglevel", "info")
	fact("ssh.hardening.loglevel_verbose", b01(logLevel == "verbose" || logLevel == "info"), src, domain.Observed)
	maxStartups := get("maxstartups", "10:30:100")
	msParts := strings.Split(maxStartups, ":")
	msOK := false
	if len(msParts) == 3 {
		s0, e0 := strconv.Atoi(strings.TrimSpace(msParts[0]))
		s1, e1 := strconv.Atoi(strings.TrimSpace(msParts[1]))
		s2, e2 := strconv.Atoi(strings.TrimSpace(msParts[2]))
		if e0 == nil && e1 == nil && e2 == nil && s0 > 0 && s0 <= 10 && s1 > 0 && s1 <= 30 && s2 > 0 && s2 <= 60 {
			msOK = true
		}
	} else if len(msParts) == 1 {
		if s0, e0 := strconv.Atoi(strings.TrimSpace(msParts[0])); e0 == nil && s0 > 0 && s0 <= 10 {
			msOK = true
		}
	}
	fact("ssh.hardening.max_startups_bounded", b01(msOK), src, domain.Observed)
	fact("ssh.hardening.compression_no", b01(get("compression", "delayed") == "no"), src, domain.Observed)
	if n, err := strconv.Atoi(get("clientalivecountmax", "3")); err == nil {
		fact("ssh.hardening.client_alive_count_max", strconv.Itoa(n), src, domain.Observed)
	} else {
		fact("ssh.hardening.client_alive_count_max", "", src, domain.Unknown)
	}
	fact("ssh.hardening.ignore_rhosts_yes", b01(get("ignorerhosts", "yes") == "yes"), src, domain.Observed)
	fact("ssh.hardening.kerberos_auth_no", b01(get("kerberosauthentication", "no") == "no"), src, domain.Observed)
	fact("ssh.hardening.gssapi_auth_no", b01(get("gssapiauthentication", "no") == "no"), src, domain.Observed)
	fact("ssh.hardening.use_pam_yes", b01(get("usepam", "no") == "yes"), src, domain.Observed)
	fact("ssh.hardening.disable_forwarding_yes", b01(get("disableforwarding", "no") == "yes"), src, domain.Observed)
	banner := get("banner", "none")
	fact("ssh.hardening.banner_configured", b01(banner != "" && banner != "none"), src, domain.Observed)
	if n, err := strconv.Atoi(get("maxsessions", "10")); err == nil {
		fact("ssh.hardening.max_sessions", strconv.Itoa(n), src, domain.Observed)
	} else {
		fact("ssh.hardening.max_sessions", "", src, domain.Unknown)
	}
	rekey := get("rekeylimit", "")
	fact("ssh.hardening.rekey_limit_configured", b01(rekey != "" && rekey != "default none"), src, domain.Observed)
}

func (c Collector) collectAuthDeep(fact func(string, string, string, domain.State)) {
	// 1. /etc/security/pwquality.conf (+ pwquality.conf.d)
	pw := parseINIKeyVal(c.readText("etc/security/pwquality.conf"))
	if names, _, err := c.Root.Names("etc/security/pwquality.conf.d", 64); err == nil {
		sort.Strings(names)
		for _, n := range names {
			if strings.HasSuffix(n, ".conf") {
				for k, v := range parseINIKeyVal(c.readText("etc/security/pwquality.conf.d/" + n)) {
					pw[k] = v
				}
			}
		}
	}
	emitIntOrUnk := func(m map[string]string, mKey, obsKey, src string) {
		if v, ok := m[mKey]; ok {
			if n, err := strconv.Atoi(strings.TrimSpace(v)); err == nil {
				fact(obsKey, strconv.Itoa(n), src, domain.Observed)
				return
			}
		}
		fact(obsKey, "", src, domain.Unknown)
	}
	const pwSrc = "/etc/security/pwquality.conf"
	emitIntOrUnk(pw, "minlen", "auth.pwquality.minlen", pwSrc)
	emitIntOrUnk(pw, "minclass", "auth.pwquality.minclass", pwSrc)
	emitIntOrUnk(pw, "maxrepeat", "auth.pwquality.maxrepeat", pwSrc)
	emitIntOrUnk(pw, "maxsequence", "auth.pwquality.maxsequence", pwSrc)
	emitFlag := func(m map[string]string, mKey, obsKey, src string, trueVals ...string) {
		if v, ok := m[mKey]; ok {
			low := strings.ToLower(strings.TrimSpace(v))
			matched := false
			for _, tv := range trueVals {
				if low == tv {
					matched = true
				}
			}
			if matched {
				fact(obsKey, "1", src, domain.Observed)
			} else {
				fact(obsKey, "0", src, domain.Observed)
			}
			return
		}
		fact(obsKey, "", src, domain.Unknown)
	}
	emitFlag(pw, "dictcheck", "auth.pwquality.dictcheck", pwSrc, "1", "true", "yes")
	emitFlag(pw, "enforcing", "auth.pwquality.enforcing", pwSrc, "1", "true", "yes")
	emitFlag(pw, "usercheck", "auth.pwquality.usercheck", pwSrc, "1", "true", "yes")

	// 2. /etc/security/faillock.conf
	flText, flOK := c.readTextOK("etc/security/faillock.conf")
	fl := parseINIKeyVal(flText)
	const flSrc = "/etc/security/faillock.conf"
	emitIntOrUnk(fl, "deny", "auth.faillock.deny", flSrc)
	emitIntOrUnk(fl, "unlock_time", "auth.faillock.unlock_time", flSrc)
	if flOK {
		hasEvenDeny := false
		for _, line := range strings.Split(flText, "\n") {
			l := strings.TrimSpace(stripUnquotedHashComment(line))
			if l == "" {
				continue
			}
			if strings.EqualFold(l, "even_deny_root") {
				hasEvenDeny = true
				continue
			}
			if k, v, ok := strings.Cut(l, "="); ok && strings.EqualFold(strings.TrimSpace(k), "even_deny_root") {
				vl := strings.ToLower(strings.TrimSpace(v))
				hasEvenDeny = vl == "1" || vl == "true" || vl == "yes"
			}
		}
		if hasEvenDeny {
			fact("auth.faillock.even_deny_root", "1", flSrc, domain.Observed)
		} else {
			fact("auth.faillock.even_deny_root", "0", flSrc, domain.Observed)
		}
	} else {
		fact("auth.faillock.even_deny_root", "", flSrc, domain.Unknown)
	}

	// 3. /etc/login.defs
	ldText, ldOK := c.readTextOK("etc/login.defs")
	const ldSrc = "/etc/login.defs"
	if ldOK {
		ld := parseWhitespaceKV(ldText)
		emitIntOrUnk(ld, "pass_min_days", "auth.login_defs.pass_min_days", ldSrc)
		emitIntOrUnk(ld, "pass_max_days", "auth.login_defs.pass_max_days", ldSrc)
		emitIntOrUnk(ld, "pass_warn_age", "auth.login_defs.pass_warn_age", ldSrc)
		emitIntOrUnk(ld, "fail_delay", "auth.login_defs.fail_delay", ldSrc)
		if enc, ok := ld["encrypt_method"]; ok {
			e := strings.ToUpper(strings.TrimSpace(enc))
			if e == "SHA512" || e == "YESCRYPT" {
				fact("auth.login_defs.strong_encrypt", "1", ldSrc, domain.Observed)
			} else {
				fact("auth.login_defs.strong_encrypt", "0", ldSrc, domain.Observed)
			}
		} else {
			fact("auth.login_defs.strong_encrypt", "", ldSrc, domain.Unknown)
		}
	} else {
		for _, k := range []string{
			"auth.login_defs.pass_min_days", "auth.login_defs.pass_max_days",
			"auth.login_defs.pass_warn_age", "auth.login_defs.fail_delay",
			"auth.login_defs.strong_encrypt",
		} {
			fact(k, "", ldSrc, domain.Unknown)
		}
	}

	// 4. /etc/security/limits.conf + limits.d/* (* hard core 0)
	limText, limOK := c.readTextOK("etc/security/limits.conf")
	var allLim strings.Builder
	if limOK {
		allLim.WriteString(limText)
		allLim.WriteByte('\n')
	}
	if names, _, err := c.Root.Names("etc/security/limits.d", 64); err == nil {
		sort.Strings(names)
		for _, n := range names {
			if strings.HasSuffix(n, ".conf") {
				if t, ok := c.readTextOK("etc/security/limits.d/" + n); ok {
					limOK = true
					allLim.WriteString(t)
					allLim.WriteByte('\n')
				}
			}
		}
	}
	if limOK {
		hardCoreZero := false
		for _, line := range strings.Split(allLim.String(), "\n") {
			l := strings.TrimSpace(line)
			if l == "" || strings.HasPrefix(l, "#") {
				continue
			}
			f := strings.Fields(l)
			if len(f) >= 4 && f[0] == "*" && strings.EqualFold(f[1], "hard") && strings.EqualFold(f[2], "core") && f[3] == "0" {
				hardCoreZero = true
			}
		}
		if hardCoreZero {
			fact("auth.limits.hard_core_zero", "1", "/etc/security/limits.conf", domain.Observed)
		} else {
			fact("auth.limits.hard_core_zero", "0", "/etc/security/limits.conf", domain.Observed)
		}
	} else {
		fact("auth.limits.hard_core_zero", "", "/etc/security/limits.conf", domain.Unknown)
	}
}

func (c Collector) collectSystemdDeep(fact func(string, string, string, domain.State)) {
	readSystemdConf := func(base string) (map[string]string, bool) {
		t, ok := c.readTextOK("etc/systemd/" + base)
		m := parseINIKeyVal(t)
		if names, _, err := c.Root.Names("etc/systemd/"+base+".d", 64); err == nil {
			sort.Strings(names)
			for _, n := range names {
				if strings.HasSuffix(n, ".conf") {
					if dt, dok := c.readTextOK("etc/systemd/" + base + ".d/" + n); dok {
						ok = true
						for k, v := range parseINIKeyVal(dt) {
							m[k] = v
						}
					}
				}
			}
		}
		return m, ok
	}

	b01 := func(v bool) string {
		if v {
			return "1"
		}
		return "0"
	}

	// coredump.conf
	if cd, ok := readSystemdConf("coredump.conf"); ok {
		fact("systemd.coredump.storage_none", b01(strings.EqualFold(cd["storage"], "none")), "/etc/systemd/coredump.conf", domain.Observed)
		fact("systemd.coredump.process_size_zero", b01(cd["processsizemax"] == "0"), "/etc/systemd/coredump.conf", domain.Observed)
	} else {
		fact("systemd.coredump.storage_none", "", "/etc/systemd/coredump.conf", domain.Unknown)
		fact("systemd.coredump.process_size_zero", "", "/etc/systemd/coredump.conf", domain.Unknown)
	}

	// journald.conf
	if jd, ok := readSystemdConf("journald.conf"); ok {
		fact("systemd.journald.split_mode_uid", b01(strings.EqualFold(jd["splitmode"], "uid")), "/etc/systemd/journald.conf", domain.Observed)
		fact("systemd.journald.compress_yes", b01(strings.EqualFold(jd["compress"], "yes") || jd["compress"] == "1"), "/etc/systemd/journald.conf", domain.Observed)
		fact("systemd.journald.seal_or_forward", b01(strings.EqualFold(jd["seal"], "yes") || strings.EqualFold(jd["forwardtosyslog"], "yes")), "/etc/systemd/journald.conf", domain.Observed)
		fact("systemd.journald.max_use_set", b01(strings.TrimSpace(jd["systemmaxuse"]) != ""), "/etc/systemd/journald.conf", domain.Observed)
	} else {
		for _, k := range []string{"systemd.journald.split_mode_uid", "systemd.journald.compress_yes", "systemd.journald.seal_or_forward", "systemd.journald.max_use_set"} {
			fact(k, "", "/etc/systemd/journald.conf", domain.Unknown)
		}
	}

	// resolved.conf
	if rd, ok := readSystemdConf("resolved.conf"); ok {
		dnssec := strings.ToLower(rd["dnssec"])
		fact("systemd.resolved.dnssec_enabled", b01(dnssec == "yes" || dnssec == "allow-downgrade"), "/etc/systemd/resolved.conf", domain.Observed)
		fact("systemd.resolved.llmnr_no", b01(strings.EqualFold(rd["llmnr"], "no") || rd["llmnr"] == "0"), "/etc/systemd/resolved.conf", domain.Observed)
		fact("systemd.resolved.mdns_no", b01(strings.EqualFold(rd["multicastdns"], "no") || rd["multicastdns"] == "0"), "/etc/systemd/resolved.conf", domain.Observed)
		dot := strings.ToLower(rd["dnsovertls"])
		fact("systemd.resolved.dot_enabled", b01(dot == "yes" || dot == "opportunistic"), "/etc/systemd/resolved.conf", domain.Observed)
	} else {
		for _, k := range []string{"systemd.resolved.dnssec_enabled", "systemd.resolved.llmnr_no", "systemd.resolved.mdns_no", "systemd.resolved.dot_enabled"} {
			fact(k, "", "/etc/systemd/resolved.conf", domain.Unknown)
		}
	}

	// system.conf
	if sd, ok := readSystemdConf("system.conf"); ok {
		fact("systemd.system.ctrl_alt_del_none", b01(strings.EqualFold(sd["ctrlaltdelburstaction"], "none")), "/etc/systemd/system.conf", domain.Observed)
		fact("systemd.system.dump_core_no", b01(strings.EqualFold(sd["dumpcore"], "no") || sd["dumpcore"] == "0"), "/etc/systemd/system.conf", domain.Observed)
		fact("systemd.system.default_limit_core_zero", b01(sd["defaultlimitcore"] == "0" || sd["defaultlimitcore"] == "0:0"), "/etc/systemd/system.conf", domain.Observed)
	} else {
		for _, k := range []string{"systemd.system.ctrl_alt_del_none", "systemd.system.dump_core_no", "systemd.system.default_limit_core_zero"} {
			fact(k, "", "/etc/systemd/system.conf", domain.Unknown)
		}
	}

	// logind.conf
	if ld, ok := readSystemdConf("logind.conf"); ok {
		fact("systemd.logind.idle_or_kill_configured", b01(strings.EqualFold(ld["killuserprocesses"], "yes") || strings.EqualFold(ld["idleaction"], "lock")), "/etc/systemd/logind.conf", domain.Observed)
	} else {
		fact("systemd.logind.idle_or_kill_configured", "", "/etc/systemd/logind.conf", domain.Unknown)
	}
}

func (c Collector) collectAuditDeep(fact func(string, string, string, domain.State)) {
	var all strings.Builder
	readable := false
	names, truncated, namesErr := c.Root.Names("etc/audit/rules.d", 128)
	if namesErr == nil {
		// A directory listed in full with every rule file read is evidence,
		// even when it holds no rules.
		complete := !truncated
		sort.Strings(names)
		for _, n := range names {
			if strings.HasSuffix(n, ".rules") {
				if t, ok := c.readTextOK("etc/audit/rules.d/" + n); ok {
					readable = true
					all.WriteString(t)
					all.WriteByte('\n')
				} else {
					complete = false
				}
			}
		}
		readable = readable || complete
	}
	compiled, compiledErr := c.Root.Read("etc/audit/audit.rules")
	if compiledErr == nil {
		readable = true
		all.Write(compiled)
		all.WriteByte('\n')
	}

	checks := []struct {
		key    string
		tokens []string
	}{
		{"audit.rule.time_change", []string{"adjtimex", "settimeofday", "clock_settime", "/etc/localtime"}},
		{"audit.rule.identity", []string{"/etc/passwd", "/etc/shadow", "/etc/group", "/etc/gshadow"}},
		{"audit.rule.network_env", []string{"sethostname", "setdomainname", "/etc/hosts", "/etc/issue"}},
		{"audit.rule.mac_policy", []string{"/etc/apparmor", "/etc/selinux"}},
		{"audit.rule.logins", []string{"/var/log/faillog", "/var/log/lastlog", "/var/run/faillock"}},
		{"audit.rule.session", []string{"/var/run/utmp", "/var/log/wtmp", "/var/log/btmp"}},
		{"audit.rule.perm_mod", []string{"chmod", "fchmod", "chown", "fchown", "setxattr"}},
		{"audit.rule.unauth_access", []string{"-eacc", "eacces", "eperm"}},
		{"audit.rule.mounts", []string{"-s mount", "mount"}},
		{"audit.rule.deletions", []string{"unlink", "unlinkat", "rename", "renameat"}},
		{"audit.rule.sudoers", []string{"/etc/sudoers"}},
		{"audit.rule.modules", []string{"init_module", "finit_module", "delete_module", "/sbin/insmod"}},
	}

	if !readable {
		// Distinguish auditd genuinely not installed vs permission denied.
		_, confErr := c.Root.Read("etc/audit/auditd.conf")
		if errors.Is(confErr, os.ErrNotExist) {
			for _, chk := range checks {
				fact(chk.key, "auditd_not_installed", "/etc/audit/rules.d", domain.NotApplicable)
			}
			return
		}
		// auditd is configured and neither rule source exists: it has no rules.
		if confErr != nil || !errors.Is(namesErr, os.ErrNotExist) || !errors.Is(compiledErr, os.ErrNotExist) {
			for _, chk := range checks {
				fact(chk.key, "", "/etc/audit/rules.d", domain.Unknown)
			}
			return
		}
	}

	var active []string
	for _, line := range strings.Split(all.String(), "\n") {
		l := strings.ToLower(strings.TrimSpace(line))
		if l == "" || strings.HasPrefix(l, "#") {
			continue
		}
		active = append(active, l)
	}
	joined := strings.Join(active, "\n")
	for _, chk := range checks {
		found := false
		for _, tok := range chk.tokens {
			if strings.Contains(joined, tok) {
				found = true
				break
			}
		}
		if found {
			fact(chk.key, "1", "/etc/audit/rules.d", domain.Observed)
		} else {
			fact(chk.key, "0", "/etc/audit/rules.d", domain.Observed)
		}
	}
}

func (c Collector) collectMountsDeep(fact func(string, string, string, domain.State)) {
	var text string
	var src string
	if c.Proc != nil {
		if raw, err := linux.ReadSelf(c.Proc, "mounts"); err == nil {
			text = string(raw)
			src = "/proc/mounts"
		}
	}
	if text == "" {
		if t, ok := c.readTextOK("etc/fstab"); ok {
			text = t
			src = "/etc/fstab"
		}
	}
	if text == "" {
		for _, k := range []string{
			"mount.var.separate", "mount.var_log.separate", "mount.var_log.hardened_opts",
			"mount.home.nosuid", "mount.boot.nodev_nosuid", "mount.var_log_audit.separate",
		} {
			fact(k, "", "/proc/mounts", domain.Unknown)
		}
		return
	}
	mounts := map[string]map[string]bool{}
	for _, line := range strings.Split(text, "\n") {
		l := strings.TrimSpace(line)
		if l == "" || strings.HasPrefix(l, "#") {
			continue
		}
		f := strings.Fields(l)
		if len(f) < 4 {
			continue
		}
		mp := f[1]
		opts := map[string]bool{}
		for _, o := range strings.Split(f[3], ",") {
			opts[strings.ToLower(strings.TrimSpace(o))] = true
		}
		mounts[mp] = opts
	}
	b01 := func(v bool) string {
		if v {
			return "1"
		}
		return "0"
	}
	_, hasVar := mounts["/var"]
	fact("mount.var.separate", b01(hasVar), src, domain.Observed)
	if varLog, ok := mounts["/var/log"]; ok {
		fact("mount.var_log.separate", "1", src, domain.Observed)
		fact("mount.var_log.hardened_opts", b01(varLog["nodev"] && varLog["nosuid"] && varLog["noexec"]), src, domain.Observed)
	} else {
		fact("mount.var_log.separate", "0", src, domain.Observed)
		fact("mount.var_log.hardened_opts", "var_log_not_separate_mount", src, domain.NotApplicable)
	}
	if home, ok := mounts["/home"]; ok {
		fact("mount.home.nosuid", b01(home["nosuid"]), src, domain.Observed)
	} else {
		fact("mount.home.nosuid", "home_not_separate_mount", src, domain.NotApplicable)
	}
	if boot, ok := mounts["/boot"]; ok {
		fact("mount.boot.nodev_nosuid", b01(boot["nodev"] && boot["nosuid"]), src, domain.Observed)
	} else {
		fact("mount.boot.nodev_nosuid", "boot_not_separate_mount", src, domain.NotApplicable)
	}
	_, hasAudit := mounts["/var/log/audit"]
	fact("mount.var_log_audit.separate", b01(hasAudit), src, domain.Observed)
}

func (c Collector) collectEtcPerms(fact func(string, string, string, domain.State)) {
	rootPath := c.RootPath
	if rootPath == "" {
		rootPath = "/"
	}
	checks := []struct {
		rel      string
		key      string
		maxMask  os.FileMode // disallowed permission bits
		optional bool
	}{
		{"etc/passwd-", "fs.etc_passwd_backup.perm_valid", 0o133, true},
		{"etc/shadow-", "fs.etc_shadow_backup.perm_valid", 0o137, true},
		{"etc/group-", "fs.etc_group_backup.perm_valid", 0o133, true},
		{"etc/issue", "fs.etc_issue.perm_valid", 0o133, true},
		{"etc/crontab", "fs.etc_crontab.perm_valid", 0o177, true},
		{"etc/cron.d", "fs.etc_cron_d.perm_valid", 0o077, true},
	}
	for _, chk := range checks {
		full := filepath.Join(rootPath, filepath.FromSlash(chk.rel))
		info, err := os.Lstat(full)
		if err != nil {
			if errors.Is(err, os.ErrNotExist) && chk.optional {
				fact(chk.key, "not_present", "/"+chk.rel, domain.NotApplicable)
			} else {
				fact(chk.key, "", "/"+chk.rel, domain.Unknown)
			}
			continue
		}
		uid := uint32(0)
		if st, ok := info.Sys().(*syscall.Stat_t); ok {
			uid = st.Uid
		}
		perm := info.Mode().Perm()
		valid := uid == 0 && (perm&chk.maxMask) == 0
		if valid {
			fact(chk.key, "1", "/"+chk.rel, domain.Observed)
		} else {
			fact(chk.key, "0", "/"+chk.rel, domain.Observed)
		}
	}
}

func (c Collector) collectSudoDeep(fact func(string, string, string, domain.State)) {
	var all strings.Builder
	readable := false
	if t, ok := c.readTextOK("etc/sudoers"); ok {
		readable = true
		all.WriteString(t)
		all.WriteByte('\n')
	}
	if names, _, err := c.Root.Names("etc/sudoers.d", 128); err == nil {
		sort.Strings(names)
		for _, n := range names {
			if strings.HasPrefix(n, ".") || strings.Contains(n, ".") || strings.HasSuffix(n, "~") {
				continue
			}
			if t, ok := c.readTextOK("etc/sudoers.d/" + n); ok {
				readable = true
				all.WriteString(t)
				all.WriteByte('\n')
			}
		}
	}
	if !readable {
		for _, k := range []string{"sudo.passwd_tries_bounded", "sudo.log_io_enabled", "sudo.timestamp_timeout_min"} {
			fact(k, "", "/etc/sudoers", domain.Unknown)
		}
		return
	}
	passwdTries := 3 // sudo compiled default is 3
	logIO := false
	timeoutMin := 15
	timeoutFound := false
	for _, line := range strings.Split(all.String(), "\n") {
		l := strings.TrimSpace(line)
		if l == "" || strings.HasPrefix(l, "#") {
			continue
		}
		low := strings.ToLower(l)
		if !strings.HasPrefix(low, "defaults") {
			continue
		}
		if (strings.Contains(low, "log_input") && !strings.Contains(low, "!log_input")) ||
			(strings.Contains(low, "log_output") && !strings.Contains(low, "!log_output")) {
			logIO = true
		}
		if idx := strings.Index(low, "passwd_tries="); idx >= 0 {
			rest := low[idx+len("passwd_tries="):]
			for i, ch := range rest {
				if ch == ',' || ch == ' ' || ch == '\t' {
					rest = rest[:i]
					break
				}
			}
			if n, err := strconv.Atoi(strings.TrimSpace(rest)); err == nil {
				passwdTries = n
			}
		}
		if idx := strings.Index(low, "timestamp_timeout="); idx >= 0 {
			rest := low[idx+len("timestamp_timeout="):]
			for i, ch := range rest {
				if ch == ',' || ch == ' ' || ch == '\t' {
					rest = rest[:i]
					break
				}
			}
			if n, err := strconv.Atoi(strings.TrimSpace(rest)); err == nil {
				timeoutMin = n
				timeoutFound = true
			}
		}
	}
	b01 := func(v bool) string {
		if v {
			return "1"
		}
		return "0"
	}
	fact("sudo.passwd_tries_bounded", b01(passwdTries >= 1 && passwdTries <= 3), "/etc/sudoers", domain.Observed)
	fact("sudo.log_io_enabled", b01(logIO), "/etc/sudoers", domain.Observed)
	if timeoutFound {
		fact("sudo.timestamp_timeout_min", strconv.Itoa(timeoutMin), "/etc/sudoers", domain.Observed)
	} else {
		// Sudo's compiled default timestamp_timeout is 15 minutes (or 5 on Debian/Ubuntu)
		fact("sudo.timestamp_timeout_min", "15", "/etc/sudoers", domain.Observed)
	}
}

func (c Collector) collectTLSDeep(fact func(string, string, string, domain.State)) {
	// 1. OpenSSL MinProtocol >= TLSv1.2
	if t, ok := c.readTextOK("etc/ssl/openssl.cnf"); ok {
		minProto := ""
		for _, line := range strings.Split(t, "\n") {
			l := strings.TrimSpace(line)
			if l == "" || strings.HasPrefix(l, "#") {
				continue
			}
			if k, v, cutOK := strings.Cut(l, "="); cutOK && strings.EqualFold(strings.TrimSpace(k), "MinProtocol") {
				minProto = strings.TrimSpace(v)
			}
		}
		if minProto != "" {
			up := strings.ToUpper(minProto)
			good := strings.Contains(up, "TLSV1.2") || strings.Contains(up, "TLSV1.3")
			if good {
				fact("tls.openssl.min_protocol_hardened", "1", "/etc/ssl/openssl.cnf", domain.Observed)
			} else {
				fact("tls.openssl.min_protocol_hardened", "0", "/etc/ssl/openssl.cnf", domain.Observed)
			}
		} else {
			fact("tls.openssl.min_protocol_hardened", "0", "/etc/ssl/openssl.cnf", domain.Observed)
		}
	} else {
		fact("tls.openssl.min_protocol_hardened", "", "/etc/ssl/openssl.cnf", domain.Unknown)
	}

	// 2. System crypto-policy (/etc/crypto-policies/config on RHEL/Fedora/SUSE)
	if t, ok := c.readTextOK("etc/crypto-policies/config"); ok {
		val := strings.ToUpper(strings.TrimSpace(t))
		if val == "LEGACY" || val == "" {
			fact("tls.crypto_policy.not_legacy", "0", "/etc/crypto-policies/config", domain.Observed)
		} else {
			fact("tls.crypto_policy.not_legacy", "1", "/etc/crypto-policies/config", domain.Observed)
		}
	} else if _, err := c.Root.Read("etc/crypto-policies/config"); errors.Is(err, os.ErrNotExist) {
		fact("tls.crypto_policy.not_legacy", "not_applicable", "/etc/crypto-policies/config", domain.NotApplicable)
	} else {
		fact("tls.crypto_policy.not_legacy", "", "/etc/crypto-policies/config", domain.Unknown)
	}

	// 3. System CA trust directory permissions
	rootPath := c.RootPath
	if rootPath == "" {
		rootPath = "/"
	}
	checked := false
	valid := true
	src := "/etc/ssl/certs"
	for _, rel := range []string{"etc/ssl/certs", "etc/pki/tls/certs"} {
		if info, err := os.Lstat(filepath.Join(rootPath, filepath.FromSlash(rel))); err == nil {
			checked = true
			src = "/" + rel
			uid := uint32(0)
			if st, ok := info.Sys().(*syscall.Stat_t); ok {
				uid = st.Uid
			}
			if uid != 0 || (info.Mode().Perm()&0o002) != 0 {
				valid = false
			}
		}
	}
	if checked {
		if valid {
			fact("tls.ca_trust_dir.perm_valid", "1", src, domain.Observed)
		} else {
			fact("tls.ca_trust_dir.perm_valid", "0", src, domain.Observed)
		}
	} else {
		fact("tls.ca_trust_dir.perm_valid", "", src, domain.Unknown)
	}
}

func (c Collector) collectPkgDeep(fact func(string, string, string, domain.State)) {
	// 1. Local package / downgrade GPG protection (dnf localpkg_gpgcheck=1 or APT without AllowDowngradeToInsecureRepositories)
	localChecked := false
	localValid := true
	localSrc := "/etc/apt/apt.conf.d"
	isAPT := false
	if names, _, err := c.Root.Names("etc/apt/apt.conf.d", 128); err == nil {
		isAPT = true
		localChecked = true
		for _, n := range names {
			if t, ok := c.readTextOK("etc/apt/apt.conf.d/" + n); ok {
				low := strings.ToLower(t)
				if strings.Contains(low, "allowdowngradetoinsecurerepositories") && strings.Contains(low, "true") {
					localValid = false
				}
			}
		}
	}
	for _, p := range []string{"etc/dnf/dnf.conf", "etc/yum.conf"} {
		if t, ok := c.readTextOK(p); ok {
			localChecked = true
			localSrc = "/" + p
			kv := parseINIKeyVal(t)
			if v, has := kv["localpkg_gpgcheck"]; has {
				if v == "0" || strings.EqualFold(v, "false") {
					localValid = false
				}
			} else {
				// localpkg_gpgcheck defaults to 0 on yum/dnf unless explicitly set to 1
				localValid = false
			}
		}
	}
	if localChecked {
		if localValid {
			fact("pkg.localpkg_gpgcheck", "1", localSrc, domain.Observed)
		} else {
			fact("pkg.localpkg_gpgcheck", "0", localSrc, domain.Observed)
		}
	} else {
		fact("pkg.localpkg_gpgcheck", "", localSrc, domain.Unknown)
	}

	// 2. Deprecated global /etc/apt/trusted.gpg keyring absent on APT hosts
	if isAPT {
		rootPath := c.RootPath
		if rootPath == "" {
			rootPath = "/"
		}
		if info, err := os.Lstat(filepath.Join(rootPath, "etc", "apt", "trusted.gpg")); err == nil && info.Size() > 0 {
			fact("pkg.no_legacy_apt_trusted_gpg", "0", "/etc/apt/trusted.gpg", domain.Observed)
		} else {
			fact("pkg.no_legacy_apt_trusted_gpg", "1", "/etc/apt/trusted.gpg", domain.Observed)
		}
	} else if localChecked {
		fact("pkg.no_legacy_apt_trusted_gpg", "non_apt_distro", localSrc, domain.NotApplicable)
	} else {
		fact("pkg.no_legacy_apt_trusted_gpg", "", "/etc/apt/trusted.gpg", domain.Unknown)
	}
}

func (c Collector) readText(rel string) string {
	t, _ := c.readTextOK(rel)
	return t
}

func (c Collector) readTextOK(rel string) (string, bool) {
	raw, err := c.Root.Read(rel)
	if err != nil {
		return "", false
	}
	return string(raw), true
}

func parseINIKeyVal(raw string) map[string]string {
	out := map[string]string{}
	for _, line := range strings.Split(raw, "\n") {
		l := strings.TrimSpace(line)
		if l == "" || strings.HasPrefix(l, "#") || strings.HasPrefix(l, ";") || strings.HasPrefix(l, "[") {
			continue
		}
		if k, v, ok := strings.Cut(l, "="); ok {
			out[strings.ToLower(strings.TrimSpace(k))] = strings.TrimSpace(v)
		}
	}
	return out
}

func parseWhitespaceKV(raw string) map[string]string {
	out := map[string]string{}
	for _, line := range strings.Split(raw, "\n") {
		l := strings.TrimSpace(line)
		if l == "" || strings.HasPrefix(l, "#") {
			continue
		}
		f := strings.Fields(l)
		if len(f) >= 2 {
			out[strings.ToLower(f[0])] = f[1]
		}
	}
	return out
}
