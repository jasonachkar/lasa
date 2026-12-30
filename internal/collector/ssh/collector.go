//go:build linux

// Package ssh inspects OpenSSH server installation, effective configuration
// (including bounded Include files and first-match-wins precedence), and key/config
// file permissions. It never reads private host key contents or modifies SSH.
package ssh

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/jasonachkar/lasa/internal/collector"
	"github.com/jasonachkar/lasa/internal/domain"
	linux "github.com/jasonachkar/lasa/internal/platform/linux"
	"golang.org/x/sys/unix"
)

type Collector struct {
	Root      linux.Reader
	Stat      func(path string) (mode uint32, uid, gid uint32, err error)
	Processes []domain.Process
	HostID    string
}

func (c Collector) Descriptor() collector.Descriptor {
	return collector.Descriptor{
		ID:       "ssh",
		Version:  "1",
		Features: []string{"sshd_config-effective", "include-precedence", "crypto-policy", "host-key-permissions"},
	}
}

func defaultStat(path string) (uint32, uint32, uint32, error) {
	h, err := linux.Open("/", strings.TrimPrefix(path, "/"), unix.O_PATH|unix.O_NOFOLLOW)
	if err != nil {
		return 0, 0, 0, err
	}
	defer h.Close()
	var st unix.Stat_t
	if err := unix.Fstat(int(h.Fd()), &st); err != nil {
		return 0, 0, 0, err
	}
	return st.Mode, st.Uid, st.Gid, nil
}

func (c Collector) Collect(ctx context.Context) (b domain.Batch) {
	b = collector.Begin("ssh", "read-only OpenSSH server effective configuration and key/config permission metadata; private keys are never read")
	defer collector.Finish(&b)
	if ctx.Err() != nil {
		b.Coverage.Inconclusive++
		return b
	}

	at := time.Now().UTC()
	statFn := c.Stat
	if statFn == nil {
		statFn = defaultStat
	}
	fact := func(key, value, source string, state domain.State) {
		b.Observations = append(b.Observations, domain.Fact(c.HostID, key, value, source, "ssh", state, at))
	}

	running := false
	for _, p := range c.Processes {
		if p.Name == "sshd" || strings.HasSuffix(p.Executable, "/sshd") {
			running = true
			break
		}
	}
	fact("ssh.running", strconv.FormatBool(running), "process inventory", domain.Observed)

	b.Coverage.Attempted++
	raw, err := c.Root.Read("etc/ssh/sshd_config")
	if err != nil {
		// Distinguish permission denial on an existing hardened /etc/ssh/sshd_config (mode 0600)
		// from confirmed absence! Permission denied means SSH IS installed but unreadable.
		if errors.Is(err, os.ErrPermission) || errors.Is(err, unix.EACCES) || errors.Is(err, unix.EPERM) {
			b.Coverage.Inconclusive++
			fact("ssh.installed", "true", "/etc/ssh/sshd_config", domain.Observed)
			o := domain.Fact(c.HostID, "ssh.permit_root_login", "unknown", "/etc/ssh/sshd_config", "ssh", domain.Unknown, at)
			o.ErrorCode = "PERMISSION_DENIED"
			b.Observations = append(b.Observations, o)
			return b
		}
		// Distinguish absent sshd_config (confirmed absence when /etc exists) from other read errors.
		if errors.Is(err, os.ErrNotExist) {
			if _, _, dirErr := c.Root.Names("etc", 1); dirErr == nil {
				b.Coverage.Successful++
				fact("ssh.installed", "false", "/etc/ssh/sshd_config", domain.Observed)
				return b
			}
		}
		b.Coverage.Inconclusive++
		fact("ssh.installed", "", "/etc/ssh/sshd_config", domain.Unknown)
		return b
	}
	b.Coverage.Successful++
	fact("ssh.installed", "true", linux.Source(c.Root, "etc/ssh/sshd_config"), domain.Observed)

	// Parse effective global sshd configuration (first-match-wins, bounded Include recursion, Match-block aware)
	visited := map[string]bool{}
	opts := map[string]string{}
	matchCount := 0
	parseSSHDConfig(c.Root, "etc/ssh/sshd_config", string(raw), 0, visited, opts, &matchCount)

	// Apply documented OpenSSH defaults where a directive is not explicitly set.
	get := func(key, def string) string {
		if v, ok := opts[strings.ToLower(key)]; ok && v != "" {
			return v
		}
		return def
	}

	src := linux.Source(c.Root, "etc/ssh/sshd_config")
	rootLoginVal := normalizeSSHPolicy(opts["permitrootlogin"], "prohibit-password")
	credAuthVal := normalizeSSHPolicy(opts["passwordauthentication"], "yes")
	emptyCredVal := normalizeSSHPolicy(opts["permitemptypasswords"], "no")
	fact("ssh.permit_root_login", rootLoginVal, src, domain.Observed)
	fact("ssh.password_authentication", credAuthVal, src, domain.Observed)
	fact("ssh.permit_empty_passwords", emptyCredVal, src, domain.Observed)
	fact("ssh.pubkey_authentication", strings.ToLower(get("PubkeyAuthentication", "yes")), src, domain.Observed)
	fact("ssh.max_auth_tries", get("MaxAuthTries", "6"), src, domain.Observed)
	fact("ssh.login_grace_time", parseSSHSeconds(get("LoginGraceTime", "120")), src, domain.Observed)
	fact("ssh.max_sessions", get("MaxSessions", "10"), src, domain.Observed)
	fact("ssh.client_alive_interval", parseSSHSeconds(get("ClientAliveInterval", "0")), src, domain.Observed)
	fact("ssh.client_alive_count_max", get("ClientAliveCountMax", "3"), src, domain.Observed)
	fact("ssh.x11_forwarding", strings.ToLower(get("X11Forwarding", "no")), src, domain.Observed)
	fact("ssh.allow_agent_forwarding", strings.ToLower(get("AllowAgentForwarding", "yes")), src, domain.Observed)
	fact("ssh.allow_tcp_forwarding", strings.ToLower(get("AllowTcpForwarding", "yes")), src, domain.Observed)
	fact("ssh.gateway_ports", strings.ToLower(get("GatewayPorts", "no")), src, domain.Observed)
	fact("ssh.permit_user_environment", strings.ToLower(get("PermitUserEnvironment", "no")), src, domain.Observed)
	fact("ssh.ignore_rhosts", strings.ToLower(get("IgnoreRhosts", "yes")), src, domain.Observed)
	fact("ssh.hostbased_authentication", strings.ToLower(get("HostbasedAuthentication", "no")), src, domain.Observed)
	fact("ssh.use_pam", strings.ToLower(get("UsePAM", "no")), src, domain.Observed)
	fact("ssh.strict_modes", strings.ToLower(get("StrictModes", "yes")), src, domain.Observed)
	fact("ssh.log_level", strings.ToUpper(get("LogLevel", "INFO")), src, domain.Observed)
	fact("ssh.match_blocks", strconv.Itoa(matchCount), src, domain.Observed)

	hasAccessRestriction := get("AllowUsers", "") != "" || get("AllowGroups", "") != "" || get("DenyUsers", "") != "" || get("DenyGroups", "") != ""
	fact("ssh.access_restricted", strconv.FormatBool(hasAccessRestriction), src, domain.Observed)

	weakCrypto := detectWeakSSHCrypto(opts["ciphers"], opts["macs"], opts["kexalgorithms"])
	fact("ssh.weak_crypto_count", strconv.Itoa(len(weakCrypto)), src, domain.Observed)
	if len(weakCrypto) > 0 {
		fact("ssh.weak_crypto_detail", strings.Join(weakCrypto, ", "), src, domain.Observed)
	}

	// Config & private host key file permissions (stat ONLY — never reads private key contents!)
	unsafePerms := []string{}
	if mode, uid, _, serr := statFn("/etc/ssh/sshd_config"); serr == nil {
		perm := mode & 0o7777
		if uid != 0 || perm&0o077 != 0 {
			unsafePerms = append(unsafePerms, fmt.Sprintf("/etc/ssh/sshd_config(mode=%04o,uid=%d)", perm, uid))
		}
	}
	if names, _, nerr := c.Root.Names("etc/ssh", 64); nerr == nil {
		sort.Strings(names)
		for _, n := range names {
			if strings.HasPrefix(n, "ssh_host_") && strings.HasSuffix(n, "_key") {
				full := "/etc/ssh/" + n
				if mode, uid, _, serr := statFn(full); serr == nil {
					perm := mode & 0o7777
					// Private host keys must be owned by root and never world-readable or group-writable (0600 or 0640 for ssh_keys group).
					if uid != 0 || perm&0o037 != 0 {
						unsafePerms = append(unsafePerms, fmt.Sprintf("%s(mode=%04o,uid=%d)", full, perm, uid))
					}
				}
			}
		}
	}
	fact("ssh.unsafe_file_perms", strconv.Itoa(len(unsafePerms)), "/etc/ssh", domain.Observed)
	if len(unsafePerms) > 0 {
		fact("ssh.unsafe_file_perms_detail", strings.Join(unsafePerms, "; "), "/etc/ssh", domain.Observed)
	}

	c.collectDeepExtensions(&b, opts, statFn, src, at)

	return b
}

func stripUnquotedSSHComment(line string) string {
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

func parseSSHDConfig(root linux.Reader, relPath, text string, depth int, visited map[string]bool, opts map[string]string, matchCount *int) {
	if depth > 4 || visited[relPath] {
		return
	}
	visited[relPath] = true
	inMatch := false
	for _, rawLine := range strings.Split(text, "\n") {
		line := strings.TrimSpace(stripUnquotedSSHComment(rawLine))
		if line == "" {
			continue
		}
		sep := strings.IndexAny(line, " \t=")
		if sep <= 0 {
			continue
		}
		key := strings.ToLower(strings.TrimSpace(line[:sep]))
		val := strings.TrimSpace(line[sep:])
		if strings.HasPrefix(val, "=") {
			val = strings.TrimSpace(val[1:])
		}
		if len(val) >= 2 && val[0] == '"' && val[len(val)-1] == '"' {
			val = val[1 : len(val)-1]
		}
		if key == "" || val == "" {
			continue
		}

		if key == "match" {
			inMatch = true
			*matchCount++
			continue
		}
		// Directives inside conditional Match blocks do not override unconditional global defaults.
		if inMatch {
			continue
		}
		if key == "include" {
			for _, pattern := range strings.Fields(val) {
				expandSSHInclude(root, pattern, depth+1, visited, opts, matchCount)
			}
			continue
		}
		// OpenSSH uses first-obtained-value-wins precedence!
		if _, exists := opts[key]; !exists {
			opts[key] = val
		}
	}
}

func expandSSHInclude(root linux.Reader, pattern string, depth int, visited map[string]bool, opts map[string]string, matchCount *int) {
	p := strings.TrimSpace(pattern)
	if p == "" {
		return
	}
	var clean string
	if strings.HasPrefix(p, "/") {
		clean = strings.TrimPrefix(path.Clean(p), "/")
	} else {
		clean = path.Clean(path.Join("etc/ssh", p))
	}
	if !strings.HasPrefix(clean, "etc/ssh/") {
		return
	}
	dir := path.Dir(clean)
	base := path.Base(clean)
	if !strings.ContainsAny(base, "*?[") {
		if raw, err := root.Read(clean); err == nil {
			parseSSHDConfig(root, clean, string(raw), depth, visited, opts, matchCount)
		}
		return
	}
	names, _, err := root.Names(dir, 64)
	if err != nil {
		return
	}
	sort.Strings(names)
	for _, name := range names {
		if matched, _ := path.Match(base, name); matched {
			target := path.Join(dir, name)
			if raw, err := root.Read(target); err == nil {
				parseSSHDConfig(root, target, string(raw), depth, visited, opts, matchCount)
			}
		}
	}
}

func parseSSHSeconds(v string) string {
	s := strings.ToLower(strings.TrimSpace(v))
	if s == "" {
		return ""
	}
	if n, err := strconv.Atoi(s); err == nil {
		return strconv.Itoa(n)
	}
	total := 0
	i := 0
	for i < len(s) {
		start := i
		for i < len(s) && s[i] >= '0' && s[i] <= '9' {
			i++
		}
		if i == start {
			return s
		}
		n, err := strconv.Atoi(s[start:i])
		if err != nil {
			return s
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
				return s
			}
			i++
		}
		total += n * mult
	}
	return strconv.Itoa(total)
}

func detectWeakSSHCrypto(ciphers, macs, kex string) []string {
	var weak []string
	check := func(kind, list string, bad []string) {
		trimmed := strings.TrimSpace(list)
		if trimmed == "" || strings.HasPrefix(trimmed, "-") {
			return
		}
		for _, tok := range strings.Split(strings.ToLower(trimmed), ",") {
			tok = strings.TrimSpace(tok)
			if tok == "" || strings.HasPrefix(tok, "-") {
				continue
			}
			tok = strings.TrimLeft(tok, "+^")
			if tok == "none" {
				weak = append(weak, kind+":"+tok)
				continue
			}
			for _, b := range bad {
				if strings.Contains(tok, b) {
					weak = append(weak, kind+":"+tok)
					break
				}
			}
		}
	}
	check("cipher", ciphers, []string{"cbc", "arcfour", "3des", "blowfish", "cast128"})
	check("mac", macs, []string{"hmac-md5", "hmac-sha1", "umac-64", "hmac-ripemd160"})
	check("kex", kex, []string{"diffie-hellman-group1-sha1", "diffie-hellman-group14-sha1", "diffie-hellman-group-exchange-sha1", "gss-group1-sha1"})
	sort.Strings(weak)
	return weak
}

func normalizeSSHPolicy(val, fallback string) string {
	v := strings.ToLower(strings.TrimSpace(val))
	if v == "" {
		return fallback
	}
	return v
}
