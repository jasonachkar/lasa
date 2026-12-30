//go:build linux

// Package sudo safely parses /etc/sudoers and included drop-in files to
// assess privilege escalation policy, Defaults hardening, and file permissions.
// It never executes sudo or privileged commands.
package sudo

import (
	"context"
	"fmt"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/jasonachkar/lasa/internal/collector"
	"github.com/jasonachkar/lasa/internal/diagnostics"
	"github.com/jasonachkar/lasa/internal/domain"
	linux "github.com/jasonachkar/lasa/internal/platform/linux"
	"golang.org/x/sys/unix"
)

type Collector struct {
	Root   linux.Reader
	Stat   func(path string) (mode uint32, uid, gid uint32, err error)
	HostID string
}

func (c Collector) Descriptor() collector.Descriptor {
	return collector.Descriptor{
		ID:                 "sudo",
		Version:            "1",
		Features:           []string{"sudoers-policy", "includedir-parsing", "defaults-audit", "sudoers-permissions"},
		OptionalPrivileges: []string{"read permission on /etc/sudoers and /etc/sudoers.d/*"},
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
	b = collector.Begin("sudo", "read-only /etc/sudoers and /etc/sudoers.d policy and permission inspection")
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
		b.Observations = append(b.Observations, domain.Fact(c.HostID, key, value, source, "sudo", state, at))
	}

	// Collect alternative privilege brokers (doas, Polkit, D-Bus, root-equivalent groups)
	// even if /etc/sudoers is absent or unreadable.
	c.collectPrivilegeExtensions(&b, statFn, at)

	b.Coverage.Attempted++
	mode, uid, _, statErr := statFn("/etc/sudoers")
	if statErr != nil {
		if _, _, etcErr := c.Root.Names("etc", 1); etcErr == nil {
			b.Coverage.Successful++
			fact("sudo.installed", "false", "/etc/sudoers", domain.Observed)
			return b
		}
		b.Coverage.Inconclusive++
		fact("sudo.installed", "", "/etc/sudoers", domain.Unknown)
		return b
	}
	fact("sudo.installed", "true", "/etc/sudoers", domain.Observed)

	unsafePerms := []string{}
	perm := mode & 0o7777
	if uid != 0 || (perm&^0o440) != 0 {
		unsafePerms = append(unsafePerms, fmt.Sprintf("/etc/sudoers(mode=%04o,uid=%d)", perm, uid))
	}
	if names, _, err := c.Root.Names("etc/sudoers.d", 128); err == nil {
		sort.Strings(names)
		for _, n := range names {
			if strings.HasPrefix(n, ".") || strings.HasSuffix(n, "~") {
				continue
			}
			full := "/etc/sudoers.d/" + n
			if m, u, _, serr := statFn(full); serr == nil {
				p := m & 0o7777
				if u != 0 || (p&^0o440) != 0 {
					unsafePerms = append(unsafePerms, fmt.Sprintf("%s(mode=%04o,uid=%d)", full, p, u))
				}
			}
		}
	}
	fact("sudo.unsafe_file_perms", strconv.Itoa(len(unsafePerms)), "/etc/sudoers", domain.Observed)
	if len(unsafePerms) > 0 {
		fact("sudo.unsafe_file_perms_detail", strings.Join(unsafePerms, "; "), "/etc/sudoers", domain.Observed)
	}

	raw, err := c.Root.Read("etc/sudoers")
	if err != nil {
		// Unreadable (e.g. non-root) -> policy controls stay explicit UNKNOWN, never PASS.
		b.Diagnostics = append(b.Diagnostics, diagnostics.New("sudo", "read", "/etc/sudoers", err))
		b.Coverage.Inconclusive++
		for _, key := range []string{"sudo.nopasswd_all", "sudo.use_pty", "sudo.logfile", "sudo.env_reset", "sudo.unsafe_env_keep", "sudo.secure_path", "sudo.timestamp_timeout"} {
			fact(key, "", "/etc/sudoers", domain.Unknown)
		}
		return b
	}
	b.Coverage.Successful++

	st := &sudoPolicyState{
		envReset:         true, // sudo default
		timestampTimeout: 15,   // default 15 minutes unless overridden
		visited:          map[string]bool{},
	}
	parseSudoers(c.Root, "etc/sudoers", string(raw), 0, st)

	src := linux.Source(c.Root, "etc/sudoers")
	fact("sudo.nopasswd_all", strconv.Itoa(len(st.unrestrictedAll)), src, domain.Observed)
	if len(st.unrestrictedAll) > 0 {
		fact("sudo.nopasswd_all_detail", strings.Join(st.unrestrictedAll[:min(10, len(st.unrestrictedAll))], "; "), src, domain.Observed)
	}
	fact("sudo.no_authenticate", strconv.FormatBool(st.noAuthenticate), src, domain.Observed)
	fact("sudo.use_pty", strconv.FormatBool(st.usePTY), src, domain.Observed)
	fact("sudo.logfile", strconv.FormatBool(st.logfile != ""), src, domain.Observed)
	fact("sudo.env_reset", strconv.FormatBool(st.envReset), src, domain.Observed)
	fact("sudo.unsafe_env_keep", strconv.Itoa(len(st.unsafeEnvKeep)), src, domain.Observed)
	if len(st.unsafeEnvKeep) > 0 {
		fact("sudo.unsafe_env_keep_detail", strings.Join(st.unsafeEnvKeep, ","), src, domain.Observed)
	}
	fact("sudo.secure_path", strconv.FormatBool(st.securePath != ""), src, domain.Observed)
	fact("sudo.timestamp_timeout", strconv.Itoa(st.timestampTimeout), src, domain.Observed)
	return b
}

type sudoPolicyState struct {
	unrestrictedAll  []string
	noAuthenticate   bool
	usePTY           bool
	logfile          string
	envReset         bool
	unsafeEnvKeep    []string
	securePath       string
	timestampTimeout int
	visited          map[string]bool
}

var dangerousEnvVars = map[string]bool{
	"LD_PRELOAD": true, "LD_LIBRARY_PATH": true, "PYTHONPATH": true, "PERL5LIB": true, "RUBYLIB": true, "BASH_ENV": true, "ENV": true,
}

func stripInlineSudoComment(line string) string {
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
		if c == '#' && i > 0 && (line[i-1] == ' ' || line[i-1] == '\t') {
			return line[:i]
		}
	}
	return line
}

func isSudoNumericUIDPrefix(line string) bool {
	if len(line) < 2 || line[0] != '#' {
		return false
	}
	for i := 1; i < len(line); i++ {
		c := line[i]
		if c >= '0' && c <= '9' {
			continue
		}
		return i > 1 && (c == ' ' || c == '\t')
	}
	return false
}

func cutDirectiveArg(line, name string) (string, bool) {
	if !strings.HasPrefix(line, name) || len(line) <= len(name) {
		return "", false
	}
	if line[len(name)] != ' ' && line[len(name)] != '\t' {
		return "", false
	}
	return strings.TrimSpace(line[len(name):]), true
}

func parseSudoers(root linux.Reader, relPath, text string, depth int, st *sudoPolicyState) {
	if depth > 4 || st.visited[relPath] {
		return
	}
	st.visited[relPath] = true

	for _, rawLine := range strings.Split(text, "\n") {
		line := strings.TrimSpace(rawLine)
		if line == "" {
			continue
		}
		// Directives: #include, @include, #includedir, @includedir (space or tab).
		if arg, ok := cutDirectiveArg(line, "#includedir"); ok {
			dir := strings.TrimPrefix(arg, "/")
			if names, _, err := root.Names(dir, 128); err == nil {
				sort.Strings(names)
				for _, n := range names {
					if strings.Contains(n, ".") || strings.HasSuffix(n, "~") {
						continue // sudo ignores filenames containing '.' or ending with '~'
					}
					target := filepath.ToSlash(filepath.Join(dir, n))
					if sub, err := root.Read(target); err == nil {
						parseSudoers(root, target, string(sub), depth+1, st)
					}
				}
			}
			continue
		}
		if arg, ok := cutDirectiveArg(line, "@includedir"); ok {
			dir := strings.TrimPrefix(arg, "/")
			if names, _, err := root.Names(dir, 128); err == nil {
				sort.Strings(names)
				for _, n := range names {
					if strings.Contains(n, ".") || strings.HasSuffix(n, "~") {
						continue // sudo ignores filenames containing '.' or ending with '~'
					}
					target := filepath.ToSlash(filepath.Join(dir, n))
					if sub, err := root.Read(target); err == nil {
						parseSudoers(root, target, string(sub), depth+1, st)
					}
				}
			}
			continue
		}
		if arg, ok := cutDirectiveArg(line, "#include"); ok {
			target := strings.TrimPrefix(arg, "/")
			if sub, err := root.Read(target); err == nil {
				parseSudoers(root, target, string(sub), depth+1, st)
			}
			continue
		}
		if arg, ok := cutDirectiveArg(line, "@include"); ok {
			target := strings.TrimPrefix(arg, "/")
			if sub, err := root.Read(target); err == nil {
				parseSudoers(root, target, string(sub), depth+1, st)
			}
			continue
		}
		if strings.HasPrefix(line, "#") && !isSudoNumericUIDPrefix(line) {
			continue
		}
		// Strip trailing inline comments outside quotes (preserving #UID specs).
		line = strings.TrimSpace(stripInlineSudoComment(line))
		fields := strings.Fields(line)
		if len(fields) == 0 {
			continue
		}
		if isSudoDefaultsDirective(fields[0]) {
			parseSudoDefaults(line, st)
			continue
		}
		// User privilege specification: check for unrestricted NOPASSWD: ALL
		// in the command list (not host/runas ALL or substrings like /usr/bin/wall).
		if hasNoPasswdAll(line) {
			st.unrestrictedAll = append(st.unrestrictedAll, fmt.Sprintf("%s (%s)", fields[0], relPath))
		}
	}
}

func isSudoDefaultsDirective(tok string) bool {
	return tok == "Defaults" ||
		strings.HasPrefix(tok, "Defaults:") ||
		strings.HasPrefix(tok, "Defaults@") ||
		strings.HasPrefix(tok, "Defaults>") ||
		strings.HasPrefix(tok, "Defaults!")
}

// hasNoPasswdAll reports whether a sudoers user specification grants command
// ALL under an active NOPASSWD: tag (ignoring host/runas ALL, paths containing
// "all" such as /usr/bin/wall, and ALL commands after a later PASSWD: tag).
func hasNoPasswdAll(line string) bool {
	// Skip user and host specs; the command specification starts after the first '='
	// (or after the closing ')' of a runas spec).
	_, rhs, hasEq := strings.Cut(line, "=")
	if !hasEq {
		return false
	}
	rhs = strings.TrimSpace(rhs)
	if strings.HasPrefix(rhs, "(") {
		_, after, ok := strings.Cut(rhs, ")")
		if !ok {
			return false
		}
		rhs = after
	}
	noPasswd := false
	for _, entry := range strings.Split(rhs, ",") {
		tok := strings.TrimSpace(entry)
		for tok != "" {
			upper := strings.ToUpper(tok)
			if strings.HasPrefix(upper, "NOPASSWD:") {
				noPasswd = true
				tok = strings.TrimSpace(tok[len("NOPASSWD:"):])
				continue
			}
			if strings.HasPrefix(upper, "PASSWD:") {
				noPasswd = false
				tok = strings.TrimSpace(tok[len("PASSWD:"):])
				continue
			}
			// Skip other known sudoers tags that may precede the command.
			if idx := strings.IndexByte(tok, ':'); idx > 0 {
				tag := strings.ToUpper(strings.TrimSpace(tok[:idx]))
				if !strings.ContainsAny(tag, "/ \t") {
					tok = strings.TrimSpace(tok[idx+1:])
					continue
				}
			}
			break
		}
		if !noPasswd || tok == "" {
			continue
		}
		cmdFields := strings.Fields(tok)
		if len(cmdFields) > 0 && strings.ToUpper(cmdFields[0]) == "ALL" {
			return true
		}
	}
	return false
}

func parseSudoDefaults(line string, st *sudoPolicyState) {
	fields := strings.Fields(line)
	if len(fields) < 2 {
		return
	}
	rest := strings.TrimSpace(line[len(fields[0]):])
	for _, item := range strings.Split(rest, ",") {
		tok := strings.TrimSpace(item)
		lower := strings.ToLower(tok)
		switch {
		case lower == "use_pty":
			st.usePTY = true
		case lower == "!use_pty":
			st.usePTY = false
		case lower == "!authenticate":
			st.noAuthenticate = true
		case lower == "env_reset":
			st.envReset = true
		case lower == "!env_reset":
			st.envReset = false
		case strings.HasPrefix(lower, "logfile="):
			st.logfile = strings.Trim(strings.TrimSpace(tok[len("logfile="):]), `"`)
		case strings.HasPrefix(lower, "secure_path="):
			st.securePath = strings.Trim(strings.TrimSpace(tok[len("secure_path="):]), `"`)
		case strings.HasPrefix(lower, "timestamp_timeout="):
			val := strings.Trim(strings.TrimSpace(tok[len("timestamp_timeout="):]), `"`)
			if n, err := strconv.Atoi(val); err == nil {
				st.timestampTimeout = n
			}
		case strings.HasPrefix(lower, "env_keep"):
			lhs, rhs, ok := strings.Cut(tok, "=")
			if ok && !strings.HasSuffix(strings.TrimSpace(lhs), "-") {
				for _, envName := range strings.Fields(strings.Trim(strings.TrimSpace(rhs), `"`)) {
					if dangerousEnvVars[strings.ToUpper(envName)] {
						st.unsafeEnvKeep = append(st.unsafeEnvKeep, strings.ToUpper(envName))
					}
				}
			}
		}
	}
}
