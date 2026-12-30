//go:build linux

package hardening

import (
	"errors"
	"fmt"
	"os"
	"path"
	"sort"
	"strings"
	"syscall"

	"github.com/jasonachkar/lasa/internal/collector/workloads"
	linux "github.com/jasonachkar/lasa/internal/platform/linux"
)

const (
	maxIncludeDepth = 8
	maxIncludeFiles = 128
)

// effectiveConfigStyle encodes application-specific directive precedence.
type effectiveConfigStyle int

const (
	styleLastWins  effectiveConfigStyle = iota // sysctl, redis, systemd, login.defs, sudoers
	styleFirstWins                             // OpenSSH sshd_config (first match wins, Match isolated)
)

func configStyleForPath(relPath string) effectiveConfigStyle {
	low := strings.ToLower(relPath)
	// MIT Kerberos also keeps the first value of a single-valued relation.
	if strings.Contains(low, "sshd_config") || strings.HasSuffix(low, "krb5.conf") {
		return styleFirstWins
	}
	return styleLastWins
}

// resolveEffectiveConfig reads relPath plus supported Include directives and
// canonical drop-in directories with bounded depth, cycle detection, lexical
// ordering, and application-specific precedence.
func resolveEffectiveConfig(root linux.Reader, relPath string) (map[string]string, string, error) {
	if root == nil {
		return nil, "/" + relPath, os.ErrNotExist
	}
	rel := strings.TrimPrefix(path.Clean(relPath), "/")
	if rel == "etc/redis/redis.conf" || rel == "etc/redis.conf" {
		cfg, err := workloads.ReadRedisConfig(root)
		return cfg.Values, cfg.Source, err
	}
	raw, err := root.Read(rel)
	if err != nil {
		return nil, "/" + relPath, err
	}
	style := configStyleForPath(rel)
	isSudo := strings.HasSuffix(strings.ToLower(rel), "sudoers")
	visited := map[string]bool{}
	filesRead := 0
	out := map[string]string{}
	var includeErr error

	var parseFile func(curRel, text string, depth int)
	parseFile = func(curRel, text string, depth int) {
		if includeErr != nil {
			return
		}
		curRel = strings.TrimPrefix(path.Clean(curRel), "/")
		if visited[curRel] {
			return
		}
		if depth > maxIncludeDepth || filesRead >= maxIncludeFiles {
			includeErr = workloads.ErrIncludeBudget
			return
		}
		visited[curRel] = true
		filesRead++

		inMatchBlock := false
		for _, rawLine := range strings.Split(text, "\n") {
			if trimmed := strings.TrimSpace(rawLine); isSudo && (strings.HasPrefix(trimmed, "#include ") || strings.HasPrefix(trimmed, "#include\t") || strings.HasPrefix(trimmed, "#includedir ") || strings.HasPrefix(trimmed, "#includedir\t")) {
				rawLine = "@" + trimmed[1:] // sudo reads these as directives
			}
			line := strings.TrimSpace(stripUnquotedHashComment(rawLine))
			if line == "" {
				continue
			}
			fields := strings.Fields(line)
			if len(fields) == 0 {
				continue
			}
			kw := strings.ToLower(fields[0])

			// Isolate OpenSSH Match conditional blocks from global defaults.
			if style == styleFirstWins && kw == "match" {
				inMatchBlock = true
				continue
			}
			if inMatchBlock {
				continue
			}

			// Handle Include / include / @includedir / #includedir directives.
			if kw == "include" || kw == "includedir" || (isSudo && (kw == "@includedir" || kw == "#includedir" || kw == "@include" || kw == "#include")) {
				if len(fields) >= 2 {
					pattern := strings.Trim(strings.Join(fields[1:], " "), `"'`)
					if err := expandInclude(root, path.Dir(curRel), pattern, depth+1, &filesRead, visited, parseFile); err != nil && includeErr == nil {
						includeErr = err
					}
				}
				continue
			}

			if isSudo {
				if kw != "defaults" {
					continue
				}
				parseSudoDefaults(line[len(fields[0]):], out, style)
				continue
			}

			if idx := strings.IndexByte(line, '='); idx > 0 {
				k := strings.ToLower(strings.TrimSpace(line[:idx]))
				v := strings.TrimSpace(strings.Trim(strings.TrimSpace(line[idx+1:]), `";`))
				setDirective(out, k, v, style)
				continue
			}
			if len(fields) >= 2 {
				v := strings.Trim(strings.TrimSpace(strings.Join(fields[1:], " ")), `";`)
				setDirective(out, kw, v, style)
			}
		}
	}

	parseFile(rel, string(raw), 0)
	if includeErr != nil {
		return nil, "/" + relPath, includeErr
	}

	// Apply the drop-in directories the application reads on its own. A file
	// there that cannot be read may override anything, so it ends resolution.
	for _, dropDir := range defaultDropInDirs(rel) {
		names, truncated, derr := root.Names(dropDir, 128)
		if errors.Is(derr, os.ErrNotExist) {
			continue
		}
		if derr != nil {
			return nil, "/" + relPath, derr
		}
		if truncated {
			return nil, "/" + relPath, workloads.ErrIncludeBudget
		}
		sort.Strings(names)
		for _, n := range names {
			if strings.HasPrefix(n, ".") || !strings.HasSuffix(n, ".conf") {
				continue
			}
			child := path.Join(dropDir, n)
			if visited[child] {
				continue
			}
			childRaw, rerr := root.Read(child)
			if rerr != nil {
				// A link to /dev/null masks the drop-in: there is nothing to read.
				if target, lerr := root.Readlink(child); lerr == nil && target == os.DevNull {
					continue
				}
				return nil, "/" + relPath, rerr
			}
			parseFile(child, string(childRaw), 1)
		}
		if includeErr != nil {
			return nil, "/" + relPath, includeErr
		}
	}

	return out, "/" + rel, nil
}

func parseSudoDefaults(rest string, out map[string]string, style effectiveConfigStyle) {
	for _, tok := range splitSudoDefaultItems(rest) {
		if strings.HasPrefix(tok, "!") && len(tok) > 1 {
			setDirective(out, strings.ToLower(strings.TrimPrefix(tok, "!")), "0", style)
		} else if idx := strings.IndexByte(tok, '='); idx > 0 {
			k := strings.ToLower(tok[:idx])
			if strings.HasSuffix(k, "+") || strings.HasSuffix(k, "-") {
				continue
			}
			v := strings.Trim(tok[idx+1:], `"'`)
			setDirective(out, k, v, style)
		} else if tok != "" {
			setDirective(out, strings.ToLower(tok), "1", style)
		}
	}
}

func splitSudoDefaultItems(rest string) []string {
	var items []string
	var cur strings.Builder
	var quote byte
	flush := func() {
		if cur.Len() > 0 {
			items = append(items, cur.String())
			cur.Reset()
		}
	}
	for i := 0; i < len(rest); i++ {
		ch := rest[i]
		if quote != 0 {
			if ch == '\\' && quote == '"' && i+1 < len(rest) {
				cur.WriteByte(rest[i+1])
				i++
				continue
			}
			if ch == quote {
				quote = 0
			}
			cur.WriteByte(ch)
			continue
		}
		if ch == '"' || ch == '\'' {
			quote = ch
			cur.WriteByte(ch)
			continue
		}
		if ch == ',' || ch == ' ' || ch == '\t' {
			flush()
			continue
		}
		cur.WriteByte(ch)
	}
	flush()
	return items
}

func setDirective(out map[string]string, key, val string, style effectiveConfigStyle) {
	if style == styleFirstWins {
		if _, exists := out[key]; exists {
			return
		}
	}
	out[key] = val
}

func defaultDropInDirs(rel string) []string {
	switch rel {
	case "etc/systemd/journald.conf":
		return []string{"etc/systemd/journald.conf.d"}
	case "etc/systemd/logind.conf":
		return []string{"etc/systemd/logind.conf.d"}
	case "etc/systemd/system.conf":
		return []string{"etc/systemd/system.conf.d"}
	case "etc/security/limits.conf":
		return []string{"etc/security/limits.d"}
	case "etc/security/pwquality.conf":
		return []string{"etc/security/pwquality.conf.d"}
	default:
		return nil
	}
}

func expandInclude(root linux.Reader, baseDir, pattern string, depth int, filesRead *int, visited map[string]bool, parseFile func(string, string, int)) error {
	if pattern == "" {
		return nil
	}
	if depth > maxIncludeDepth {
		return workloads.ErrIncludeBudget
	}
	target := strings.TrimPrefix(pattern, "/")
	if !strings.HasPrefix(pattern, "/") && baseDir != "." && baseDir != "" {
		target = path.Join(baseDir, pattern)
	}
	target = path.Clean(target)
	if strings.HasPrefix(target, "..") {
		return fmt.Errorf("include path escapes configuration root")
	}
	// Directory wildcard or explicit directory include.
	if strings.ContainsAny(target, "*?[") {
		dir := path.Dir(target)
		glob := path.Base(target)
		names, truncated, err := root.Names(dir, 128)
		if err != nil {
			return err
		}
		if truncated {
			return workloads.ErrIncludeBudget
		}
		sort.Strings(names)
		for _, n := range names {
			if *filesRead >= maxIncludeFiles {
				return workloads.ErrIncludeBudget
			}
			if ok, _ := path.Match(glob, n); !ok {
				continue
			}
			if strings.HasSuffix(n, ".disabled") {
				continue
			}
			child := path.Join(dir, n)
			if visited[child] {
				continue
			}
			raw, rerr := root.Read(child)
			if rerr != nil {
				return rerr
			}
			parseFile(child, string(raw), depth)
		}
		return nil
	}
	// An include names either a directory or a single file.
	names, truncated, err := root.Names(target, 128)
	if err != nil {
		raw, rerr := root.Read(target)
		if rerr != nil {
			return rerr
		}
		parseFile(target, string(raw), depth)
		return nil
	}
	if truncated {
		return workloads.ErrIncludeBudget
	}
	sort.Strings(names)
	for _, n := range names {
		if *filesRead >= maxIncludeFiles {
			return workloads.ErrIncludeBudget
		}
		if strings.HasPrefix(n, ".") || strings.HasSuffix(n, ".disabled") || sudoIgnores(target, n) {
			continue
		}
		child := path.Join(target, n)
		if visited[child] {
			continue
		}
		raw, rerr := root.Read(child)
		if rerr != nil {
			return rerr
		}
		parseFile(child, string(raw), depth)
	}
	return nil
}

// moduleEffectiveState evaluates kernel module disablement rigorously:
// A `blacklist <mod>` entry alone does NOT prevent manual or dependency-driven
// loading and therefore MUST NOT report effective disablement as true.
type moduleEffectiveState struct {
	loaded          bool
	modulesDisabled bool
	installBlocked  bool
	blacklistedOnly bool
}

func (c V4Collector) loadAllModprobeText() cachedFile {
	if c.Root == nil {
		return cachedFile{err: os.ErrNotExist}
	}
	dirs := []string{"etc/modprobe.d", "lib/modprobe.d", "usr/lib/modprobe.d"}
	var sb strings.Builder
	foundDir := false
	var firstErr error
	for _, d := range dirs {
		names, truncated, err := c.Root.Names(d, 128)
		if errors.Is(err, os.ErrNotExist) {
			if firstErr == nil {
				firstErr = err
			}
			continue
		}
		// On merged-/usr Linux distros, /lib is a symlink to usr/lib, so
		// openat2 with RESOLVE_NO_SYMLINKS returns ELOOP for lib/modprobe.d;
		// usr/lib/modprobe.d is scanned directly next.
		if d == "lib/modprobe.d" && errors.Is(err, syscall.ELOOP) {
			if target, lerr := c.Root.Readlink("lib"); lerr == nil && (target == "usr/lib" || target == "/usr/lib") {
				continue
			}
		}
		if err != nil {
			return cachedFile{err: err}
		}
		if truncated {
			return cachedFile{err: workloads.ErrIncludeBudget}
		}
		foundDir = true
		sort.Strings(names)
		for _, n := range names {
			if !strings.HasSuffix(n, ".conf") {
				continue
			}
			child := d + "/" + n
			raw, rerr := c.Root.Read(child)
			if rerr != nil {
				// A symlink to /dev/null masks a modprobe.d file.
				if target, lerr := c.Root.Readlink(child); lerr == nil && target == os.DevNull {
					continue
				}
				return cachedFile{err: rerr}
			}
			sb.Write(raw)
			sb.WriteByte('\n')
		}
	}
	if !foundDir {
		return cachedFile{err: firstErr}
	}
	return cachedFile{text: sb.String()}
}

func (c V4Collector) readLoadedModules() (map[string]bool, bool) {
	if c.Proc == nil {
		return nil, false
	}
	raw, err := c.Proc.Read("modules")
	if err != nil {
		return nil, false
	}
	loaded := map[string]bool{}
	for _, line := range strings.Split(string(raw), "\n") {
		fields := strings.Fields(line)
		if len(fields) > 0 {
			loaded[strings.ToLower(strings.ReplaceAll(fields[0], "-", "_"))] = true
		}
	}
	return loaded, true
}

func (c V4Collector) readModulesDisabledSysctl() bool {
	if c.Proc == nil {
		return false
	}
	raw, err := c.Proc.Read("sys/kernel/modules_disabled")
	if err != nil {
		return false
	}
	return strings.TrimSpace(string(raw)) == "1"
}

func evaluateModuleEffective(text, mod string, loaded map[string]bool, loadedKnown, modulesDisabled bool) moduleEffectiveState {
	target := strings.ToLower(strings.ReplaceAll(mod, "-", "_"))
	st := moduleEffectiveState{
		loaded:          loadedKnown && loaded[target],
		modulesDisabled: modulesDisabled,
	}
	hasBlacklist := false
	for _, line := range strings.Split(text, "\n") {
		l := strings.TrimSpace(strings.SplitN(line, "#", 2)[0])
		if l == "" {
			continue
		}
		fields := strings.Fields(strings.ToLower(l))
		if len(fields) >= 3 && fields[0] == "install" && strings.ReplaceAll(fields[1], "-", "_") == target {
			cmd := strings.Join(fields[2:], " ")
			if cmd == "/bin/false" || cmd == "/usr/bin/false" || cmd == "/bin/true" || cmd == "/usr/bin/true" || cmd == "false" || cmd == "true" {
				st.installBlocked = true
			}
		}
		if len(fields) >= 2 && fields[0] == "blacklist" && strings.ReplaceAll(fields[1], "-", "_") == target {
			hasBlacklist = true
		}
	}
	if hasBlacklist && !st.installBlocked && !st.modulesDisabled {
		st.blacklistedOnly = true
	}
	return st
}

// sudo skips names containing a dot or ending in "~" in an included directory.
func sudoIgnores(dir, name string) bool {
	return strings.HasSuffix(dir, "sudoers.d") && (strings.Contains(name, ".") || strings.HasSuffix(name, "~"))
}
