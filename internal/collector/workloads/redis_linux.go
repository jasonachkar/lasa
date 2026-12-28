//go:build linux

package workloads

import (
	"errors"
	"net/netip"
	"os"
	"path"
	"strings"

	"github.com/jasonachkar/lasa/internal/domain"
	"github.com/jasonachkar/lasa/internal/platform/linux"
)

// ErrIncludeBudget signals that a bounded include walk could not inspect
// the complete configuration.
var ErrIncludeBudget = errors.New("configuration include budget exhausted")

// RedisConfig contains a closed set of non-secret file settings. An omitted
// directive has no usable evidence. Authentication is a presence indicator.
type RedisConfig struct {
	Source string
	Values map[string]string
}

type redisParser struct {
	values      map[string]string
	password    string
	aclFile     bool
	defaultUser bool
}

func (r *redisParser) config(src string) RedisConfig {
	if r.values == nil {
		r.values = map[string]string{}
	}
	if !r.aclFile && !r.defaultUser {
		switch r.password {
		case "", domain.PresenceAbsent:
			r.values["requirepass"] = domain.PresenceAbsent
		case domain.PresenceConfigured:
			r.values["requirepass"] = domain.PresenceConfigured
		}
	}
	return RedisConfig{Source: src, Values: r.values}
}

// Only the presence of a complete single argument matters. Never retain
// the token, its length, a digest, or the source line. Ambiguous inputs do
// not count as either authentication enabled or authentication disabled.
func redisPresence(arg string) string {
	arg = strings.TrimSpace(arg)
	if arg == "" {
		return domain.PresenceAbsent
	}
	if arg[0] == '"' || arg[0] == '\'' {
		if len(arg) < 2 || arg[0] != arg[len(arg)-1] {
			return "unknown"
		}
		value := arg[1 : len(arg)-1]
		if strings.IndexByte(value, arg[0]) >= 0 || strings.Contains(value, "\\") {
			return "unknown"
		}
		arg = value
	} else if strings.ContainsAny(arg, "\r\n\t \"'\\") {
		return "unknown"
	}
	switch strings.ToLower(strings.TrimSpace(arg)) {
	case "":
		return domain.PresenceAbsent
	case "disabled", "off", "false", "no", "none", "0", "(null)":
		return "unknown"
	}
	return domain.PresenceConfigured
}

func (r *redisParser) add(line string) {
	line = strings.TrimSpace(line)
	if line == "" || line[0] == '#' {
		return
	}
	i := strings.IndexAny(line, " \t")
	if i < 0 {
		i = len(line)
	}
	k := strings.ToLower(line[:i])
	arg := strings.TrimSpace(line[i:])
	if r.values == nil {
		r.values = map[string]string{}
	}
	switch k {
	case "requirepass":
		r.password = redisPresence(arg)
	case "aclfile":
		r.aclFile = redisPresence(arg) != domain.PresenceAbsent
	case "user":
		name, _, _ := strings.Cut(arg, " ")
		if strings.EqualFold(strings.Trim(name, "'\""), "default") || strings.ContainsAny(name, "\t\\") || name == "" {
			r.defaultUser = true
		}
	case "bind":
		delete(r.values, k)
		if len(arg) > 2048 {
			return
		}
		parts := strings.Fields(arg)
		if len(parts) == 0 || len(parts) > 64 {
			return
		}
		for i, item := range parts {
			if item == "*" {
				continue
			}
			addr, err := netip.ParseAddr(strings.TrimPrefix(item, "-"))
			if err != nil || addr.Zone() != "" {
				return
			}
			parts[i] = addr.Unmap().String()
		}
		r.values["bind"] = strings.Clone(strings.Join(parts, " "))
	case "protected-mode", "enable-protected-configs", "enable-debug-command", "enable-module-command":
		delete(r.values, k)
		value := strings.ToLower(arg)
		if value == "yes" || value == "no" || value == "local" && k != "protected-mode" {
			r.values[strings.Clone(k)] = strings.Clone(value)
		}
	}
}

func (r RedisConfig) nonLoopback() (bool, bool) {
	bind := r.Values["bind"]
	for _, v := range strings.Fields(bind) {
		addr, err := netip.ParseAddr(v)
		if v == "*" || err == nil && !addr.IsLoopback() {
			return true, true
		}
	}
	return false, bind != ""
}

// ReadRedisConfig uses the same include order and allowlist for workload
// analysis and host hardening. Never substitute a second file for one that
// exists but could not be inspected.
func ReadRedisConfig(root linux.Reader) (RedisConfig, error) {
	for _, file := range []string{"etc/redis/redis.conf", "etc/redis.conf"} {
		doc, ok := ResolveIncludes(root, file, "redis")
		if doc.Completeness.BudgetExceeded {
			return RedisConfig{Source: doc.PrimarySource}, ErrIncludeBudget
		}
		if !ok {
			if errors.Is(doc.readErr, os.ErrNotExist) {
				continue
			}
			if doc.readErr != nil {
				return RedisConfig{}, doc.readErr
			}
			return RedisConfig{}, errors.New("cannot inspect Redis configuration")
		}
		if !doc.Completeness.Complete {
			if doc.readErr != nil && !errors.Is(doc.readErr, os.ErrNotExist) {
				return RedisConfig{Source: doc.PrimarySource}, doc.readErr
			}
			return RedisConfig{Source: doc.PrimarySource}, errors.New("incomplete Redis configuration")
		}
		return doc.redis.config(doc.PrimarySource), nil
	}
	return RedisConfig{}, os.ErrNotExist
}

// The working directory for relative Redis includes is not established
// by a saved configuration. Do not follow arbitrary paths outside this scope.
func redisIncludeAllowed(line string) bool {
	f := strings.Fields(line)
	if len(f) == 0 || !strings.EqualFold(f[0], "include") {
		return true
	}
	if len(f) != 2 {
		return false
	}
	name := strings.Trim(f[1], "\"'")
	if !path.IsAbs(name) || path.Clean(name) != name || !strings.HasSuffix(name, ".conf") {
		return false
	}
	return strings.HasPrefix(name, "/etc/redis/") || strings.HasPrefix(name, "/etc/redis.conf.d/") || name == "/etc/redis.conf"
}

// ParseRedisDirectives summarizes a sequence of already-resolved directives.
func ParseRedisDirectives(lines []string) (map[string][]string, bool) {
	var r redisParser
	for _, line := range lines {
		r.add(line)
	}
	cfg := r.config("")
	out := map[string][]string{}
	for k, v := range cfg.Values {
		if k != "requirepass" {
			out[k] = strings.Fields(v)
		}
	}
	return out, cfg.Values["requirepass"] == domain.PresenceConfigured
}
