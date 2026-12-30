//go:build linux

// Package services audits systemd service hardening, drop-in overrides,
// OpenRC init scripts, and scheduled/startup persistence surfaces (cron,
// timers, ld.so.preload, udev, profile.d, rc.local) in read-only mode.
package services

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

type StatFunc func(rel string) (os.FileInfo, error)

type Collector struct {
	Root     linux.Reader
	RootPath string
	Stat     StatFunc
	HostID   string
}

func (c Collector) Descriptor() collector.Descriptor {
	return collector.Descriptor{
		ID:       "services",
		Version:  "1",
		Features: []string{"systemd-units", "drop-ins", "cron", "timers", "persistence"},
	}
}

func (c Collector) stat(rel string) (os.FileInfo, error) {
	if c.Stat != nil {
		return c.Stat(rel)
	}
	root := c.RootPath
	if root == "" {
		root = "/"
	}
	return os.Lstat(filepath.Join(root, filepath.FromSlash(rel)))
}

type unitSpec struct {
	Name               string
	Source             string
	User               string
	DynamicUser        bool
	NoNewPrivileges    bool
	ProtectSystem      string
	ProtectHome        string
	PrivateTmp         bool
	PrivateDevices     bool
	ProtectKernelTun   bool
	ProtectKernelMod   bool
	RestrictSUIDSGID   bool
	SystemCallFilter   string
	CapabilityBounding string
	ExecStarts         []string
	EnvironmentFiles   []string
}

func (c Collector) Collect(ctx context.Context) (b domain.Batch) {
	b = collector.Begin("services", "read-only systemd service hardening and persistence surface assessment")
	defer collector.Finish(&b)
	if ctx.Err() != nil {
		b.Coverage.Inconclusive++
		return b
	}

	at := time.Now().UTC()
	fact := func(key, value, source string, state domain.State) {
		b.Observations = append(b.Observations, domain.Fact(c.HostID, key, value, source, "services", state, at))
	}

	// 1. Collect systemd service units with precedence: /etc > /run > /usr/lib > /lib
	unitDirs := []string{
		"etc/systemd/system",
		"run/systemd/system",
		"usr/lib/systemd/system",
		"lib/systemd/system",
	}
	units := map[string]*unitSpec{}
	timerCount := 0
	systemdPresent := false

	for i := len(unitDirs) - 1; i >= 0; i-- {
		dir := unitDirs[i]
		b.Coverage.Attempted++
		names, _, err := c.Root.Names(dir, 512)
		if err != nil {
			b.Coverage.Successful++
			continue
		}
		b.Coverage.Successful++
		systemdPresent = true
		sort.Strings(names)
		for _, n := range names {
			if strings.HasSuffix(n, ".timer") {
				timerCount++
				continue
			}
			if !strings.HasSuffix(n, ".service") || strings.Contains(n, "@") {
				continue
			}
			raw, rerr := c.Root.Read(dir + "/" + n)
			if rerr != nil {
				continue
			}
			u := &unitSpec{Name: n, Source: "/" + dir + "/" + n}
			parseUnitINI(string(raw), u)
			units[n] = u
		}
	}

	// Merge .d/*.conf drop-in overrides
	for name, u := range units {
		for i := len(unitDirs) - 1; i >= 0; i-- {
			dropDir := unitDirs[i] + "/" + name + ".d"
			drops, _, err := c.Root.Names(dropDir, 32)
			if err != nil {
				continue
			}
			sort.Strings(drops)
			for _, d := range drops {
				if !strings.HasSuffix(d, ".conf") {
					continue
				}
				if raw, rerr := c.Root.Read(dropDir + "/" + d); rerr == nil {
					parseUnitINI(string(raw), u)
				}
			}
		}
	}

	// Check which units are enabled via multi-user.target.wants / sysinit.target.wants
	enabled := map[string]bool{}
	for _, wants := range []string{"etc/systemd/system/multi-user.target.wants", "etc/systemd/system/default.target.wants"} {
		if names, _, err := c.Root.Names(wants, 256); err == nil {
			for _, n := range names {
				if strings.HasSuffix(n, ".service") {
					enabled[n] = true
				}
			}
		}
	}

	totalUnits := len(units)
	rootUnconfined := 0
	writableExecUnits := []string{}
	writableEnvFiles := []string{}
	writableUnitFiles := []string{}

	unitNames := make([]string, 0, len(units))
	for k := range units {
		unitNames = append(unitNames, k)
	}
	sort.Strings(unitNames)

	for _, name := range unitNames {
		u := units[name]
		// Check unit file permissions
		if rel := strings.TrimPrefix(u.Source, "/"); rel != "" {
			if fi, err := c.stat(rel); err == nil && fi.Mode()&os.ModeSymlink == 0 {
				if fi.Mode().Perm()&0o022 != 0 {
					writableUnitFiles = append(writableUnitFiles, u.Source)
				}
			}
		}
		// Check ExecStart binary permissions
		for _, exe := range u.ExecStarts {
			rel := strings.TrimPrefix(exe, "/")
			if rel == "" {
				continue
			}
			if fi, err := c.stat(rel); err == nil && fi.Mode()&os.ModeSymlink == 0 {
				if fi.Mode().Perm()&0o022 != 0 {
					writableExecUnits = append(writableExecUnits, u.Name+":"+exe)
				}
			}
		}
		// Check EnvironmentFile permissions (metadata only; never read secrets!)
		for _, ef := range u.EnvironmentFiles {
			rel := strings.TrimPrefix(ef, "/")
			if rel == "" {
				continue
			}
			if fi, err := c.stat(rel); err == nil && fi.Mode()&os.ModeSymlink == 0 {
				if fi.Mode().Perm()&0o004 != 0 || fi.Mode().Perm()&0o022 != 0 {
					writableEnvFiles = append(writableEnvFiles, u.Name+":"+ef)
				}
			}
		}

		// Only evaluate sandboxing on enabled or custom /etc services (skip OS-internal oneshot plumbing)
		if !enabled[name] && !strings.HasPrefix(u.Source, "/etc/") {
			continue
		}
		runsRoot := !u.DynamicUser && (u.User == "" || u.User == "root" || u.User == "0")
		sandboxes := 0
		if u.NoNewPrivileges {
			sandboxes++
		}
		if u.ProtectSystem != "" && u.ProtectSystem != "no" && u.ProtectSystem != "false" {
			sandboxes++
		}
		if u.ProtectHome != "" && u.ProtectHome != "no" && u.ProtectHome != "false" {
			sandboxes++
		}
		if u.PrivateTmp {
			sandboxes++
		}
		if u.ProtectKernelTun || u.ProtectKernelMod {
			sandboxes++
		}
		if u.RestrictSUIDSGID || u.SystemCallFilter != "" || u.CapabilityBounding != "" {
			sandboxes++
		}
		if runsRoot && sandboxes == 0 {
			rootUnconfined++
		}
	}

	if systemdPresent {
		fact("svc.systemd_present", "1", "/etc/systemd/system", domain.Observed)
		fact("svc.unit_count", strconv.Itoa(totalUnits), "/etc/systemd/system", domain.Observed)
		fact("svc.timer_count", strconv.Itoa(timerCount), "/etc/systemd/system", domain.Observed)
		fact("svc.root_unhardened_count", strconv.Itoa(rootUnconfined), "/etc/systemd/system", domain.Observed)
		fact("svc.writable_exec_count", strconv.Itoa(len(writableExecUnits)), "/etc/systemd/system", domain.Observed)
		if len(writableExecUnits) > 0 {
			fact("svc.writable_exec_units", strings.Join(capList(writableExecUnits, 8), ","), "/etc/systemd/system", domain.Observed)
		}
		fact("svc.writable_unit_files", strconv.Itoa(len(writableUnitFiles)), "/etc/systemd/system", domain.Observed)
		fact("svc.permissive_env_files", strconv.Itoa(len(writableEnvFiles)), "/etc/systemd/system", domain.Observed)
	} else {
		fact("svc.systemd_present", "0", "/etc/systemd/system", domain.Observed)
	}

	c.collectGranularSystemdAndPersistenceExtensions(&b, units, enabled, systemdPresent, at)

	// 2. Cron & scheduled task permissions and restrictions
	c.auditCron(fact, &b)

	// 3. Persistence surfaces: /etc/ld.so.preload, /etc/rc.local, /etc/udev/rules.d, /etc/profile.d
	c.auditPersistence(fact, &b)

	return b
}

func (c Collector) auditCron(fact func(string, string, string, domain.State), b *domain.Batch) {
	cronTargets := []string{
		"etc/crontab",
		"etc/cron.hourly",
		"etc/cron.daily",
		"etc/cron.weekly",
		"etc/cron.monthly",
		"etc/cron.d",
	}
	cronPresent := false
	cronBadPerms := []string{}
	for _, rel := range cronTargets {
		b.Coverage.Attempted++
		fi, err := c.stat(rel)
		if err != nil {
			b.Coverage.Successful++
			continue
		}
		b.Coverage.Successful++
		cronPresent = true
		if fi.Mode()&os.ModeSymlink == 0 {
			mode := fi.Mode().Perm()
			uid := fileUID(fi)
			if uid != 0 || mode&0o077 != 0 {
				cronBadPerms = append(cronBadPerms, "/"+rel)
			}
		}
	}

	if cronPresent {
		fact("cron.present", "1", "/etc/crontab", domain.Observed)
		fact("cron.unsafe_perms_count", strconv.Itoa(len(cronBadPerms)), "/etc/crontab", domain.Observed)
		if len(cronBadPerms) > 0 {
			fact("cron.unsafe_paths", strings.Join(cronBadPerms, ","), "/etc/crontab", domain.Observed)
		}
		_, allowErr := c.stat("etc/cron.allow")
		_, denyErr := c.stat("etc/cron.deny")
		fact("cron.allow_present", bool01(allowErr == nil), "/etc/cron.allow", domain.Observed)
		fact("cron.deny_absent", bool01(denyErr != nil), "/etc/cron.deny", domain.Observed)
	} else {
		fact("cron.present", "0", "/etc/crontab", domain.Observed)
	}
}

func (c Collector) auditPersistence(fact func(string, string, string, domain.State), b *domain.Batch) {
	// /etc/ld.so.preload
	b.Coverage.Attempted++
	if raw, err := c.Root.Read("etc/ld.so.preload"); err == nil {
		b.Coverage.Successful++
		entries := nonEmptyLines(string(raw))
		fact("persist.ld_so_preload_present", bool01(len(entries) > 0), "/etc/ld.so.preload", domain.Observed)
		if len(entries) > 0 {
			fact("persist.ld_so_preload_entries", strings.Join(capList(entries, 8), ","), "/etc/ld.so.preload", domain.Observed)
		}
	} else if errors.Is(err, os.ErrNotExist) {
		b.Coverage.Successful++
		fact("persist.ld_so_preload_present", "0", "/etc/ld.so.preload", domain.Observed)
	} else {
		b.Coverage.Inconclusive++
		obs := domain.Fact(c.HostID, "persist.ld_so_preload_present", "", "/etc/ld.so.preload", "services", domain.Unknown, time.Now().UTC())
		obs.ErrorCode = "PERMISSION_DENIED"
		b.Observations = append(b.Observations, obs)
	}

	// Writable files in /etc/profile.d, /etc/udev/rules.d, /etc/ld.so.conf.d
	writableHooks := []string{}
	for _, dir := range []string{"etc/profile.d", "etc/udev/rules.d", "etc/ld.so.conf.d"} {
		names, _, err := c.Root.Names(dir, 128)
		if err != nil {
			continue
		}
		for _, n := range names {
			if fi, serr := c.stat(dir + "/" + n); serr == nil && fi.Mode()&os.ModeSymlink == 0 {
				if fi.Mode().Perm()&0o022 != 0 || fileUID(fi) != 0 {
					writableHooks = append(writableHooks, "/"+dir+"/"+n)
				}
			}
		}
	}
	if fi, err := c.stat("etc/rc.local"); err == nil && fi.Mode()&os.ModeSymlink == 0 {
		if fi.Mode().Perm()&0o022 != 0 || fileUID(fi) != 0 {
			writableHooks = append(writableHooks, "/etc/rc.local")
		}
	}
	fact("persist.writable_hooks_count", strconv.Itoa(len(writableHooks)), "/etc/profile.d", domain.Observed)
	if len(writableHooks) > 0 {
		fact("persist.writable_hooks", strings.Join(capList(writableHooks, 8), ","), "/etc/profile.d", domain.Observed)
	}
}

func parseUnitINI(raw string, u *unitSpec) {
	section := ""
	for _, line := range strings.Split(raw, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, ";") {
			continue
		}
		if strings.HasPrefix(line, "[") && strings.HasSuffix(line, "]") {
			section = line[1 : len(line)-1]
			continue
		}
		if section != "Service" {
			continue
		}
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		k = strings.TrimSpace(k)
		v = strings.TrimSpace(v)
		switch k {
		case "User":
			u.User = v
		case "DynamicUser":
			u.DynamicUser = isTruthy(v)
		case "NoNewPrivileges":
			u.NoNewPrivileges = isTruthy(v)
		case "ProtectSystem":
			u.ProtectSystem = strings.ToLower(v)
		case "ProtectHome":
			u.ProtectHome = strings.ToLower(v)
		case "PrivateTmp":
			u.PrivateTmp = isTruthy(v)
		case "PrivateDevices":
			u.PrivateDevices = isTruthy(v)
		case "ProtectKernelTunables":
			u.ProtectKernelTun = isTruthy(v)
		case "ProtectKernelModules":
			u.ProtectKernelMod = isTruthy(v)
		case "RestrictSUIDSGID":
			u.RestrictSUIDSGID = isTruthy(v)
		case "SystemCallFilter":
			u.SystemCallFilter = v
		case "CapabilityBoundingSet":
			u.CapabilityBounding = v
		case "ExecStart":
			if v == "" {
				u.ExecStarts = nil
				continue
			}
			bin := firstSystemdToken(v, "-+@!:")
			if strings.HasPrefix(bin, "/") {
				u.ExecStarts = append(u.ExecStarts, bin)
			}
		case "EnvironmentFile":
			if v == "" {
				u.EnvironmentFiles = nil
				continue
			}
			ef := firstSystemdToken(v, "-")
			if strings.HasPrefix(ef, "/") {
				u.EnvironmentFiles = append(u.EnvironmentFiles, ef)
			}
		}
	}
}

func firstSystemdToken(raw, prefixes string) string {
	s := strings.TrimLeft(strings.TrimSpace(raw), prefixes)
	if len(s) >= 2 && (s[0] == '"' || s[0] == '\'') {
		quote := s[0]
		if end := strings.IndexByte(s[1:], quote); end >= 0 {
			return s[1 : 1+end]
		}
		return s[1:]
	}
	fields := strings.Fields(s)
	if len(fields) == 0 {
		return ""
	}
	return fields[0]
}

func isTruthy(v string) bool {
	switch strings.ToLower(strings.TrimSpace(v)) {
	case "1", "yes", "true", "on":
		return true
	default:
		return false
	}
}

func fileUID(fi os.FileInfo) uint32 {
	if st, ok := fi.Sys().(*syscall.Stat_t); ok {
		return st.Uid
	}
	return 0
}

func nonEmptyLines(raw string) []string {
	var out []string
	for _, line := range strings.Split(raw, "\n") {
		line = strings.TrimSpace(line)
		if line != "" && !strings.HasPrefix(line, "#") {
			out = append(out, line)
		}
	}
	return out
}

func capList(in []string, max int) []string {
	if len(in) <= max {
		return in
	}
	return in[:max]
}

func bool01(v bool) string {
	if v {
		return "1"
	}
	return "0"
}
