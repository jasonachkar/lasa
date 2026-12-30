//go:build linux

// Package mac audits Mandatory Access Control (AppArmor and SELinux) state
// and checks whether network-listening processes are running unconfined.
package mac

import (
	"context"
	"errors"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/jasonachkar/lasa/internal/collector"
	"github.com/jasonachkar/lasa/internal/domain"
	linux "github.com/jasonachkar/lasa/internal/platform/linux"
)

type Collector struct {
	Root      linux.Reader
	Processes []domain.Process
	Sockets   []domain.Socket
	HostID    string
}

func (c Collector) Descriptor() collector.Descriptor {
	return collector.Descriptor{
		ID:                 "mac",
		Version:            "1",
		Features:           []string{"apparmor", "selinux", "lsm", "process-confinement"},
		OptionalPrivileges: []string{"root / CAP_DAC_READ_SEARCH for AppArmor profile list"},
	}
}

func (c Collector) Collect(ctx context.Context) (b domain.Batch) {
	b = collector.Begin("mac", "read-only AppArmor, SELinux, and listener confinement assessment")
	defer collector.Finish(&b)
	if ctx.Err() != nil {
		b.Coverage.Inconclusive++
		return b
	}

	at := time.Now().UTC()
	fact := func(key, value, source string, state domain.State) {
		b.Observations = append(b.Observations, domain.Fact(c.HostID, key, value, source, "mac", state, at))
	}

	lsmList := ""
	b.Coverage.Attempted++
	if raw, err := c.Root.Read("sys/kernel/security/lsm"); err == nil {
		b.Coverage.Successful++
		lsmList = strings.TrimSpace(string(raw))
		fact("mac.lsm", lsmList, "/sys/kernel/security/lsm", domain.Observed)
	} else if errors.Is(err, os.ErrNotExist) {
		b.Coverage.Successful++
	} else {
		b.Coverage.Inconclusive++
	}

	// 1. AppArmor
	aaActive := false
	aaEnforce := 0
	aaComplain := 0
	var aaProfilesErr error
	b.Coverage.Attempted++
	if raw, err := c.Root.Read("sys/module/apparmor/parameters/enabled"); err == nil {
		b.Coverage.Successful++
		en := strings.TrimSpace(string(raw))
		aaActive = en == "Y" || en == "1" || strings.EqualFold(en, "yes")
		fact("mac.apparmor_enabled", bool01(aaActive), "/sys/module/apparmor/parameters/enabled", domain.Observed)
		if aaActive {
			if profs, perr := c.Root.Read("sys/kernel/security/apparmor/profiles"); perr == nil {
				for _, line := range strings.Split(string(profs), "\n") {
					line = strings.TrimSpace(line)
					if line == "" {
						continue
					}
					if strings.HasSuffix(line, "(enforce)") {
						aaEnforce++
					} else if strings.HasSuffix(line, "(complain)") {
						aaComplain++
					}
				}
				fact("mac.apparmor_profiles_enforce", strconv.Itoa(aaEnforce), "/sys/kernel/security/apparmor/profiles", domain.Observed)
				fact("mac.apparmor_profiles_complain", strconv.Itoa(aaComplain), "/sys/kernel/security/apparmor/profiles", domain.Observed)
			} else {
				aaProfilesErr = perr
				obs := domain.Fact(c.HostID, "mac.apparmor_profiles_enforce", "unknown", "/sys/kernel/security/apparmor/profiles", "mac", domain.Unknown, at)
				if errors.Is(perr, os.ErrPermission) {
					obs.ErrorCode = "PERMISSION_DENIED"
				}
				b.Observations = append(b.Observations, obs)
			}
		}
	} else if errors.Is(err, os.ErrNotExist) {
		b.Coverage.Successful++
		fact("mac.apparmor_enabled", "0", "/sys/module/apparmor/parameters/enabled", domain.Observed)
	} else {
		b.Coverage.Inconclusive++
		obs := domain.Fact(c.HostID, "mac.apparmor_enabled", "", "/sys/module/apparmor/parameters/enabled", "mac", domain.Unknown, at)
		if errors.Is(err, os.ErrPermission) {
			obs.ErrorCode = "PERMISSION_DENIED"
		}
		b.Observations = append(b.Observations, obs)
	}

	// 2. SELinux
	seEnforcing := false
	seMode := "disabled"
	b.Coverage.Attempted++
	if raw, err := c.Root.Read("sys/fs/selinux/enforce"); err == nil {
		b.Coverage.Successful++
		if strings.TrimSpace(string(raw)) == "1" {
			seEnforcing = true
			seMode = "enforcing"
		} else {
			seMode = "permissive"
		}
		fact("mac.selinux_mode", seMode, "/sys/fs/selinux/enforce", domain.Observed)
	} else if errors.Is(err, os.ErrNotExist) {
		b.Coverage.Successful++
		fact("mac.selinux_mode", "disabled", "/sys/fs/selinux/enforce", domain.Observed)
	} else {
		b.Coverage.Inconclusive++
		obs := domain.Fact(c.HostID, "mac.selinux_mode", "", "/sys/fs/selinux/enforce", "mac", domain.Unknown, at)
		if errors.Is(err, os.ErrPermission) {
			obs.ErrorCode = "PERMISSION_DENIED"
		}
		b.Observations = append(b.Observations, obs)
	}
	if raw, err := c.Root.Read("etc/selinux/config"); err == nil {
		selinuxCfg := ""
		for _, line := range strings.Split(string(raw), "\n") {
			line = strings.TrimSpace(line)
			if line == "" || strings.HasPrefix(line, "#") {
				continue
			}
			if idx := strings.IndexAny(line, "#"); idx > 0 && (line[idx-1] == ' ' || line[idx-1] == '\t') {
				line = strings.TrimSpace(line[:idx])
			}
			k, v, ok := strings.Cut(line, "=")
			if ok && strings.EqualFold(strings.TrimSpace(k), "SELINUX") {
				val := strings.TrimSpace(v)
				if val != "" {
					selinuxCfg = strings.ToLower(val)
				}
			}
		}
		if selinuxCfg != "" {
			fact("mac.selinux_config", selinuxCfg, "/etc/selinux/config", domain.Observed)
		}
	}

	macEnforcing := (aaActive && aaEnforce > 0) || seEnforcing
	if aaActive && aaEnforce == 0 && !seEnforcing {
		if aaProfilesErr != nil {
			obs := domain.Fact(c.HostID, "mac.enforcing", "unknown", "/sys/kernel/security", "mac", domain.Unknown, at)
			if errors.Is(aaProfilesErr, os.ErrPermission) {
				obs.ErrorCode = "PERMISSION_DENIED"
			}
			b.Observations = append(b.Observations, obs)
		} else {
			fact("mac.enforcing", "0", "/sys/kernel/security", domain.Observed)
		}
	} else {
		fact("mac.enforcing", bool01(macEnforcing), "/sys/kernel/security", domain.Observed)
	}

	// 3. Inspect MAC confinement of network-listening processes via /proc/<pid>/attr/current
	listeningOwners := map[string]bool{}
	for _, s := range c.Sockets {
		st := strings.ToLower(s.State)
		if (st == "listening" || st == "listen" || st == "bound") && !isLoopback(s.Address) {
			for _, owner := range s.Owners {
				listeningOwners[owner] = true
			}
		}
	}
	unconfinedListeners := []string{}
	checkedListeners := 0
	for _, p := range c.Processes {
		if !listeningOwners[p.ID] {
			continue
		}
		raw, err := c.Root.Read("proc/" + strconv.Itoa(p.PID) + "/attr/current")
		if err != nil {
			continue
		}
		checkedListeners++
		label := strings.TrimSpace(strings.TrimRight(string(raw), "\x00"))
		if isUnconfinedMACLabel(label) {
			unconfinedListeners = append(unconfinedListeners, p.Name)
		}
	}
	if checkedListeners > 0 {
		fact("mac.unconfined_listeners", strconv.Itoa(len(unconfinedListeners)), "/proc/*/attr/current", domain.Observed)
		if len(unconfinedListeners) > 0 {
			fact("mac.unconfined_listener_names", strings.Join(unconfinedListeners, ","), "/proc/*/attr/current", domain.Observed)
		}
	} else if len(listeningOwners) > 0 {
		fact("mac.unconfined_listeners", "unknown", "/proc/*/attr/current", domain.NotObserved)
	} else {
		fact("mac.unconfined_listeners", "0", "/proc/*/attr/current", domain.Observed)
	}

	c.collectExtendedLSMs(&b, lsmList, at)

	return b
}

func isLoopback(addr string) bool {
	return domain.IsLoopbackAddr(addr)
}

// isUnconfinedMACLabel reports whether a /proc/<pid>/attr/current label
// indicates an unconfined AppArmor profile or SELinux unconfined_t domain.
func isUnconfinedMACLabel(label string) bool {
	s := strings.TrimSpace(strings.TrimRight(label, "\x00"))
	if s == "" || s == "unconfined" || strings.HasSuffix(s, " (unconfined)") {
		return true
	}
	parts := strings.Split(s, ":")
	return len(parts) >= 3 && parts[2] == "unconfined_t"
}

func bool01(v bool) string {
	if v {
		return "1"
	}
	return "0"
}
