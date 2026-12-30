//go:build linux

package services

import (
	"errors"
	"os"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/jasonachkar/lasa/internal/domain"
)

// collectGranularSystemdAndPersistenceExtensions emits:
// 1. Granular, independent per-category systemd hardening metrics (never collapsed into a single synthetic score)
// 2. Non-systemd init adapters (OpenRC, SysV, runit, s6, BusyBox)
// 3. Extended persistence surfaces (user linger, anacron, atjobs, XDG autostart, NM dispatcher, DHCP hooks, modules-load.d)
func (c Collector) collectGranularSystemdAndPersistenceExtensions(
	b *domain.Batch,
	units map[string]*unitSpec,
	enabled map[string]bool,
	systemdPresent bool,
	at time.Time,
) {
	fact := func(key, val, src string, st domain.State) {
		b.Observations = append(b.Observations, domain.Fact(c.HostID, key, val, src, "services", st, at))
	}

	// 1. Independent per-category systemd hardening counts across enabled/custom units
	if systemdPresent {
		evaluated := 0
		runsAsRoot := 0
		missingNNP := 0
		missingProtectSys := 0
		missingPrivTmp := 0
		missingPrivDev := 0
		missingProtectKernel := 0
		missingSyscallFilter := 0
		missingRestrictSUID := 0
		missingCapBound := 0

		for name, u := range units {
			if !enabled[name] && !strings.HasPrefix(u.Source, "/etc/") {
				continue
			}
			evaluated++
			if !u.DynamicUser && (u.User == "" || u.User == "root" || u.User == "0") {
				runsAsRoot++
			}
			if !u.NoNewPrivileges {
				missingNNP++
			}
			if u.ProtectSystem == "" || u.ProtectSystem == "no" || u.ProtectSystem == "false" {
				missingProtectSys++
			}
			if !u.PrivateTmp {
				missingPrivTmp++
			}
			if !u.PrivateDevices {
				missingPrivDev++
			}
			if !u.ProtectKernelTun && !u.ProtectKernelMod {
				missingProtectKernel++
			}
			if u.SystemCallFilter == "" {
				missingSyscallFilter++
			}
			if !u.RestrictSUIDSGID {
				missingRestrictSUID++
			}
			if u.CapabilityBounding == "" {
				missingCapBound++
			}
		}
		fact("svc.evaluated_units_count", strconv.Itoa(evaluated), "/etc/systemd/system", domain.Observed)
		fact("svc.root_services_count", strconv.Itoa(runsAsRoot), "/etc/systemd/system", domain.Observed)
		fact("svc.missing_no_new_privs_count", strconv.Itoa(missingNNP), "/etc/systemd/system", domain.Observed)
		fact("svc.missing_protect_system_count", strconv.Itoa(missingProtectSys), "/etc/systemd/system", domain.Observed)
		fact("svc.missing_private_tmp_count", strconv.Itoa(missingPrivTmp), "/etc/systemd/system", domain.Observed)
		fact("svc.missing_private_devices_count", strconv.Itoa(missingPrivDev), "/etc/systemd/system", domain.Observed)
		fact("svc.missing_protect_kernel_count", strconv.Itoa(missingProtectKernel), "/etc/systemd/system", domain.Observed)
		fact("svc.missing_syscall_filter_count", strconv.Itoa(missingSyscallFilter), "/etc/systemd/system", domain.Observed)
		fact("svc.missing_restrict_suid_sgid_count", strconv.Itoa(missingRestrictSUID), "/etc/systemd/system", domain.Observed)
		fact("svc.unbounded_cap_bounding_count", strconv.Itoa(missingCapBound), "/etc/systemd/system", domain.Observed)
	}

	// 2. Non-systemd init adapters: OpenRC, SysV, runit, s6, BusyBox
	initAdapters := []struct {
		name string
		dir  string
	}{
		{"openrc", "etc/runlevels"},
		{"sysv", "etc/rc3.d"},
		{"runit", "etc/service"},
		{"s6", "etc/s6"},
	}
	detectedInits := []string{}
	writableInitScripts := []string{}
	for _, ia := range initAdapters {
		if names, _, err := c.Root.Names(ia.dir, 64); err == nil && len(names) > 0 {
			detectedInits = append(detectedInits, ia.name)
		}
	}
	if _, err := c.Root.Read("etc/inittab"); err == nil {
		detectedInits = append(detectedInits, "busybox-inittab")
	}
	initDenied := false
	if names, _, err := c.Root.Names("etc/init.d", 128); err == nil {
		sort.Strings(names)
		for _, n := range names {
			if fi, serr := c.stat("etc/init.d/" + n); serr == nil && fi.Mode()&os.ModeSymlink == 0 {
				if fi.Mode().Perm()&0o022 != 0 {
					writableInitScripts = append(writableInitScripts, "/etc/init.d/"+n)
				}
			}
		}
	} else if errors.Is(err, os.ErrPermission) {
		initDenied = true
	}
	if len(detectedInits) > 0 {
		sort.Strings(detectedInits)
		fact("svc.non_systemd_inits", strings.Join(detectedInits, ","), "/etc", domain.Observed)
	}
	if len(writableInitScripts) == 0 && initDenied {
		o := domain.Fact(c.HostID, "svc.writable_init_scripts", "", "/etc/init.d", "services", domain.Unknown, at)
		o.ErrorCode = "PERMISSION_DENIED"
		b.Observations = append(b.Observations, o)
	} else {
		fact("svc.writable_init_scripts", strconv.Itoa(len(writableInitScripts)), "/etc/init.d", domain.Observed)
	}

	// 3. Extended persistence surfaces
	lingerUsers := 0
	if names, _, err := c.Root.Names("var/lib/systemd/linger", 128); err == nil {
		lingerUsers = len(names)
	}
	fact("persist.systemd_linger_users", strconv.Itoa(lingerUsers), "/var/lib/systemd/linger", domain.Observed)

	persistDirs := []struct {
		key string
		dir string
	}{
		{"persist.xdg_autostart_count", "etc/xdg/autostart"},
		{"persist.nm_dispatcher_count", "etc/NetworkManager/dispatcher.d"},
		{"persist.dhcp_hooks_count", "etc/dhcp/dhclient-enter-hooks.d"},
		{"persist.modules_load_count", "etc/modules-load.d"},
	}
	writablePersist := []string{}
	persistDenied := 0
	for _, pd := range persistDirs {
		names, _, err := c.Root.Names(pd.dir, 128)
		if err != nil {
			if errors.Is(err, os.ErrPermission) {
				persistDenied++
			}
			continue
		}
		fact(pd.key, strconv.Itoa(len(names)), "/"+pd.dir, domain.Observed)
		for _, n := range names {
			if fi, serr := c.stat(pd.dir + "/" + n); serr == nil && fi.Mode()&os.ModeSymlink == 0 && fi.Mode().Perm()&0o022 != 0 {
				writablePersist = append(writablePersist, "/"+pd.dir+"/"+n)
			}
		}
	}
	if fi, err := c.stat("etc/anacrontab"); err == nil && fi.Mode()&os.ModeSymlink == 0 && fi.Mode().Perm()&0o022 != 0 {
		writablePersist = append(writablePersist, "/etc/anacrontab")
	}
	sort.Strings(writablePersist)
	if len(writablePersist) == 0 && persistDenied > 0 {
		o := domain.Fact(c.HostID, "persist.writable_extended_hooks", "", "/etc", "services", domain.Unknown, at)
		o.ErrorCode = "PERMISSION_DENIED"
		b.Observations = append(b.Observations, o)
	} else {
		fact("persist.writable_extended_hooks", strconv.Itoa(len(writablePersist)), "/etc", domain.Observed)
	}
	if len(writablePersist) > 0 {
		fact("persist.writable_extended_hooks_detail", strings.Join(capList(writablePersist, 10), ","), "/etc", domain.Observed)
	}
}
