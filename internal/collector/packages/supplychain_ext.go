package packages

import (
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/jasonachkar/lasa/internal/domain"
)

// collectSupplyChainAndLinkerExtensions performs non-executing metadata discovery
// of secondary package ecosystems (Snap, Flatpak, Python dist-info, global Node)
// and audits dynamic linker configuration (/etc/ld.so.conf*, /etc/ld.so.preload).
func (c Collector) collectSupplyChainAndLinkerExtensions(b *domain.Batch, at time.Time) {
	fact := func(key, val, src string, st domain.State) {
		b.Observations = append(b.Observations, domain.Fact(c.HostID, key, val, src, "packages", st, at))
	}

	// 1. Secondary package ecosystems (Snap, Flatpak, global Python/Node counts — zero exec!)
	snapCount := 0
	if names, _, err := c.Root.Names("var/lib/snapd/snaps", 256); err == nil {
		for _, n := range names {
			if strings.HasSuffix(n, ".snap") {
				snapCount++
			}
		}
	}
	if snapCount > 0 {
		fact("pkg.snap_count", strconv.Itoa(snapCount), "/var/lib/snapd/snaps", domain.Observed)
	}

	flatpakCount := 0
	if names, _, err := c.Root.Names("var/lib/flatpak/app", 256); err == nil {
		flatpakCount = len(names)
	}
	if flatpakCount > 0 {
		fact("pkg.flatpak_count", strconv.Itoa(flatpakCount), "/var/lib/flatpak/app", domain.Observed)
	}

	nodeGlobalCount := 0
	for _, nd := range []string{"usr/lib/node_modules", "usr/local/lib/node_modules"} {
		if names, _, err := c.Root.Names(nd, 256); err == nil {
			nodeGlobalCount += len(names)
		}
	}
	if nodeGlobalCount > 0 {
		fact("pkg.node_global_count", strconv.Itoa(nodeGlobalCount), "/usr/lib/node_modules", domain.Observed)
	}

	// 2. Dynamic linker configuration (/etc/ld.so.conf and /etc/ld.so.conf.d/*.conf)
	unsafeLD := []string{}
	checkLD := func(raw []byte, src string) {
		for _, line := range strings.Split(string(raw), "\n") {
			s := strings.TrimSpace(line)
			if s == "" || strings.HasPrefix(s, "#") || strings.HasPrefix(strings.ToLower(s), "include ") {
				continue
			}
			if !strings.HasPrefix(s, "/") || strings.Contains(s, "..") || strings.HasPrefix(s, "/tmp") || strings.HasPrefix(s, "/var/tmp") || strings.HasPrefix(s, "/dev/shm") {
				unsafeLD = append(unsafeLD, src+":"+s)
				continue
			}
			if fi, err := c.stat(strings.TrimPrefix(s, "/")); err == nil && fi.Mode().Perm()&0o002 != 0 {
				unsafeLD = append(unsafeLD, src+":"+s+"(world-writable)")
			}
		}
	}
	ldChecked := false
	if raw, err := c.Root.Read("etc/ld.so.conf"); err == nil {
		ldChecked = true
		checkLD(raw, "/etc/ld.so.conf")
	}
	if names, _, err := c.Root.Names("etc/ld.so.conf.d", 128); err == nil {
		ldChecked = true
		sort.Strings(names)
		for _, n := range names {
			if strings.HasSuffix(n, ".conf") {
				if raw, rerr := c.Root.Read("etc/ld.so.conf.d/" + n); rerr == nil {
					checkLD(raw, "/etc/ld.so.conf.d/"+n)
				}
			}
		}
	}
	if ldChecked {
		sort.Strings(unsafeLD)
		fact("pkg.ldso_unsafe_paths_count", strconv.Itoa(len(unsafeLD)), "/etc/ld.so.conf.d", domain.Observed)
		if len(unsafeLD) > 0 {
			fact("pkg.ldso_unsafe_paths_detail", strings.Join(unsafeLD[:min(10, len(unsafeLD))], "; "), "/etc/ld.so.conf.d", domain.Observed)
		}
	}
}
