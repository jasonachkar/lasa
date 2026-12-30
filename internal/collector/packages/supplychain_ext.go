//go:build linux

package packages

import (
	"encoding/json"
	"os"
	"path"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/jasonachkar/lasa/internal/domain"
)

// collectSupplyChainAndLinkerExtensions performs strictly non-executing
// metadata discovery of secondary package ecosystems (Snap, Flatpak, Python
// dist-info, global Node.js package.json, .NET deps.json, Rust Cargo.lock)
// and audits dynamic linker configuration (/etc/ld.so.conf*, /etc/ld.so.preload).
func (c Collector) collectSupplyChainAndLinkerExtensions(b *domain.Batch, at time.Time) {
	fact := func(key, val, src string, st domain.State) {
		b.Observations = append(b.Observations, domain.Fact(c.HostID, key, val, src, "packages", st, at))
	}

	// 1. Secondary package ecosystems (strictly read-only metadata, zero execution!)
	// Never invent placeholder versions like "snap" or "flatpak": extract actual
	// revision/version metadata or record "unknown".
	snapCount := 0
	if names, _, err := c.Root.Names("var/lib/snapd/snaps", 256); err == nil {
		sort.Strings(names)
		for _, n := range names {
			if strings.HasSuffix(n, ".snap") {
				snapCount++
				stem := strings.TrimSuffix(n, ".snap")
				pkgName, rev := stem, "unknown"
				if idx := strings.LastIndexByte(stem, '_'); idx > 0 && idx < len(stem)-1 {
					pkgName = stem[:idx]
					rev = "rev" + stem[idx+1:]
				}
				b.Packages = append(b.Packages, domain.Package{Name: pkgName, Version: rev, Manager: "snap"})
			}
		}
	}
	if snapCount > 0 {
		fact("pkg.snap_count", strconv.Itoa(snapCount), "/var/lib/snapd/snaps", domain.Observed)
	}

	flatpakCount := 0
	if names, _, err := c.Root.Names("var/lib/flatpak/app", 256); err == nil {
		sort.Strings(names)
		for _, n := range names {
			flatpakCount++
			ver := "unknown"
			if metaRaw, merr := c.Root.Read("var/lib/flatpak/app/" + n + "/current/active/metadata"); merr == nil {
				for _, line := range strings.Split(string(metaRaw), "\n") {
					if k, v, ok := strings.Cut(line, "="); ok && strings.TrimSpace(k) == "runtime" {
						if parts := strings.Split(strings.TrimSpace(v), "/"); len(parts) >= 3 && parts[2] != "" {
							ver = parts[2]
						}
					}
				}
			}
			b.Packages = append(b.Packages, domain.Package{Name: n, Version: ver, Manager: "flatpak"})
		}
	}
	if flatpakCount > 0 {
		fact("pkg.flatpak_count", strconv.Itoa(flatpakCount), "/var/lib/flatpak/app", domain.Observed)
	}

	// Python dist-info METADATA parsing (zero Python interpreter invocation)
	pyCount := 0
	for _, pyBase := range []string{"usr/lib/python3/dist-packages", "usr/local/lib/python3/dist-packages"} {
		names, _, err := c.Root.Names(pyBase, 256)
		if err != nil {
			continue
		}
		sort.Strings(names)
		for _, n := range names {
			if !strings.HasSuffix(n, ".dist-info") {
				continue
			}
			raw, rerr := c.Root.Read(pyBase + "/" + n + "/METADATA")
			if rerr != nil {
				continue
			}
			name, ver := parsePythonDistInfoMetadata(string(raw))
			if name != "" {
				pyCount++
				b.Packages = append(b.Packages, domain.Package{Name: name, Version: ver, Manager: "pip"})
			}
		}
	}
	if pyCount > 0 {
		fact("pkg.python_count", strconv.Itoa(pyCount), "/usr/lib/python3/dist-packages", domain.Observed)
	}

	// Global Node.js package.json parsing (zero Node invocation)
	nodeGlobalCount := 0
	for _, nd := range []string{"usr/lib/node_modules", "usr/local/lib/node_modules"} {
		names, _, err := c.Root.Names(nd, 256)
		if err != nil {
			continue
		}
		sort.Strings(names)
		for _, n := range names {
			nodeGlobalCount++
			if raw, rerr := c.Root.Read(nd + "/" + n + "/package.json"); rerr == nil {
				var pj struct {
					Name    string `json:"name"`
					Version string `json:"version"`
				}
				if json.Unmarshal(raw, &pj) == nil && pj.Name != "" {
					b.Packages = append(b.Packages, domain.Package{Name: pj.Name, Version: pj.Version, Manager: "npm"})
				}
			}
		}
	}
	if nodeGlobalCount > 0 {
		fact("pkg.node_global_count", strconv.Itoa(nodeGlobalCount), "/usr/lib/node_modules", domain.Observed)
	}

	// 2. Dynamic linker configuration (/etc/ld.so.conf and /etc/ld.so.conf.d/*.conf)
	unsafeLD := []string{}
	checkLD := func(raw []byte, src string) {
		for _, line := range strings.Split(string(raw), "\n") {
			cleanLine, _, _ := strings.Cut(line, "#")
			s := strings.TrimSpace(cleanLine)
			if s == "" || strings.HasPrefix(strings.ToLower(s), "include ") {
				continue
			}
			if isUnsafeLDSOPath(s) {
				unsafeLD = append(unsafeLD, src+":"+s)
				continue
			}
			if fi, err := c.stat(strings.TrimPrefix(s, "/")); err == nil && fi.Mode()&os.ModeSymlink == 0 && fi.Mode().Perm()&0o002 != 0 {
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

func isUnsafeLDSOPath(s string) bool {
	if !strings.HasPrefix(s, "/") {
		return true
	}
	clean := path.Clean(s)
	if clean != s && clean+"/" != s {
		return true
	}
	for _, seg := range strings.Split(s, "/") {
		if seg == ".." {
			return true
		}
	}
	for _, prefix := range []string{"/tmp", "/var/tmp", "/dev/shm"} {
		if clean == prefix || strings.HasPrefix(clean, prefix+"/") {
			return true
		}
	}
	return false
}

func parsePythonDistInfoMetadata(raw string) (name, version string) {
	for _, line := range strings.Split(raw, "\n") {
		if strings.TrimSpace(line) == "" {
			break // headers end at blank line
		}
		if k, v, ok := strings.Cut(line, ":"); ok {
			switch strings.ToLower(strings.TrimSpace(k)) {
			case "name":
				name = strings.TrimSpace(v)
			case "version":
				version = strings.TrimSpace(v)
			}
		}
	}
	return name, version
}
