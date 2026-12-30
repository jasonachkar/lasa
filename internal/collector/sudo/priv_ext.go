//go:build linux

package sudo

import (
	"errors"
	"fmt"
	"io/fs"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/jasonachkar/lasa/internal/domain"
	linux "github.com/jasonachkar/lasa/internal/platform/linux"
)

// collectPrivilegeExtensions audits alternative privilege-elevation tools and
// authorization brokers without executing any commands or JavaScript:
//   - /etc/doas.conf (OpenDoas nopass / root rules & permissions)
//   - Polkit rule file permissions & static unconditional Result.YES detection
//   - D-Bus system bus overly broad <allow .../> policy directives
//   - Host container/virtualization admin groups (docker, podman, lxd, incus, libvirt, kvm, disk)
func (c Collector) collectPrivilegeExtensions(b *domain.Batch, statFn func(string) (uint32, uint32, uint32, error), at time.Time) {
	fact := func(key, val, src string, st domain.State) {
		b.Observations = append(b.Observations, domain.Fact(c.HostID, key, val, src, "sudo", st, at))
	}

	// 1. OpenDoas (/etc/doas.conf)
	if raw, err := c.Root.Read("etc/doas.conf"); err == nil {
		src := linux.Source(c.Root, "etc/doas.conf")
		fact("priv.doas_installed", "1", src, domain.Observed)
		unrestrictedRoot := 0
		for _, line := range strings.Split(string(raw), "\n") {
			if isUnrestrictedDoasPermit(line) {
				unrestrictedRoot++
			}
		}
		fact("priv.doas_nopass_unrestricted", strconv.Itoa(unrestrictedRoot), src, domain.Observed)
	}

	// 2. Polkit rules provenance & static unconditional Result.YES detection (NEVER execute JS!)
	polkitDirs := []string{"etc/polkit-1/rules.d", "usr/share/polkit-1/rules.d"}
	polkitWritable := []string{}
	polkitPermissive := []string{}
	polkitTotal := 0
	for _, dir := range polkitDirs {
		names, _, err := c.Root.Names(dir, 128)
		if err != nil {
			continue
		}
		sort.Strings(names)
		for _, n := range names {
			if !strings.HasSuffix(n, ".rules") {
				continue
			}
			polkitTotal++
			full := "/" + dir + "/" + n
			if mode, uid, _, serr := statFn(full); serr == nil {
				if uid != 0 || (mode&0o022) != 0 {
					polkitWritable = append(polkitWritable, fmt.Sprintf("%s(uid=%d,mode=%04o)", full, uid, mode&0o777))
				}
			}
			if raw, rerr := c.Root.Read(dir + "/" + n); rerr == nil {
				txt := string(raw)
				// Flag custom /etc/polkit-1 rules that unconditionally return polkit.Result.YES without subject/action guards
				if strings.HasPrefix(dir, "etc/") && strings.Contains(txt, "polkit.Result.YES") && !strings.Contains(txt, "isInGroup") && !strings.Contains(txt, "subject.user") {
					polkitPermissive = append(polkitPermissive, full)
				}
			}
		}
	}
	if polkitTotal > 0 {
		fact("priv.polkit_rules_count", strconv.Itoa(polkitTotal), "/etc/polkit-1/rules.d", domain.Observed)
		fact("priv.polkit_writable_rules", strconv.Itoa(len(polkitWritable)), "/etc/polkit-1/rules.d", domain.Observed)
		fact("priv.polkit_unconditional_allow", strconv.Itoa(len(polkitPermissive)), "/etc/polkit-1/rules.d", domain.Observed)
		if len(polkitPermissive) > 0 {
			fact("priv.polkit_unconditional_allow_detail", strings.Join(polkitPermissive, ","), "/etc/polkit-1/rules.d", domain.Observed)
		}
	}

	// 3. D-Bus system.d custom policy audit (detect writable policies or wildcard <allow send_destination="*"/>)
	dbusBroad := []string{}
	if names, _, err := c.Root.Names("etc/dbus-1/system.d", 128); err == nil {
		sort.Strings(names)
		for _, n := range names {
			if !strings.HasSuffix(n, ".conf") {
				continue
			}
			if raw, rerr := c.Root.Read("etc/dbus-1/system.d/" + n); rerr == nil {
				txt := string(raw)
				if strings.Contains(txt, `context="default"`) && (strings.Contains(txt, `send_destination="*"`) || strings.Contains(txt, `own="*"`)) {
					dbusBroad = append(dbusBroad, "/etc/dbus-1/system.d/"+n)
				}
			}
		}
		fact("priv.dbus_broad_default_policies", strconv.Itoa(len(dbusBroad)), "/etc/dbus-1/system.d", domain.Observed)
	} else if errors.Is(err, fs.ErrPermission) {
		fact("priv.dbus_broad_default_policies", "", "/etc/dbus-1/system.d", domain.Unknown)
	}

	// 4. Container / virtualization / block-device root-equivalent groups in /etc/group
	if raw, err := c.Root.Read("etc/group"); err == nil {
		rootEquivGroups := map[string]bool{
			"docker": true, "lxd": true, "incus": true, "incus-admin": true,
			"libvirt": true, "disk": true, "shadow": true,
		}
		members := []string{}
		for _, line := range strings.Split(string(raw), "\n") {
			parts := strings.Split(strings.TrimSpace(line), ":")
			if len(parts) < 4 {
				continue
			}
			g := parts[0]
			if !rootEquivGroups[g] {
				continue
			}
			for _, u := range strings.Split(parts[3], ",") {
				u = strings.TrimSpace(u)
				if u != "" && u != "root" {
					members = append(members, g+":"+u)
				}
			}
		}
		sort.Strings(members)
		fact("priv.root_equiv_group_members", strconv.Itoa(len(members)), "/etc/group", domain.Observed)
		if len(members) > 0 {
			fact("priv.root_equiv_group_members_detail", strings.Join(members[:min(12, len(members))], ","), "/etc/group", domain.Observed)
		}
	}
}

// isUnrestrictedDoasPermit reports whether a doas.conf line is a `permit` rule
// granting `nopass` without restricting execution via a `cmd` clause.
func isUnrestrictedDoasPermit(raw string) bool {
	line, _, _ := strings.Cut(raw, "#")
	fields := strings.Fields(strings.ToLower(line))
	if len(fields) < 2 || fields[0] != "permit" {
		return false
	}
	return slices.Contains(fields[1:], "nopass") && !slices.Contains(fields[1:], "cmd")
}
