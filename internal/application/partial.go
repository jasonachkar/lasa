package application

import (
	"slices"
	"strings"

	"github.com/jasonachkar/lasa/internal/domain"
)

// inputsByKey names the configuration each family of observations is read
// from. An unread path under one of these makes the family partial.
var inputsByKey = []struct {
	key   string
	paths []string
}{
	{"auth.", []string{"etc/pam.d", "etc/security", "etc/login.defs", "etc/shadow", "etc/passwd", "etc/group"}},
	{"audit.", []string{"etc/audit"}},
	{"kernel.modprobe", []string{"etc/modprobe.d"}},
	{"fs.protected", []string{"etc/sysctl"}},
	{"lnx4.modprobe", []string{"etc/modprobe.d"}},
	{"lnx4.pkg", []string{"etc/apt", "etc/yum", "etc/dnf", "etc/zypp", "etc/apk", "etc/pacman"}},
	{"lnx4.ssh", []string{"etc/ssh"}},
	{"lnx4.sudo", []string{"etc/sudoers"}},
	{"lnx4.sysctl", []string{"etc/sysctl"}},
	{"log.", []string{"etc/rsyslog", "etc/systemd/journald", "etc/logrotate"}},
	{"persist.", []string{"etc/profile", "etc/cron", "etc/udev", "etc/ld.so", "etc/init.d", "etc/systemd", "etc/rc", "etc/modules-load.d", "etc/xdg", "var/lib/systemd/linger", "var/spool/cron"}},
	{"pkg.ldso", []string{"etc/ld.so"}},
	{"pkg.no_legacy", []string{"etc/apt"}},
	{"pkg.repo_", []string{"etc/apt", "etc/yum", "etc/dnf", "etc/zypp", "etc/apk", "etc/pacman"}},
	{"priv.dbus", []string{"etc/dbus-1", "usr/share/dbus-1"}},
	{"priv.doas", []string{"etc/doas"}},
	{"priv.polkit", []string{"etc/polkit-1", "usr/share/polkit-1"}},
	{"cron.", []string{"etc/cron", "var/spool/cron"}},
	{"ssh.", []string{"etc/ssh"}},
	{"sudo.", []string{"etc/sudoers"}},
	{"svc.", []string{"etc/systemd", "usr/lib/systemd", "lib/systemd", "run/systemd/system"}},
	{"systemd.", []string{"etc/systemd"}},
	{"desktop.", []string{"etc/dconf", "etc/gdm", "etc/lightdm", "etc/sddm", "etc/X11"}},
}

// markPartial flags observations whose inputs were not fully read. Assessment
// keeps a FAIL drawn from them and refuses a PASS or NOT_APPLICABLE.
func markPartial(observations []domain.Observation, missed []string) {
	if len(missed) == 0 {
		return
	}
	for i := range observations {
		if dependsOnMissed(observations[i].Key, missed) {
			observations[i].Completeness = domain.CompletenessPartial
		}
	}
}

func dependsOnMissed(key string, missed []string) bool {
	if rest, ok := strings.CutPrefix(key, "workload."); ok {
		name, _, _ := strings.Cut(rest, ".")
		return slices.ContainsFunc(missed, func(p string) bool { return strings.Contains("/"+p, "/"+name) })
	}
	for _, in := range inputsByKey {
		if !strings.HasPrefix(key, in.key) {
			continue
		}
		if slices.ContainsFunc(missed, func(p string) bool {
			return slices.ContainsFunc(in.paths, func(prefix string) bool { return strings.HasPrefix(p, prefix) })
		}) {
			return true
		}
	}
	return false
}
