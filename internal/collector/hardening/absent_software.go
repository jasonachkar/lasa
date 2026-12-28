//go:build linux

package hardening

import (
	"errors"
	"os"

	linux "github.com/jasonachkar/lasa/internal/platform/linux"
)

// configPrograms names the programs that read each application config file.
var configPrograms = map[string][]string{
	"etc/apt/apt.conf.d/99security": {"usr/bin/apt-get"},
	"etc/cloud/cloud.cfg":           {"usr/bin/cloud-init"},
	"etc/dnf/dnf.conf":              {"usr/bin/dnf", "usr/bin/dnf5", "usr/bin/microdnf"},
	"etc/gdm3/custom.conf":          {"usr/sbin/gdm3", "usr/sbin/gdm"},
	"etc/mysql/my.cnf":              {"usr/sbin/mysqld", "usr/sbin/mariadbd", "usr/bin/mysqld_safe"},
	"etc/postfix/main.cf":           {"usr/sbin/postfix", "usr/sbin/postconf"},
	"etc/redis/redis.conf":          {"usr/bin/redis-server"},
	"etc/samba/smb.conf":            {"usr/sbin/smbd", "usr/bin/smbclient"},
	"etc/sssd/sssd.conf":            {"usr/sbin/sssd"},
	"etc/yum.conf":                  {"usr/bin/yum"},
	"etc/zypp/zypp.conf":            {"usr/bin/zypper"},
}

// softwareAbsent reports that none of the programs reading a config file is
// installed. The program directories must be readable, and any error other than
// "does not exist" counts as possibly installed.
func softwareAbsent(root linux.Reader, config string) bool {
	programs, ok := configPrograms[config]
	if !ok {
		return false
	}
	for _, dir := range []string{"usr/bin", "usr/sbin"} {
		if _, _, err := root.Names(dir, 1); err != nil {
			return false
		}
	}
	statter, ok := root.(linux.Statter)
	if !ok {
		return false
	}
	for _, program := range programs {
		if _, err := statter.StatMeta(program); !errors.Is(err, os.ErrNotExist) {
			return false
		}
	}
	return true
}
