//go:build linux

// Package storage audits Linux mount options, filesystem isolation, WSL DrvFs
// mounts, disk encryption indicators, Secure Boot, GRUB configuration
// permissions, and strictly allowlisted non-secret kernel boot flags.
package storage

import (
	"context"
	"errors"
	"os"
	"path/filepath"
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
		ID:       "storage",
		Version:  "1",
		Features: []string{"mounts", "fstab", "encryption", "secure-boot", "grub", "cmdline"},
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

type mountInfo struct {
	Target  string
	FSType  string
	Options map[string]bool
}

func (c Collector) Collect(ctx context.Context) (b domain.Batch) {
	b = collector.Begin("storage", "read-only mount hardening, encryption, and boot security assessment")
	defer collector.Finish(&b)
	if ctx.Err() != nil {
		b.Coverage.Inconclusive++
		return b
	}

	at := time.Now().UTC()
	fact := func(key, value, source string, state domain.State) {
		b.Observations = append(b.Observations, domain.Fact(c.HostID, key, value, source, "storage", state, at))
	}

	// 1. Parse /proc/self/mountinfo or /proc/mounts
	b.Coverage.Attempted++
	mounts := map[string]mountInfo{}
	drvfsCount := 0
	netFSCount := 0
	if raw, err := linux.ReadMountTable(c.Root); err == nil {
		b.Coverage.Successful++
		for _, line := range strings.Split(string(raw), "\n") {
			fields := strings.Fields(line)
			if len(fields) < 4 {
				continue
			}
			target := fields[1]
			fstype := strings.ToLower(fields[2])
			opts := map[string]bool{}
			for _, o := range strings.Split(fields[3], ",") {
				opts[strings.ToLower(o)] = true
			}
			mounts[target] = mountInfo{Target: target, FSType: fstype, Options: opts}
			if fstype == "9p" || fstype == "drvfs" {
				drvfsCount++
			}
			if fstype == "nfs" || fstype == "nfs4" || fstype == "cifs" || fstype == "smb3" {
				netFSCount++
			}
		}
	} else if errors.Is(err, os.ErrNotExist) {
		b.Coverage.Successful++
	} else {
		b.Coverage.Inconclusive++
	}

	// The hardening collector owns these two, with NOT_APPLICABLE semantics for a
	// path that is not a separate mount.
	owned := map[string]bool{"mount.home.nosuid": true, "mount.var_log.separate": true}
	emit := func(key, value string) {
		if !owned[key] {
			fact(key, value, "/proc/mounts", domain.Observed)
		}
	}
	checkMount := func(path, key string) {
		m, ok := mounts[path]
		if !ok {
			emit("mount."+key+".separate", "0")
			emit("mount."+key+".nodev", "0")
			emit("mount."+key+".nosuid", "0")
			emit("mount."+key+".noexec", "0")
			return
		}
		emit("mount."+key+".separate", "1")
		emit("mount."+key+".nodev", bool01(m.Options["nodev"]))
		emit("mount."+key+".nosuid", bool01(m.Options["nosuid"]))
		emit("mount."+key+".noexec", bool01(m.Options["noexec"]))
	}
	if len(mounts) > 0 {
		checkMount("/tmp", "tmp")
		checkMount("/var/tmp", "var_tmp")
		checkMount("/dev/shm", "dev_shm")
		checkMount("/home", "home")
		checkMount("/var/log", "var_log")
		fact("mount.drvfs_count", strconv.Itoa(drvfsCount), "/proc/mounts", domain.Observed)
		fact("mount.network_fs_count", strconv.Itoa(netFSCount), "/proc/mounts", domain.Observed)
	}

	// 2. Disk encryption evidence (/etc/crypttab or /dev/mapper dm-crypt devices; never read keyfiles!)
	b.Coverage.Attempted++
	encrypted := false
	crypttabDenied := false
	if raw, err := c.Root.Read("etc/crypttab"); err == nil {
		b.Coverage.Successful++
		for _, line := range strings.Split(string(raw), "\n") {
			line = strings.TrimSpace(line)
			if line != "" && !strings.HasPrefix(line, "#") {
				encrypted = true
				break
			}
		}
	} else if errors.Is(err, os.ErrNotExist) {
		b.Coverage.Successful++
	} else {
		b.Coverage.Inconclusive++
		crypttabDenied = true
	}
	if !encrypted {
		if names, _, err := c.Root.Names("dev/mapper", 64); err == nil {
			for _, n := range names {
				low := strings.ToLower(n)
				if strings.Contains(low, "crypt") || strings.Contains(low, "luks") {
					encrypted = true
					break
				}
			}
		} else if !errors.Is(err, os.ErrNotExist) {
			crypttabDenied = true
		}
	}
	if !encrypted && crypttabDenied {
		o := domain.Fact(c.HostID, "storage.disk_encryption_detected", "unknown", "/etc/crypttab", "storage", domain.Unknown, at)
		o.ErrorCode = "PERMISSION_DENIED"
		b.Observations = append(b.Observations, o)
	} else {
		fact("storage.disk_encryption_detected", bool01(encrypted), "/etc/crypttab", domain.Observed)
	}

	// 3. Secure Boot state via EFI efivars
	b.Coverage.Attempted++
	if names, _, err := c.Root.Names("sys/firmware/efi/efivars", 128); err == nil {
		found := false
		var readErr error
		for _, n := range names {
			if strings.HasPrefix(n, "SecureBoot-") {
				raw, rerr := c.Root.Read("sys/firmware/efi/efivars/" + n)
				if rerr == nil && len(raw) >= 5 {
					found = true
					fact("boot.secure_boot", bool01(raw[4] == 1), "/sys/firmware/efi/efivars", domain.Observed)
				} else if rerr != nil {
					readErr = rerr
				}
				break
			}
		}
		switch {
		case found:
			b.Coverage.Successful++
		case readErr != nil && !errors.Is(readErr, os.ErrNotExist):
			b.Coverage.Inconclusive++
			o := domain.Fact(c.HostID, "boot.secure_boot", "unknown", "/sys/firmware/efi/efivars", "storage", domain.Unknown, at)
			if errors.Is(readErr, os.ErrPermission) {
				o.ErrorCode = "PERMISSION_DENIED"
			}
			b.Observations = append(b.Observations, o)
		default:
			b.Coverage.Successful++
			fact("boot.secure_boot", "unknown", "/sys/firmware/efi/efivars", domain.NotObserved)
		}
	} else if errors.Is(err, os.ErrNotExist) {
		b.Coverage.Successful++
		fact("boot.secure_boot", "unsupported", "/sys/firmware/efi/efivars", domain.NotApplicable)
	} else {
		b.Coverage.Inconclusive++
		o := domain.Fact(c.HostID, "boot.secure_boot", "unknown", "/sys/firmware/efi/efivars", "storage", domain.Unknown, at)
		o.ErrorCode = "PERMISSION_DENIED"
		b.Observations = append(b.Observations, o)
	}

	// 4. GRUB bootloader configuration permissions & password protection presence (never export password hashes!)
	grubChecked := false
	grubDenied := false
	for _, rel := range []string{"boot/grub/grub.cfg", "boot/grub2/grub.cfg"} {
		b.Coverage.Attempted++
		fi, err := c.stat(rel)
		if err != nil {
			if errors.Is(err, os.ErrNotExist) {
				b.Coverage.Successful++
			} else {
				b.Coverage.Inconclusive++
				grubDenied = true
			}
			continue
		}
		b.Coverage.Successful++
		grubChecked = true
		mode := fi.Mode().Perm()
		uid := fileUID(fi)
		fact("boot.grub_present", "1", "/"+rel, domain.Observed)
		fact("boot.grub_perms_ok", bool01(uid == 0 && mode&0o077 == 0), "/"+rel, domain.Observed)
		if raw, rerr := c.Root.Read(rel); rerr == nil {
			fact("boot.grub_password_set", bool01(parseGRUBPasswordSet(string(raw))), "/"+rel, domain.Observed)
		} else {
			obs := domain.Fact(c.HostID, "boot.grub_password_set", "unknown", "/"+rel, "storage", domain.Unknown, at)
			obs.ErrorCode = "PERMISSION_DENIED"
			b.Observations = append(b.Observations, obs)
		}
		break
	}
	if !grubChecked {
		if grubDenied {
			o := domain.Fact(c.HostID, "boot.grub_present", "unknown", "/boot/grub/grub.cfg", "storage", domain.Unknown, at)
			o.ErrorCode = "PERMISSION_DENIED"
			b.Observations = append(b.Observations, o)
		} else {
			fact("boot.grub_present", "0", "/boot/grub/grub.cfg", domain.Observed)
		}
	}

	// 5. Allowlisted non-secret kernel boot parameters from /proc/cmdline (last value wins)
	b.Coverage.Attempted++
	if raw, err := c.Root.Read("proc/cmdline"); err == nil {
		b.Coverage.Successful++
		mitigationsParamOff := false
		specificMitigationOff := false
		auditBoot := false
		apparmorDisabled := false
		selinuxDisabled := false
		selinuxEnforcingOff := false
		for _, tok := range strings.Fields(string(raw)) {
			low := strings.ToLower(tok)
			switch low {
			case "mitigations=off":
				mitigationsParamOff = true
			case "mitigations=auto", "mitigations=auto,nosmt":
				mitigationsParamOff = false
			case "nopti", "nospectre_v1", "nospectre_v2", "spectre_v2=off":
				specificMitigationOff = true
			case "audit=1":
				auditBoot = true
			case "audit=0":
				auditBoot = false
			case "apparmor=0":
				apparmorDisabled = true
			case "apparmor=1":
				apparmorDisabled = false
			case "selinux=0":
				selinuxDisabled = true
			case "selinux=1":
				selinuxDisabled = false
			case "enforcing=0":
				selinuxEnforcingOff = true
			case "enforcing=1":
				selinuxEnforcingOff = false
			}
		}
		fact("boot.cmdline_mitigations_off", bool01(mitigationsParamOff || specificMitigationOff), "/proc/cmdline", domain.Observed)
		fact("boot.cmdline_audit_enabled", bool01(auditBoot), "/proc/cmdline", domain.Observed)
		fact("boot.cmdline_mac_disabled", bool01(apparmorDisabled || selinuxDisabled || selinuxEnforcingOff), "/proc/cmdline", domain.Observed)
	} else if errors.Is(err, os.ErrNotExist) {
		b.Coverage.Successful++
	} else {
		b.Coverage.Inconclusive++
	}

	c.collectStorageAndHardwareExtensions(&b, at)

	// Reconcile storage.disk_encryption_detected with authoritative dm-crypt UUIDs
	// discovered in /sys/block/*/dm/uuid (handles custom mapper names without crypttab).
	dmCryptActive := false
	for _, o := range b.Observations {
		if o.Key == "storage.dm_crypt_active" && o.State == domain.Observed && o.Value == "1" {
			dmCryptActive = true
			break
		}
	}
	if dmCryptActive {
		for i := range b.Observations {
			if b.Observations[i].Key == "storage.disk_encryption_detected" &&
				(b.Observations[i].State != domain.Observed || b.Observations[i].Value != "1") {
				b.Observations[i].Value = "1"
				b.Observations[i].State = domain.Observed
				b.Observations[i].ErrorCode = ""
				b.Observations[i].Source = "/sys/block"
				break
			}
		}
	}

	return b
}

func parseGRUBPasswordSet(text string) bool {
	hasSuperusers := false
	hasPassword := false
	for _, rawLine := range strings.Split(text, "\n") {
		line := strings.TrimSpace(rawLine)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if idx := strings.Index(line, " #"); idx >= 0 {
			line = strings.TrimSpace(line[:idx])
		} else if idx := strings.Index(line, "\t#"); idx >= 0 {
			line = strings.TrimSpace(line[:idx])
		}
		fields := strings.Fields(line)
		if len(fields) >= 2 && fields[0] == "set" && strings.HasPrefix(fields[1], "superusers=") && strings.Trim(strings.TrimPrefix(fields[1], "superusers="), `"'`) != "" {
			hasSuperusers = true
		}
		if len(fields) >= 3 && fields[0] == "password_pbkdf2" {
			hasPassword = true
		}
	}
	return hasSuperusers && hasPassword
}

func fileUID(fi os.FileInfo) uint32 {
	if st, ok := fi.Sys().(*syscall.Stat_t); ok {
		return st.Uid
	}
	return 0
}

func bool01(v bool) string {
	if v {
		return "1"
	}
	return "0"
}
