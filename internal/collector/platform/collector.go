//go:build linux

// Package platform detects Linux distribution, init system, virtualization,
// container boundaries, package manager, and WSL1/WSL2 environment metadata
// from local read-only kernel and configuration sources.
package platform

import (
	"context"
	"errors"
	"fmt"
	"os"
	"runtime"
	"strconv"
	"strings"
	"time"

	"github.com/jasonachkar/lasa/internal/collector"
	"github.com/jasonachkar/lasa/internal/domain"
	linux "github.com/jasonachkar/lasa/internal/platform/linux"
)

type Collector struct {
	Root   linux.Reader
	Proc   linux.Reader
	Sys    linux.Reader
	HostID string
	Mounts []domain.Mount
}

func (c Collector) Descriptor() collector.Descriptor {
	return collector.Descriptor{
		ID:       "platform",
		Version:  "1",
		Features: []string{"os-release", "wsl-detection", "init-detection", "container-detection", "package-manager-detection"},
	}
}

func (c Collector) Collect(ctx context.Context) (b domain.Batch) {
	b = collector.Begin("platform", "evidence-backed OS, distribution, init, virtualization, container, package manager, and WSL1/WSL2 detection")
	defer collector.Finish(&b)
	if ctx.Err() != nil {
		b.Coverage.Inconclusive++
		return b
	}

	at := time.Now().UTC()
	info := &domain.PlatformInfo{
		Arch:             runtime.GOARCH,
		Environment:      "native",
		InitSystem:       "unknown",
		PackageManager:   "unknown",
		DistroFamily:     "unknown",
		WSLInterop:       domain.NotApplicable,
		WSLAppendWinPath: domain.NotApplicable,
		WSLAutomount:     domain.NotApplicable,
		WSLAutomountMeta: domain.NotApplicable,
		WSLSystemd:       domain.NotApplicable,
	}

	fact := func(key, value, source string, state domain.State) {
		b.Observations = append(b.Observations, domain.Fact(c.HostID, key, value, source, "platform", state, at))
	}

	// 1. Distribution detection from /etc/os-release or /usr/lib/os-release
	b.Coverage.Attempted++
	for _, rel := range []string{"etc/os-release", "usr/lib/os-release"} {
		if raw, err := c.Root.Read(rel); err == nil {
			b.Coverage.Successful++
			id, idLike, ver := parseOSRelease(string(raw))
			info.DistroID = id
			info.DistroVersion = ver
			info.DistroFamily = classifyDistroFamily(id, idLike)
			fact("platform.distro_id", id, linux.Source(c.Root, rel), domain.Observed)
			fact("platform.distro_version", ver, linux.Source(c.Root, rel), domain.Observed)
			fact("platform.distro_family", info.DistroFamily, linux.Source(c.Root, rel), domain.Observed)
			break
		}
	}

	// 2. Kernel version & WSL1/WSL2 detection
	b.Coverage.Attempted++
	osrelease := ""
	if raw, err := c.Proc.Read("sys/kernel/osrelease"); err == nil {
		b.Coverage.Successful++
		osrelease = strings.TrimSpace(string(raw))
		info.KernelVersion = osrelease
		fact("platform.kernel_version", osrelease, linux.Source(c.Proc, "sys/kernel/osrelease"), domain.Observed)
	}
	procVersion := ""
	if raw, err := c.Proc.Read("version"); err == nil {
		procVersion = strings.TrimSpace(string(raw))
	}
	_, wslInteropErr := c.Proc.Read("sys/fs/binfmt_misc/WSLInterop")
	_, wslInteropLateErr := c.Proc.Read("sys/fs/binfmt_misc/WSLInterop-late")
	hasWSLInteropFile := wslInteropErr == nil || wslInteropLateErr == nil

	// Check container markers
	_, dockerEnvErr := c.Root.Read(".dockerenv")
	_, containerEnvErr := c.Root.Read("run/.containerenv")
	hasContainerMarker := dockerEnvErr == nil || containerEnvErr == nil
	if !hasContainerMarker {
		if names, _, err := c.Root.Names(".", 64); err == nil {
			for _, n := range names {
				if n == ".dockerenv" {
					hasContainerMarker = true
				}
			}
		}
	}
	pid1Cgroup := ""
	if raw, err := c.Proc.Read("1/cgroup"); err == nil {
		pid1Cgroup = string(raw)
	}
	// Detect user namespace mapping / rootless container
	uidMap := ""
	if raw, err := linux.ReadSelf(c.Proc, "uid_map"); err == nil {
		uidMap = strings.TrimSpace(string(raw))
	}
	isIdentityMap := isInitialUserNSMap(uidMap)
	if os.Geteuid() == 0 {
		if isIdentityMap {
			info.IsHostRoot = true
		} else {
			info.UserNamespaceRoot = true
		}
	}

	// Detect VM hypervisor from DMI/product metadata
	dmiProduct := ""
	dmiVendor := ""
	if c.Sys != nil {
		if raw, err := c.Sys.Read("class/dmi/id/product_name"); err == nil {
			dmiProduct = strings.TrimSpace(string(raw))
		}
		if raw, err := c.Sys.Read("class/dmi/id/sys_vendor"); err == nil {
			dmiVendor = strings.TrimSpace(string(raw))
		}
	}

	wslVer := detectWSLVersion(osrelease, procVersion, hasWSLInteropFile)
	if wslVer > 0 {
		info.WSLVersion = wslVer
		info.Environment = "wsl" + strconv.Itoa(wslVer)
		info.Hypervisor = "Microsoft WSL" + strconv.Itoa(wslVer)
		info.Limitations = append(info.Limitations,
			"Windows host OS, Windows firewall, BitLocker disk encryption, and Secure Boot are outside Linux scan scope.",
			"WSL uses a Microsoft-managed Linux kernel; securityfs (AppArmor/SELinux/lockdown) is typically absent or unmounted.",
		)
	} else if hasContainerMarker || isContainerCgroup(pid1Cgroup) {
		if !isIdentityMap && uidMap != "" {
			info.Environment = "rootless-container"
		} else {
			info.Environment = "container"
		}
		info.Limitations = append(info.Limitations,
			"Container-view scan observes only container namespaces and mounted paths, not the underlying host kernel or host services.",
		)
	} else if hv := detectHypervisor(dmiVendor, dmiProduct); hv != "" {
		info.Environment = "vm"
		info.Hypervisor = hv
	}

	fact("platform.environment", info.Environment, linux.Source(c.Proc, "sys/kernel/osrelease"), domain.Observed)
	fact("platform.is_wsl", strconv.FormatBool(info.WSLVersion > 0), linux.Source(c.Proc, "sys/kernel/osrelease"), domain.Observed)
	fact("platform.wsl_version", strconv.Itoa(info.WSLVersion), linux.Source(c.Proc, "sys/kernel/osrelease"), domain.Observed)
	fact("platform.is_container", strconv.FormatBool(info.Environment == "container" || info.Environment == "rootless-container"), linux.Source(c.Proc, "1/cgroup"), domain.Observed)
	fact("platform.rootless_container", strconv.FormatBool(info.Environment == "rootless-container"), linux.Source(c.Proc, "self/uid_map"), domain.Observed)
	fact("platform.is_host_root", strconv.FormatBool(info.IsHostRoot), linux.Source(c.Proc, "self/uid_map"), domain.Observed)

	// 3. Init system detection
	b.Coverage.Attempted++
	if _, _, err := c.Root.Names("run/systemd/system", 1); err == nil {
		info.InitSystem = "systemd"
		b.Coverage.Successful++
	} else if raw, err := c.Proc.Read("1/comm"); err == nil {
		b.Coverage.Successful++
		comm := strings.TrimSpace(string(raw))
		switch comm {
		case "systemd":
			info.InitSystem = "systemd"
		case "openrc-init":
			info.InitSystem = "openrc"
		case "init":
			if _, err := c.Root.Read("etc/openrc/rc.conf"); err == nil {
				info.InitSystem = "openrc"
			} else {
				info.InitSystem = "sysvinit"
			}
		default:
			info.InitSystem = comm
		}
	}
	fact("platform.init_system", info.InitSystem, linux.Source(c.Proc, "1/comm"), domain.Observed)

	// 4. Package manager detection (pure filesystem existence, no execution)
	b.Coverage.Attempted++
	info.PackageManager = detectPackageManager(c.Root)
	if info.PackageManager != "unknown" {
		b.Coverage.Successful++
	}
	fact("platform.package_manager", info.PackageManager, linux.Source(c.Root, "var/lib"), domain.Observed)

	// 5. WSL-specific safe configuration assessment (/etc/wsl.conf + DrvFs mounts)
	if info.WSLVersion > 0 {
		c.collectWSL(info, fact, &b)
	}

	// 6. Security mechanisms present (evidence-backed)
	var mechs []string
	if c.Sys != nil {
		if raw, err := c.Sys.Read("kernel/security/lsm"); err == nil {
			for _, tok := range strings.Split(strings.TrimSpace(string(raw)), ",") {
				if tok != "" {
					mechs = append(mechs, tok)
				}
			}
		}
	}
	if _, _, err := c.Root.Names("sys/firmware/efi", 1); err == nil {
		mechs = append(mechs, "efi")
	}
	if _, err := c.Root.Read("etc/ufw/ufw.conf"); err == nil {
		mechs = append(mechs, "ufw")
	}
	if _, err := c.Root.Read("etc/firewalld/firewalld.conf"); err == nil {
		mechs = append(mechs, "firewalld")
	}
	if _, err := c.Root.Read("etc/audit/auditd.conf"); err == nil {
		mechs = append(mechs, "auditd")
	}
	info.SecurityMechanisms = mechs
	b.Platform = info
	return b
}

func (c Collector) collectWSL(info *domain.PlatformInfo, fact func(string, string, string, domain.State), b *domain.Batch) {
	b.Coverage.Attempted++
	// WSL defaults when /etc/wsl.conf is genuinely absent:
	// interop.enabled=true, interop.appendWindowsPath=true, automount.enabled=true,
	// automount.options does NOT include metadata, boot.systemd=false.
	wslCfg := parseWSLConf("")
	cfgReadable := true
	src := linux.Source(c.Root, "etc/wsl.conf")
	if raw, err := c.Root.Read("etc/wsl.conf"); err == nil {
		b.Coverage.Successful++
		wslCfg = parseWSLConf(string(raw))
	} else if errors.Is(err, os.ErrNotExist) {
		b.Coverage.Successful++
		src = "WSL defaults (/etc/wsl.conf absent)"
	} else {
		// Permission denied or I/O error MUST NOT be treated as "absent -> defaults"!
		cfgReadable = false
		b.Coverage.Inconclusive++
	}

	boolState := func(v bool) domain.State {
		if v {
			return domain.Observed
		}
		return domain.NotObserved
	}
	if cfgReadable {
		info.WSLInterop = boolState(wslCfg.interopEnabled)
		info.WSLAppendWinPath = boolState(wslCfg.appendWindowsPath)
		info.WSLAutomount = boolState(wslCfg.automountEnabled)
		info.WSLAutomountMeta = boolState(wslCfg.automountMetadata)
		info.WSLSystemd = boolState(wslCfg.systemdEnabled)

		fact("wsl.interop_enabled", strconv.FormatBool(wslCfg.interopEnabled), src, domain.Observed)
		fact("wsl.append_windows_path", strconv.FormatBool(wslCfg.appendWindowsPath), src, domain.Observed)
		fact("wsl.automount_enabled", strconv.FormatBool(wslCfg.automountEnabled), src, domain.Observed)
		fact("wsl.automount_metadata", strconv.FormatBool(wslCfg.automountMetadata), src, domain.Observed)
		fact("wsl.systemd_enabled", strconv.FormatBool(wslCfg.systemdEnabled), src, domain.Observed)
	} else {
		for _, k := range []string{"wsl.interop_enabled", "wsl.append_windows_path", "wsl.automount_enabled", "wsl.automount_metadata", "wsl.systemd_enabled"} {
			fact(k, "", src, domain.Unknown)
		}
	}

	// Runtime WSL interop check via /proc/sys/fs/binfmt_misc/WSLInterop{,-late}
	runtimeInteropKnown := false
	runtimeInteropEnabled := false
	if c.Proc != nil {
		if raw, err := c.Proc.Read("sys/fs/binfmt_misc/WSLInterop"); err == nil {
			runtimeInteropKnown = true
			runtimeInteropEnabled = strings.Contains(strings.ToLower(string(raw)), "enabled")
		} else if raw2, err2 := c.Proc.Read("sys/fs/binfmt_misc/WSLInterop-late"); err2 == nil {
			runtimeInteropKnown = true
			runtimeInteropEnabled = strings.Contains(strings.ToLower(string(raw2)), "enabled")
		} else if _, _, dirErr := c.Proc.Names("sys/fs/binfmt_misc", 1); dirErr == nil {
			runtimeInteropKnown = true
			runtimeInteropEnabled = false
		}
	}
	if runtimeInteropKnown {
		fact("wsl.runtime_interop_enabled", strconv.FormatBool(runtimeInteropEnabled), "/proc/sys/fs/binfmt_misc", domain.Observed)
	} else {
		fact("wsl.runtime_interop_enabled", "", "/proc/sys/fs/binfmt_misc", domain.Unknown)
	}

	// Runtime systemd check from PID 1 comm
	runtimeSystemd := info.InitSystem == "systemd"
	if info.InitSystem != "" && info.InitSystem != "unknown" {
		fact("wsl.runtime_systemd_active", strconv.FormatBool(runtimeSystemd), "/proc/1/comm", domain.Observed)
	} else {
		fact("wsl.runtime_systemd_active", "", "/proc/1/comm", domain.Unknown)
	}

	// Runtime Windows PATH entries count (boolean/count only — never exports PATH values!)
	winPathCount := countWindowsPathEntries(os.Getenv("PATH"))
	fact("wsl.runtime_windows_path_entries", strconv.Itoa(winPathCount), "process PATH", domain.Observed)

	// Runtime Windows DrvFs / 9p mount inspection directly from /proc/self/mountinfo
	// (never relies on empty Stage-1 c.Mounts, and never defaults missing mount evidence to 0!)
	mountsObserved := false
	winMounts := 0
	winMountsNoMeta := 0
	if c.Proc != nil {
		if raw, err := c.Proc.Read(strconv.Itoa(os.Getpid()) + "/mountinfo"); err == nil {
			mountsObserved = true
			winMounts, winMountsNoMeta = countWSLDrvFsMountinfo(string(raw))
		} else if raw2, err2 := c.Proc.Read("self/mountinfo"); err2 == nil {
			mountsObserved = true
			winMounts, winMountsNoMeta = countWSLDrvFsMountinfo(string(raw2))
		}
	}
	if !mountsObserved && len(c.Mounts) > 0 {
		mountsObserved = true
		for _, m := range c.Mounts {
			fs := strings.ToLower(m.Filesystem)
			if fs == "drvfs" || (fs == "9p" && strings.HasPrefix(m.Target, "/mnt/")) {
				winMounts++
				hasMeta := false
				for _, opt := range m.Options {
					if hasMountOption(opt, "metadata") {
						hasMeta = true
						break
					}
				}
				if !hasMeta {
					winMountsNoMeta++
				}
			}
		}
	}
	if mountsObserved {
		fact("wsl.windows_mounts", strconv.Itoa(winMounts), "/proc/self/mountinfo", domain.Observed)
		fact("wsl.windows_mounts_without_metadata", strconv.Itoa(winMountsNoMeta), "/proc/self/mountinfo", domain.Observed)
	} else {
		fact("wsl.windows_mounts", "", "/proc/self/mountinfo", domain.Unknown)
		fact("wsl.windows_mounts_without_metadata", "", "/proc/self/mountinfo", domain.Unknown)
	}

	// Detect saved /etc/wsl.conf vs active runtime drift (e.g. pending WSL restart)
	var drift []string
	if cfgReadable {
		if runtimeInteropKnown && wslCfg.interopEnabled != runtimeInteropEnabled {
			drift = append(drift, fmt.Sprintf("interop(config=%t,runtime=%t)", wslCfg.interopEnabled, runtimeInteropEnabled))
		}
		if info.InitSystem != "" && info.InitSystem != "unknown" && wslCfg.systemdEnabled != runtimeSystemd {
			drift = append(drift, fmt.Sprintf("systemd(config=%t,runtime=%t)", wslCfg.systemdEnabled, runtimeSystemd))
		}
		if mountsObserved && !wslCfg.automountEnabled && winMounts > 0 {
			drift = append(drift, fmt.Sprintf("automount_disabled_but_%d_windows_mounts_active", winMounts))
		}
		if mountsObserved && wslCfg.automountMetadata && winMountsNoMeta > 0 {
			drift = append(drift, fmt.Sprintf("metadata_configured_but_%d_mounts_lack_metadata", winMountsNoMeta))
		}
		if !wslCfg.appendWindowsPath && winPathCount > 0 {
			drift = append(drift, fmt.Sprintf("appendWindowsPath_disabled_but_%d_mnt_entries_in_PATH", winPathCount))
		}
		fact("wsl.config_runtime_drift_count", strconv.Itoa(len(drift)), "/etc/wsl.conf+runtime", domain.Observed)
		if len(drift) > 0 {
			fact("wsl.config_runtime_drift_detail", strings.Join(drift, "; "), "/etc/wsl.conf+runtime", domain.Observed)
		}
	} else {
		fact("wsl.config_runtime_drift_count", "", "/etc/wsl.conf+runtime", domain.Unknown)
	}
}

func countWindowsPathEntries(pathEnv string) int {
	n := 0
	for _, entry := range strings.Split(pathEnv, ":") {
		if len(entry) >= 7 && strings.HasPrefix(entry, "/mnt/") && entry[6] == '/' {
			ch := entry[5]
			if (ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') {
				n++
			}
		}
	}
	return n
}

func countWSLDrvFsMountinfo(raw string) (total, noMeta int) {
	for _, line := range strings.Split(raw, "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		left, right, ok := strings.Cut(line, " - ")
		if !ok {
			continue
		}
		lfields := strings.Fields(left)
		rfields := strings.Fields(right)
		if len(lfields) < 6 || len(rfields) < 3 {
			continue
		}
		target := lfields[4]
		mntOpts := lfields[5]
		fsType := strings.ToLower(rfields[0])
		superOpts := rfields[2]
		allOpts := strings.ToLower(mntOpts + "," + superOpts)
		isDrvFs := fsType == "drvfs" ||
			(fsType == "9p" && (strings.Contains(allOpts, "aname=drvfs") || strings.HasPrefix(target, "/mnt/")))
		if !isDrvFs {
			continue
		}
		total++
		if !hasMountOption(allOpts, "metadata") {
			noMeta++
		}
	}
	return total, noMeta
}

func hasMountOption(opts, want string) bool {
	for _, part := range strings.FieldsFunc(opts, func(r rune) bool { return r == ',' || r == ';' }) {
		if strings.EqualFold(strings.TrimSpace(part), want) {
			return true
		}
	}
	return false
}

func stripWSLInlineComment(line string) string {
	s := strings.TrimSpace(line)
	if s == "" || strings.HasPrefix(s, "#") || strings.HasPrefix(s, ";") {
		return ""
	}
	var quote byte
	for i := 0; i < len(s); i++ {
		ch := s[i]
		if quote != 0 {
			if ch == quote {
				quote = 0
			}
			continue
		}
		if ch == '"' || ch == '\'' {
			quote = ch
			continue
		}
		if (ch == '#' || ch == ';') && i > 0 && (s[i-1] == ' ' || s[i-1] == '\t') {
			return strings.TrimSpace(s[:i])
		}
	}
	return s
}

type wslConfig struct {
	interopEnabled    bool
	appendWindowsPath bool
	automountEnabled  bool
	automountMetadata bool
	systemdEnabled    bool
}

func parseWSLConf(text string) wslConfig {
	cfg := wslConfig{
		interopEnabled:    true,
		appendWindowsPath: true,
		automountEnabled:  true,
		automountMetadata: false,
		systemdEnabled:    false,
	}
	section := ""
	for _, rawLine := range strings.Split(text, "\n") {
		line := stripWSLInlineComment(rawLine)
		if line == "" {
			continue
		}
		if strings.HasPrefix(line, "[") && strings.HasSuffix(line, "]") {
			section = strings.ToLower(strings.TrimSpace(line[1 : len(line)-1]))
			continue
		}
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		key := strings.ToLower(strings.TrimSpace(k))
		val := strings.Trim(strings.TrimSpace(v), `"'`)
		bVal := strings.EqualFold(val, "true") || val == "1"
		switch section + "." + key {
		case "interop.enabled":
			cfg.interopEnabled = bVal
		case "interop.appendwindowspath":
			cfg.appendWindowsPath = bVal
		case "automount.enabled":
			cfg.automountEnabled = bVal
		case "automount.options":
			cfg.automountMetadata = false
			for _, opt := range strings.Split(val, ",") {
				if strings.EqualFold(strings.TrimSpace(opt), "metadata") {
					cfg.automountMetadata = true
				}
			}
		case "boot.systemd":
			cfg.systemdEnabled = bVal
		}
	}
	return cfg
}

func parseOSRelease(text string) (id, idLike, version string) {
	for _, rawLine := range strings.Split(text, "\n") {
		line := strings.TrimSpace(rawLine)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		v = strings.Trim(strings.TrimSpace(v), `"'`)
		switch k {
		case "ID":
			id = strings.ToLower(v)
		case "ID_LIKE":
			idLike = strings.ToLower(v)
		case "VERSION_ID":
			version = v
		}
	}
	return id, idLike, version
}

func classifyDistroFamily(id, idLike string) string {
	combined := " " + id + " " + idLike + " "
	switch {
	case id == "debian" || id == "ubuntu" || id == "kali" || id == "linuxmint" || id == "pop" || strings.Contains(combined, " debian ") || strings.Contains(combined, " ubuntu "):
		return "debian"
	case id == "fedora":
		return "fedora"
	case id == "rhel" || id == "rocky" || id == "almalinux" || id == "centos" || id == "amzn" || strings.Contains(combined, " rhel ") || strings.Contains(combined, " fedora "):
		return "rhel"
	case id == "opensuse-leap" || id == "opensuse-tumbleweed" || id == "sles" || strings.Contains(combined, " suse "):
		return "suse"
	case id == "arch" || id == "manjaro" || strings.Contains(combined, " arch "):
		return "arch"
	case id == "alpine":
		return "alpine"
	default:
		return "unknown"
	}
}

func detectWSLVersion(osrelease, procVersion string, hasInterop bool) int {
	lowerRel := strings.ToLower(osrelease)
	lowerVer := strings.ToLower(procVersion)
	if strings.Contains(lowerRel, "wsl2") || strings.Contains(lowerVer, "wsl2") || strings.Contains(lowerRel, "microsoft-standard") {
		return 2
	}
	if strings.Contains(lowerRel, "microsoft") || strings.Contains(lowerVer, "microsoft") {
		if strings.Contains(lowerRel, "-microsoft") && !strings.Contains(lowerRel, "standard") {
			return 1
		}
		return 2
	}
	if hasInterop {
		return 2
	}
	return 0
}

func isContainerCgroup(cgroup string) bool {
	for _, line := range strings.Split(strings.ToLower(cgroup), "\n") {
		_, cgroupPath, hasSep := strings.Cut(strings.TrimSpace(line), ":/")
		if !hasSep {
			cgroupPath = strings.TrimSpace(line)
		}
		for _, s := range strings.Split(cgroupPath, "/") {
			if s == "" || strings.HasSuffix(s, ".service") {
				continue
			}
			switch {
			case s == "docker" || (strings.HasPrefix(s, "docker-") && strings.HasSuffix(s, ".scope")):
				return true
			case s == "kubepods" || s == "kubepods.slice" || strings.HasPrefix(s, "kubepods-"):
				return true
			case s == "containerd" || strings.HasPrefix(s, "cri-containerd-") || strings.HasPrefix(s, "containerd-"):
				return true
			case s == "libpod" || strings.HasPrefix(s, "libpod-"):
				return true
			case s == "lxc" || strings.HasPrefix(s, "lxc.payload.") || strings.HasPrefix(s, "lxc-"):
				return true
			case s == "podman" || strings.HasPrefix(s, "podman-"):
				return true
			}
		}
	}
	return false
}

func isInitialUserNSMap(uidMap string) bool {
	fields := strings.Fields(uidMap)
	return len(fields) == 3 && fields[0] == "0" && fields[1] == "0" && fields[2] == "4294967295"
}

func detectHypervisor(vendor, product string) string {
	combined := strings.ToLower(vendor + " " + product)
	switch {
	case strings.Contains(combined, "kvm") || strings.Contains(combined, "qemu"):
		return "KVM/QEMU"
	case strings.Contains(combined, "vmware"):
		return "VMware"
	case strings.Contains(combined, "virtualbox"):
		return "VirtualBox"
	case strings.Contains(combined, "microsoft corporation") && strings.Contains(combined, "virtual"):
		return "Hyper-V"
	case strings.Contains(combined, "amazon ec2") || strings.Contains(combined, "xen"):
		return "AWS/Xen"
	case strings.Contains(combined, "google compute engine"):
		return "Google Compute Engine"
	default:
		return ""
	}
}

func detectPackageManager(root linux.Reader) string {
	if _, _, err := root.Names("var/lib/dpkg", 1); err == nil {
		return "apt"
	}
	if _, _, err := root.Names("lib/apk/db", 1); err == nil {
		return "apk"
	}
	if _, _, err := root.Names("var/lib/pacman/local", 1); err == nil {
		return "pacman"
	}
	if _, _, err := root.Names("etc/zypp/repos.d", 1); err == nil {
		return "zypper"
	}
	if _, err := root.Read("etc/dnf/dnf.conf"); err == nil {
		return "dnf"
	}
	if _, _, err := root.Names("usr/lib/sysimage/rpm", 1); err == nil {
		return "dnf"
	}
	if _, _, err := root.Names("var/lib/rpm", 1); err == nil {
		return "rpm"
	}
	return "unknown"
}
