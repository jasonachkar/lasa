//go:build darwin

package darwin

import (
	"bytes"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"os"
	"sort"
	"strings"
	"sync"
	"time"
	"unsafe"

	"golang.org/x/sys/unix"
)

const (
	// MaxMounts bounds the number of mount entries retrieved via Getfsstat.
	MaxMounts = 1024
)

// LiveHost implements HostReader against the local macOS kernel using native
// Darwin syscalls (sysctl, getfsstat, lstat, statfs, llistxattr/lgetxattr,
// open with O_NOFOLLOW) with zero subprocess execution.
type LiveHost struct {
	once   sync.Once
	hostID string
	stable bool
}

// NewLiveHost returns a read-only HostReader backed by the live macOS host.
func NewLiveHost() (*LiveHost, error) {
	return &LiveHost{}, nil
}

// Sysctl reads core macOS OS, hardware, and boot security sysctls directly from XNU.
func (h *LiveHost) Sysctl() (SysctlInfo, error) {
	var info SysctlInfo

	if v, err := unix.Sysctl("kern.osproductversion"); err == nil {
		info.OSProductVersion = strings.TrimSpace(v)
	}
	if v, err := unix.Sysctl("kern.osversion"); err == nil {
		info.OSVersion = strings.TrimSpace(v)
	}
	if v, err := unix.Sysctl("kern.osrelease"); err == nil {
		info.OSRelease = strings.TrimSpace(v)
	}
	if v, err := unix.Sysctl("hw.machine"); err == nil {
		info.Machine = strings.TrimSpace(v)
	}
	if v, err := unix.Sysctl("hw.model"); err == nil {
		info.Model = strings.TrimSpace(v)
	}
	if v, err := unix.SysctlUint32("hw.optional.arm64"); err == nil {
		info.ARM64 = v == 1
	}
	if tv, err := unix.SysctlTimeval("kern.boottime"); err == nil && tv != nil {
		info.BootTime = time.Unix(tv.Sec, int64(tv.Usec)*1000).UTC()
	}
	if v, err := unix.SysctlUint32("kern.safeboot"); err == nil {
		info.SafeBoot = v != 0
	}
	if v, err := unix.SysctlUint32("kern.securelevel"); err == nil && v <= 0x7fffffff {
		info.SecureLevel = int32(v)
	}
	if cfg, ok := readCSRConfig(); ok {
		info.CSRConfig = cfg
		info.CSRConfigKnown = true
	}
	if ba, err := unix.Sysctl("kern.bootargs"); err == nil {
		info.BootArgs = strings.TrimSpace(ba)
		info.BootArgsKnown = true
	}
	if v, err := unix.SysctlUint32("kern.coredump"); err == nil && v <= 0x7fffffff {
		info.CoreDump = int32(v)
		info.CoreDumpKnown = true
	}
	if enc, ok := readSwapEncrypted(); ok {
		info.SwapEncrypted = enc
		info.SwapKnown = true
	}
	info.IntSysctls, info.IntSysctlErrors = readDarwinSecuritySysctls()
	info.HostID = h.HostID()
	return info, nil
}

// readDarwinSecuritySysctls collects read-only XNU kernel, network-stack, MACF,
// AMFI, and Lockdown Mode integer sysctls without root privileges or subprocesses.
func readDarwinSecuritySysctls() (map[string]int64, map[string]string) {
	keys := []string{
		"kern.coredump",
		"kern.safeboot",
		"kern.securelevel",
		"net.inet.ip.forwarding",
		"net.inet6.ip6.forwarding",
		"net.inet.ip.redirect",
		"net.inet6.ip6.redirect",
		"net.inet.icmp.drop_redirect",
		"net.inet.ip.sourceroute",
		"net.inet.ip.accept_sourceroute",
		"net.inet.tcp.blackhole",
		"net.inet.udp.blackhole",
		"net.inet.tcp.randomize_timestamps",
		"net.inet.tcp.rfc1323",
		"security.mac.amfi.force_policy",
		"security.mac.amfi.developer_mode_status",
		"security.mac.amfi.launch_constraints_enforced",
		"security.mac.amfi.hsp_enable",
		"security.mac.amfi.allow_only_platform_code",
		"security.mac.lockdown_mode_state_public",
		"security.mac.vnode_enforce",
		"security.mac.proc_enforce",
		"security.mac.socket_enforce",
		"security.mac.vm_enforce",
		"security.mac.system_enforce",
		"security.mac.device_enforce",
		"security.mac.pipe_enforce",
		"security.mac.posixshm_enforce",
		"security.mac.sysvshm_enforce",
		"kern.maxproc",
		"kern.maxfiles",
		"kern.maxfilesperproc",
		"kern.sugid_coredump",
		"kern.sugid_scripts",
		"kern.ipc.somaxconn",
		"kern.ipc.maxsockbuf",
		"kern.msgbuf",
		"kern.singleuser",
		"kern.willshutdown",
		"kern.hibernatemode",
		"kern.memorystatus_level",
		"net.inet.ip.ttl",
		"net.inet.ip.check_interface",
		"net.inet.ip.process_options",
		"net.inet.ip.maxfragpackets",
		"net.inet.ip.fragttl",
		"net.inet.icmp.bmcastecho",
		"net.inet.icmp.icmplim",
		"net.inet.icmp.maskrepl",
		"net.inet.icmp.timestamp",
		"net.inet.tcp.always_keepalive",
		"net.inet.tcp.delayed_ack",
		"net.inet.tcp.drop_synfin",
		"net.inet.tcp.icmp_may_rst",
		"net.inet.tcp.log_in_vain",
		"net.inet.tcp.msl",
		"net.inet.tcp.path_mtu_discovery",
		"net.inet.tcp.recvspace",
		"net.inet.tcp.sendspace",
		"net.inet.tcp.strict_rfc1948",
		"net.inet.tcp.syn_cache_size",
		"net.inet.tcp.fastopen",
		"net.inet.tcp.tso",
		"net.inet.udp.checksum",
		"net.inet.udp.log_in_vain",
		"net.inet.udp.maxdgram",
		"net.inet.ip.portrange.first",
		"net.inet.ip.portrange.last",
		"net.inet6.ip6.accept_rtadv",
		"net.inet6.ip6.auto_flowlabel",
		"net.inet6.ip6.hlim",
		"net.inet6.ip6.log_interval",
		"net.inet6.ip6.maxfragpackets",
		"net.inet6.ip6.only_allow_rfc4193_prefixes",
		"net.inet6.ip6.prefer_tempaddr",
		"net.inet6.ip6.use_tempaddr",
		"net.inet6.ip6.v6only",
		"net.inet6.icmp6.nd6_maxnudhint",
		"net.inet6.icmp6.nd6_prune",
		"net.inet6.icmp6.rediraccept",
		"net.link.ether.inet.log_arp_wrong_iface",
		"net.link.ether.inet.log_arp_movements",
		"net.link.ether.inet.proxyall",
		"net.link.ether.inet.send_arp",
		"net.link.ether.inet.useloopback",
		"net.link.generic.system.ifcount",
		"security.mac.asp.exec_hook_sleep_time",
		"security.mac.endpointsecurity.log_level",
		"security.mac.sandbox.audio_active",
		"security.mac.qtn.sandbox_enforce",
		"security.mac.qtn.user_approved_exec",
		"security.mac.amfi.exec_requires_trustcache",
		"vfs.generic.root_unmounted_cleanly",
		"vm.cs_force_kill",
		"vm.cs_force_hard",
		"vm.cs_all_vnodes",
		"vm.cs_library_validation",
		"vm.cs_system_enforcement",
		"vm.cs_process_enforcement",
		"vm.global_user_wire_limit",
	}
	out := make(map[string]int64, len(keys))
	errs := make(map[string]string)
	for _, k := range keys {
		v, err := darwinSysctlInt64(k)
		if err != nil {
			errs[k] = classifyDarwinSysctlError(err)
			continue
		}
		out[k] = v
	}
	if len(errs) == 0 {
		return out, nil
	}
	return out, errs
}

// hostUUID uses the bounded gethostuuid(2) interface. kern.uuid identifies
// the kernel build, and a root filesystem device number is not host identity.
func hostUUID() ([16]byte, error) {
	var uuid [16]byte
	timeout := unix.Timespec{Nsec: 250_000_000}
	//lint:ignore SA1019 CGO-free portable builds cannot call the libSystem gethostuuid wrapper
	_, _, errno := unix.Syscall(unix.SYS_GETHOSTUUID, uintptr(unsafe.Pointer(&uuid[0])), uintptr(unsafe.Pointer(&timeout)), 0)
	if errno != 0 {
		return [16]byte{}, errno
	}
	if uuid == ([16]byte{}) {
		return uuid, errors.New("empty platform UUID")
	}
	return uuid, nil
}

// HostID hashes the local platform UUID. If unavailable, use a scan-scoped
// ID so separate machines cannot collapse onto one common fallback.
func (h *LiveHost) HostID() string {
	h.once.Do(func() {
		uuid, err := hostUUID()
		if err != nil {
			h.hostID = HashHostID("scan-only", rand.Text())
			return
		}
		h.hostID = HashHostID("hostuuid/v2", string(uuid[:]))
		h.stable = true
	})
	return h.hostID
}

func (h *LiveHost) StableIdentity() bool { h.HostID(); return h.stable }

// Mounts enumerates active macOS filesystems via Getfsstat(MNT_NOWAIT).
func (h *LiveHost) Mounts() ([]MountInfo, error) {
	n, err := unix.Getfsstat(nil, unix.MNT_NOWAIT)
	if err != nil {
		return nil, fmt.Errorf("getfsstat count: %w", err)
	}
	if n <= 0 {
		return nil, nil
	}
	if n > MaxMounts {
		n = MaxMounts
	}
	buf := make([]unix.Statfs_t, n)
	got, err := unix.Getfsstat(buf, unix.MNT_NOWAIT)
	if err != nil {
		return nil, fmt.Errorf("getfsstat: %w", err)
	}
	if got > len(buf) {
		got = len(buf)
	}

	mounts := make([]MountInfo, 0, got)
	for i := 0; i < got; i++ {
		st := buf[i]
		mntPoint := cStringBytes(st.Mntonname[:])
		device := cStringBytes(st.Mntfromname[:])
		fsType := cStringBytes(st.Fstypename[:])
		flags := st.Flags

		ro := (flags & unix.MNT_RDONLY) != 0
		sealedRoot := mntPoint == "/" && fsType == "apfs" && ro &&
			((flags&unix.MNT_SNAPSHOT) != 0 || strings.Contains(device, "com.apple.os.update-"))

		mounts = append(mounts, MountInfo{
			MountPoint: mntPoint,
			Device:     device,
			FSType:     fsType,
			Flags:      flags,
			ReadOnly:   ro,
			NoSUID:     (flags & unix.MNT_NOSUID) != 0,
			NoExec:     (flags & unix.MNT_NOEXEC) != 0,
			NoDev:      (flags & unix.MNT_NODEV) != 0,
			SealedRoot: sealedRoot,
		})
	}
	return mounts, nil
}

// Stat returns read-only Lstat, BSD flags, Statfs mount flags, and bounded xattrs
// for path p without following symlinks.
func (h *LiveHost) Stat(p string) (FileStat, error) {
	if IsPrivacyBlockedPath(p) {
		return FileStat{}, ErrPrivacyBlocked
	}
	var st unix.Stat_t
	if err := unix.Lstat(p, &st); err != nil {
		return FileStat{}, err
	}

	fileType := st.Mode & unix.S_IFMT
	fs := FileStat{
		Path:      p,
		Device:    uint64(st.Dev), // #nosec G115 -- dev_t is an opaque identifier; bit reinterpretation is intended
		Inode:     st.Ino,
		Mode:      uint32(st.Mode),
		UID:       st.Uid,
		GID:       st.Gid,
		Size:      st.Size,
		IsDir:     fileType == unix.S_IFDIR,
		IsSymlink: fileType == unix.S_IFLNK,
		IsRegular: fileType == unix.S_IFREG,
		BSDFlags:  st.Flags,
		ModTime:   time.Unix(st.Mtim.Sec, st.Mtim.Nsec).UTC(),
	}

	if fs.IsSymlink {
		if target, err := os.Readlink(p); err == nil {
			fs.SymlinkTarget = target
		}
	}

	var sfs unix.Statfs_t
	if err := unix.Statfs(p, &sfs); err == nil {
		fs.MountFlags = sfs.Flags
	}

	// Bounded symlink-safe xattr enumeration.
	if names, ok := listXattrsNoFollow(p); ok {
		hasExtSecurity := false
		for _, name := range names {
			if IsPrivacyBlockedKey(name) {
				continue
			}
			if name == "com.apple.system.Security" {
				hasExtSecurity = true
			}
			fs.Xattrs = append(fs.Xattrs, name)
			if name == "com.apple.quarantine" {
				if raw, err := h.ReadXattr(p, name, 4096); err == nil {
					fs.Quarantine = strings.TrimRight(string(raw), "\x00")
				}
			}
		}
		// If Llistxattr succeeded and no com.apple.system.Security xattr exists,
		// no extended ACL is attached to this vnode.
		if !hasExtSecurity {
			fs.ACLKnown = true
		}
	}

	return fs, nil
}

// ReadFile opens p with O_NOFOLLOW|O_NONBLOCK|O_CLOEXEC, verifies it is a regular
// file via Fstat, and reads up to maxBytes.
func (h *LiveHost) ReadFile(p string, maxBytes int64) ([]byte, error) {
	if IsPrivacyBlockedPath(p) {
		return nil, ErrPrivacyBlocked
	}
	if maxBytes <= 0 {
		maxBytes = DefaultMaxReadBytes
	}
	fd, err := unix.Open(p, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	f := os.NewFile(uintptr(fd), p)
	defer f.Close()

	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil {
		return nil, err
	}
	if (st.Mode & unix.S_IFMT) != unix.S_IFREG {
		return nil, fmt.Errorf("%q is not a regular file", p)
	}
	if st.Size > maxBytes {
		return nil, fmt.Errorf("file %q size %d exceeds %d-byte read budget", p, st.Size, maxBytes)
	}

	data, err := io.ReadAll(io.LimitReader(f, maxBytes+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > maxBytes {
		return nil, fmt.Errorf("file %q exceeds %d-byte read budget", p, maxBytes)
	}
	return data, nil
}

// ReadPlist safely reads, parses (XML or bplist00), and sanitizes a plist dictionary.
func (h *LiveHost) ReadPlist(p string) (map[string]any, error) {
	raw, err := h.ReadFile(p, MaxPlistBytes)
	if err != nil {
		return nil, err
	}
	dict, err := ParsePlistDict(raw)
	if err != nil {
		return nil, err
	}
	return SanitizePlistDict(dict), nil
}

// ReadDir reads bounded directory entry names without following symlinks.
func (h *LiveHost) ReadDir(p string, maxEntries int) ([]string, bool, error) {
	if IsPrivacyBlockedPath(p) {
		return nil, false, ErrPrivacyBlocked
	}
	if maxEntries <= 0 {
		maxEntries = DefaultMaxDirEntries
	}
	// The three system aliases are symlinks that O_NOFOLLOW would refuse. Only
	// these exact paths are rewritten; any other symlink is still refused.
	switch p {
	case "/etc", "/tmp", "/var":
		p = "/private" + p
	}
	fd, err := unix.Open(p, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, false, err
	}
	f := os.NewFile(uintptr(fd), p)
	defer f.Close()

	names, err := f.Readdirnames(maxEntries + 1)
	if err != nil && !errors.Is(err, io.EOF) {
		return nil, false, err
	}
	truncated := len(names) > maxEntries
	if truncated {
		names = names[:maxEntries]
	}
	sort.Strings(names)
	return names, truncated, nil
}

// ReadXattr reads a bounded extended attribute without following symlinks.
func (h *LiveHost) ReadXattr(p, name string, maxBytes int64) ([]byte, error) {
	if IsPrivacyBlockedPath(p) || IsPrivacyBlockedKey(name) {
		return nil, ErrPrivacyBlocked
	}
	if maxBytes <= 0 {
		maxBytes = DefaultMaxXattrBytes
	}
	sz, err := unix.Lgetxattr(p, name, nil)
	if err != nil {
		return nil, err
	}
	if sz == 0 {
		return nil, nil
	}
	if int64(sz) > maxBytes {
		return nil, fmt.Errorf("xattr %q on %q size %d exceeds %d-byte budget", name, p, sz, maxBytes)
	}
	buf := make([]byte, sz)
	n, err := unix.Lgetxattr(p, name, buf)
	if err != nil {
		return nil, err
	}
	return buf[:n], nil
}

// InspectMachO opens a regular Mach-O binary safely with O_NOFOLLOW and parses
// its headers, dylibs, rpaths, and embedded CodeSignature in pure Go.
func (h *LiveHost) InspectMachO(p string) (MachOSecurityInfo, error) {
	if IsPrivacyBlockedPath(p) {
		return MachOSecurityInfo{}, ErrPrivacyBlocked
	}
	fd, err := unix.Open(p, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
	if err != nil {
		return MachOSecurityInfo{}, err
	}
	f := os.NewFile(uintptr(fd), p)
	defer f.Close()

	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil {
		return MachOSecurityInfo{}, err
	}
	if (st.Mode & unix.S_IFMT) != unix.S_IFREG {
		return MachOSecurityInfo{}, fmt.Errorf("%q is not a regular file", p)
	}
	return InspectMachO(f, st.Size)
}

// Processes enumerates running macOS processes via native KERN_PROC_ALL sysctl
// without spawning `ps` or any subprocess.
func (h *LiveHost) Processes(maxEntries int) ([]ProcessEntry, bool, error) {
	if maxEntries <= 0 {
		maxEntries = DefaultMaxProcesses
	}
	kprocs, err := unix.SysctlKinfoProcSlice("kern.proc.all")
	if err != nil {
		return nil, false, fmt.Errorf("sysctl kern.proc.all: %w", err)
	}
	truncated := len(kprocs) > maxEntries
	n := len(kprocs)
	if truncated {
		n = maxEntries
	}
	out := make([]ProcessEntry, 0, n)
	for i := 0; i < n; i++ {
		kp := kprocs[i]
		exe, _ := procPIDPath(kp.Proc.P_pid)
		out = append(out, ProcessEntry{
			PID:        kp.Proc.P_pid,
			PPID:       kp.Eproc.Ppid,
			UID:        kp.Eproc.Ucred.Uid,
			GID:        kp.Eproc.Pcred.P_rgid,
			Comm:       cStringBytes(kp.Proc.P_comm[:]),
			Executable: exe,
			StartTime:  time.Unix(kp.Proc.P_starttime.Sec, int64(kp.Proc.P_starttime.Usec)*1000).UTC(),
		})
	}
	return out, truncated, nil
}

func listXattrsNoFollow(p string) ([]string, bool) {
	sz, err := unix.Llistxattr(p, nil)
	if err != nil {
		return nil, false
	}
	if sz <= 0 {
		return nil, true
	}
	if sz > DefaultMaxXattrBytes {
		return nil, false
	}
	buf := make([]byte, sz)
	n, err := unix.Llistxattr(p, buf)
	if err != nil {
		return nil, false
	}
	var names []string
	for _, raw := range bytes.Split(buf[:n], []byte{0}) {
		if len(raw) > 0 {
			names = append(names, string(raw))
		}
	}
	sort.Strings(names)
	return names, true
}

func cStringBytes(b []byte) string {
	if idx := bytes.IndexByte(b, 0); idx >= 0 {
		return string(b[:idx])
	}
	return string(b)
}
