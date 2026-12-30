//go:build linux

package kernel

import (
	"context"
	"errors"
	"os"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/jasonachkar/lasa/internal/collector"
	"github.com/jasonachkar/lasa/internal/diagnostics"
	"github.com/jasonachkar/lasa/internal/domain"
	linux "github.com/jasonachkar/lasa/internal/platform/linux"
)

type Collector struct {
	Proc   linux.Reader
	Sys    linux.Reader
	Root   linux.Reader // optional: for persistent /etc/sysctl.conf & /etc/sysctl.d/*.conf
	HostID string
}

// control is an allowlisted kernel setting. A missing control is only treated
// as absent from this kernel when its witness directory is visible and
// populated: then the kernel interface was enumerable and simply does not
// provide the control (for example SELinux on an AppArmor host). Without that
// witness, for example when securityfs is not mounted, absence stays unknown.
type control struct {
	path    string
	key     string // normalized host observation key (e.g. "kernel.randomize_va_space")
	sys     bool
	witness string
	feature string
}

var controls = []control{
	// Core kernel memory, pointer, log, ptrace, BPF, namespace, and filesystem protections
	{"sys/kernel/randomize_va_space", "kernel.randomize_va_space", false, "sys/kernel", "ASLR"},
	{"sys/kernel/yama/ptrace_scope", "kernel.yama.ptrace_scope", false, "sys/kernel", "Yama LSM"},
	{"sys/kernel/kptr_restrict", "kernel.kptr_restrict", false, "sys/kernel", "kptr_restrict"},
	{"sys/kernel/dmesg_restrict", "kernel.dmesg_restrict", false, "sys/kernel", "dmesg_restrict"},
	{"sys/kernel/unprivileged_bpf_disabled", "kernel.unprivileged_bpf_disabled", false, "sys/kernel", "BPF syscall"},
	{"sys/kernel/unprivileged_userns_clone", "kernel.unprivileged_userns_clone", false, "sys/kernel", "Debian unprivileged_userns_clone"},
	{"sys/user/max_user_namespaces", "user.max_user_namespaces", false, "sys/user", "user namespaces"},
	{"sys/net/core/bpf_jit_harden", "net.core.bpf_jit_harden", false, "sys/net/core", "BPF JIT hardening"},
	{"sys/fs/protected_symlinks", "fs.protected_symlinks", false, "sys/fs", "protected symlinks"},
	{"sys/fs/protected_hardlinks", "fs.protected_hardlinks", false, "sys/fs", "protected hardlinks"},
	{"sys/fs/protected_fifos", "fs.protected_fifos", false, "sys/fs", "protected FIFOs"},
	{"sys/fs/protected_regular", "fs.protected_regular", false, "sys/fs", "protected regular files"},
	{"sys/fs/suid_dumpable", "fs.suid_dumpable", false, "sys/fs", "SUID core dump protection"},
	{"sys/kernel/core_pattern", "kernel.core_pattern", false, "sys/kernel", "core dump pattern"},
	{"sys/kernel/modules_disabled", "kernel.modules_disabled", false, "sys/kernel", "kernel module loading lock"},
	{"sys/kernel/kexec_load_disabled", "kernel.kexec_load_disabled", false, "sys/kernel", "kexec restriction"},
	{"sys/vm/mmap_min_addr", "vm.mmap_min_addr", false, "sys/vm", "mmap_min_addr"},
	{"sys/kernel/perf_event_paranoid", "kernel.perf_event_paranoid", false, "sys/kernel", "perf_event_paranoid"},
	{"sys/kernel/sysrq", "kernel.sysrq", false, "sys/kernel", "Magic SysRq"},
	{"sys/kernel/panic_on_oops", "kernel.panic_on_oops", false, "sys/kernel", "panic_on_oops"},
	{"sys/vm/unprivileged_userfaultfd", "vm.unprivileged_userfaultfd", false, "sys/vm", "unprivileged userfaultfd"},
	{"sys/kernel/io_uring_disabled", "kernel.io_uring_disabled", false, "sys/kernel", "io_uring restriction"},
	{"sys/dev/tty/ldisc_autoload", "dev.tty.ldisc_autoload", false, "sys/dev", "TTY line discipline autoload"},
	{"sys/kernel/ctrl-alt-del", "kernel.ctrl-alt-del", false, "sys/kernel", "Ctrl-Alt-Del reboot"},
	{"sys/kernel/panic", "kernel.panic", false, "sys/kernel", "panic reboot timer"},
	{"sys/kernel/core_uses_pid", "kernel.core_uses_pid", false, "sys/kernel", "core dump PID suffix"},
	{"sys/kernel/ftrace_enabled", "kernel.ftrace_enabled", false, "sys/kernel", "kernel ftrace"},
	{"sys/kernel/bpf_stats_enabled", "kernel.bpf_stats_enabled", false, "sys/kernel", "BPF statistics"},
	{"sys/abi/vsyscall32", "abi.vsyscall32", false, "sys/abi", "legacy 32-bit vsyscall"},
	{"sys/kernel/apparmor_restrict_unprivileged_userns", "kernel.apparmor_restrict_unprivileged_userns", false, "sys/kernel", "AppArmor unprivileged userns restriction"},
	{"sys/kernel/apparmor_restrict_unprivileged_unconfined", "kernel.apparmor_restrict_unprivileged_unconfined", false, "sys/kernel", "AppArmor unconfined userns restriction"},
	{"sys/kernel/apparmor_restrict_unprivileged_io_uring", "kernel.apparmor_restrict_unprivileged_io_uring", false, "sys/kernel", "AppArmor unprivileged io_uring restriction"},
	{"sys/dev/tty/legacy_tiocsti", "dev.tty.legacy_tiocsti", false, "sys/dev", "legacy TIOCSTI terminal injection"},

	// Network stack hardening sysctls
	{"sys/net/ipv4/ip_forward", "net.ipv4.ip_forward", false, "sys/net/ipv4", "IPv4 forwarding"},
	{"sys/net/ipv6/conf/all/forwarding", "net.ipv6.conf.all.forwarding", false, "sys/net", "IPv6 forwarding"},
	{"sys/net/ipv4/conf/all/accept_source_route", "net.ipv4.conf.all.accept_source_route", false, "sys/net/ipv4/conf/all", "IPv4 source routing"},
	{"sys/net/ipv4/conf/default/accept_source_route", "net.ipv4.conf.default.accept_source_route", false, "sys/net/ipv4/conf/default", "IPv4 default source routing"},
	{"sys/net/ipv6/conf/all/accept_source_route", "net.ipv6.conf.all.accept_source_route", false, "sys/net", "IPv6 source routing"},
	{"sys/net/ipv4/conf/all/accept_redirects", "net.ipv4.conf.all.accept_redirects", false, "sys/net/ipv4/conf/all", "IPv4 ICMP redirects"},
	{"sys/net/ipv4/conf/default/accept_redirects", "net.ipv4.conf.default.accept_redirects", false, "sys/net/ipv4/conf/default", "IPv4 default ICMP redirects"},
	{"sys/net/ipv6/conf/all/accept_redirects", "net.ipv6.conf.all.accept_redirects", false, "sys/net", "IPv6 ICMP redirects"},
	{"sys/net/ipv4/conf/all/secure_redirects", "net.ipv4.conf.all.secure_redirects", false, "sys/net/ipv4/conf/all", "IPv4 secure redirects"},
	{"sys/net/ipv4/conf/default/secure_redirects", "net.ipv4.conf.default.secure_redirects", false, "sys/net/ipv4/conf/default", "IPv4 default secure redirects"},
	{"sys/net/ipv4/conf/all/send_redirects", "net.ipv4.conf.all.send_redirects", false, "sys/net/ipv4/conf/all", "IPv4 send redirects"},
	{"sys/net/ipv4/conf/default/send_redirects", "net.ipv4.conf.default.send_redirects", false, "sys/net/ipv4/conf/default", "IPv4 default send redirects"},
	{"sys/net/ipv4/conf/all/rp_filter", "net.ipv4.conf.all.rp_filter", false, "sys/net/ipv4/conf/all", "IPv4 reverse path filtering"},
	{"sys/net/ipv4/conf/default/rp_filter", "net.ipv4.conf.default.rp_filter", false, "sys/net/ipv4/conf/default", "IPv4 default rp_filter"},
	{"sys/net/ipv4/tcp_syncookies", "net.ipv4.tcp_syncookies", false, "sys/net/ipv4", "TCP SYN cookies"},
	{"sys/net/ipv4/icmp_echo_ignore_broadcasts", "net.ipv4.icmp_echo_ignore_broadcasts", false, "sys/net/ipv4", "ICMP broadcast ignore"},
	{"sys/net/ipv4/icmp_ignore_bogus_error_responses", "net.ipv4.icmp_ignore_bogus_error_responses", false, "sys/net/ipv4", "ICMP bogus error ignore"},
	{"sys/net/ipv4/conf/all/log_martians", "net.ipv4.conf.all.log_martians", false, "sys/net/ipv4/conf/all", "martian packet logging"},
	{"sys/net/ipv4/conf/default/log_martians", "net.ipv4.conf.default.log_martians", false, "sys/net/ipv4/conf/default", "default martian packet logging"},
	{"sys/net/ipv4/tcp_rfc1337", "net.ipv4.tcp_rfc1337", false, "sys/net/ipv4", "TCP RFC 1337 TIME-WAIT assassination protection"},
	{"sys/net/ipv4/conf/all/arp_ignore", "net.ipv4.conf.all.arp_ignore", false, "sys/net/ipv4/conf/all", "IPv4 ARP ignore"},
	{"sys/net/ipv4/conf/all/arp_announce", "net.ipv4.conf.all.arp_announce", false, "sys/net/ipv4/conf/all", "IPv4 ARP announce"},
	{"sys/net/ipv4/conf/all/arp_filter", "net.ipv4.conf.all.arp_filter", false, "sys/net/ipv4/conf/all", "IPv4 ARP filter"},
	{"sys/net/ipv4/conf/all/drop_gratuitous_arp", "net.ipv4.conf.all.drop_gratuitous_arp", false, "sys/net/ipv4/conf/all", "IPv4 drop gratuitous ARP"},
	{"sys/net/ipv4/conf/all/shared_media", "net.ipv4.conf.all.shared_media", false, "sys/net/ipv4/conf/all", "IPv4 shared media"},
	{"sys/net/ipv4/conf/all/route_localnet", "net.ipv4.conf.all.route_localnet", false, "sys/net/ipv4/conf/all", "IPv4 route_localnet"},
	{"sys/net/ipv4/conf/default/route_localnet", "net.ipv4.conf.default.route_localnet", false, "sys/net/ipv4/conf/default", "IPv4 default route_localnet"},
	{"sys/net/ipv4/tcp_max_syn_backlog", "net.ipv4.tcp_max_syn_backlog", false, "sys/net/ipv4", "TCP max SYN backlog"},
	{"sys/net/ipv4/tcp_synack_retries", "net.ipv4.tcp_synack_retries", false, "sys/net/ipv4", "TCP SYN-ACK retries"},
	{"sys/net/ipv4/tcp_fin_timeout", "net.ipv4.tcp_fin_timeout", false, "sys/net/ipv4", "TCP FIN timeout"},
	{"sys/net/ipv6/conf/all/accept_ra", "net.ipv6.conf.all.accept_ra", false, "sys/net", "IPv6 router advertisements"},
	{"sys/net/ipv6/conf/default/accept_redirects", "net.ipv6.conf.default.accept_redirects", false, "sys/net", "IPv6 default ICMP redirects"},
	{"sys/net/ipv6/conf/default/accept_source_route", "net.ipv6.conf.default.accept_source_route", false, "sys/net", "IPv6 default source routing"},
	{"sys/net/ipv6/conf/default/accept_ra", "net.ipv6.conf.default.accept_ra", false, "sys/net", "IPv6 default router advertisements"},
	{"sys/net/ipv6/conf/all/accept_ra_defrtr", "net.ipv6.conf.all.accept_ra_defrtr", false, "sys/net", "IPv6 RA default router"},
	{"sys/net/ipv6/conf/all/accept_ra_pinfo", "net.ipv6.conf.all.accept_ra_pinfo", false, "sys/net", "IPv6 RA prefix info"},
	{"sys/net/ipv6/conf/all/accept_ra_rtr_pref", "net.ipv6.conf.all.accept_ra_rtr_pref", false, "sys/net", "IPv6 RA router preference"},
	{"sys/net/ipv6/conf/all/autoconf", "net.ipv6.conf.all.autoconf", false, "sys/net", "IPv6 SLAAC autoconf"},
	{"sys/net/ipv6/conf/default/autoconf", "net.ipv6.conf.default.autoconf", false, "sys/net", "IPv6 default SLAAC autoconf"},
	{"sys/net/ipv6/conf/all/max_addresses", "net.ipv6.conf.all.max_addresses", false, "sys/net", "IPv6 max addresses"},
	{"sys/net/ipv6/conf/all/use_tempaddr", "net.ipv6.conf.all.use_tempaddr", false, "sys/net", "IPv6 privacy extensions"},
	{"sys/net/ipv6/icmp/echo_ignore_anycast", "net.ipv6.icmp.echo_ignore_anycast", false, "sys/net", "IPv6 ICMP anycast ignore"},
	{"sys/net/ipv6/icmp/echo_ignore_multicast", "net.ipv6.icmp.echo_ignore_multicast", false, "sys/net", "IPv6 ICMP multicast ignore"},

	// LSM, lockdown, module signing, and cgroup hierarchy sysfs interfaces
	{"kernel/security/lsm", "kernel.security.lsm", true, "kernel/security", "LSM list"},
	{"kernel/security/lockdown", "kernel.security.lockdown", true, "kernel/security", "lockdown LSM"},
	{"module/apparmor/parameters/enabled", "kernel.apparmor.enabled", true, "module", "AppArmor"},
	{"fs/selinux/enforce", "kernel.selinux.enforce", true, "fs", "SELinux (selinuxfs is only mounted when SELinux is enabled)"},
	{"module/module/parameters/sig_enforce", "kernel.module.sig_enforce", true, "module", "kernel module signature enforcement"},
	{"fs/cgroup/cgroup.controllers", "kernel.cgroup.controllers", true, "fs/cgroup", "unified cgroup v2 hierarchy"},
}

func (c Collector) Descriptor() collector.Descriptor {
	return collector.Descriptor{ID: "kernel", Version: "2", Features: []string{"sysctl hardening", "network sysctl", "sysfs LSM metadata", "CPU vulnerability mitigations", "persistent sysctl drift"}}
}

func (c Collector) Collect(ctx context.Context) (b domain.Batch) {
	b = collector.Begin("kernel", "allowlisted kernel and network sysctl controls, sysfs LSM/mitigation state, and persistent sysctl consistency")
	defer collector.Finish(&b)

	at := time.Now().UTC()
	runtimeValues := map[string]string{}

	for _, x := range controls {
		if ctx.Err() != nil {
			b.Diagnostics = append(b.Diagnostics, diagnostics.New("kernel", "collect", x.path, ctx.Err()))
			b.Coverage.Inconclusive++
			break
		}
		b.Coverage.Attempted++
		reader := c.Proc
		if x.sys {
			reader = c.Sys
		}
		source := linux.Source(reader, x.path)
		raw, e := reader.Read(x.path)
		state := domain.Observed
		value := strings.TrimSpace(string(raw))
		switch {
		case e == nil:
			b.Coverage.Successful++
			if !x.sys {
				runtimeValues[x.key] = value
			}
		case errors.Is(e, os.ErrNotExist) && populated(reader, x.witness):
			state = domain.NotApplicable
			value = ""
			b.Diagnostics = append(b.Diagnostics, diagnostics.Expected(diagnostics.CodeNotSupported, "kernel", "read_control", source,
				"this kernel does not provide "+x.feature,
				"The control does not exist here, so there is no setting to evaluate.",
				"No action is needed; this is a property of the running kernel."))
			b.Coverage.Unsupported++
		default:
			state = domain.Unknown
			d := diagnostics.New("kernel", "read_control", source, e)
			d.Cause = plainCause(e)
			b.Diagnostics = append(b.Diagnostics, d)
			b.Coverage.Inconclusive++
		}
		id := domain.Hash(c.HostID, x.path)
		b.Controls = append(b.Controls, domain.KernelControl{ID: id, Name: x.path, Value: value, State: state, Source: source})
		b.Observations = append(b.Observations, domain.Fact(id, "control.value", value, source, "kernel", state, at))
		// Also attach normalized host-level observation so security controls evaluate cleanly.
		b.Observations = append(b.Observations, domain.Fact(c.HostID, x.key, value, source, "kernel", state, at))
	}

	// CPU vulnerability mitigation status (/sys/devices/system/cpu/vulnerabilities/*)
	if names, _, err := c.Sys.Names("devices/system/cpu/vulnerabilities", 64); err == nil && len(names) > 0 {
		sort.Strings(names)
		vulnerable := []string{}
		mitigated := 0
		for _, name := range names {
			raw, rerr := c.Sys.Read("devices/system/cpu/vulnerabilities/" + name)
			if rerr != nil {
				continue
			}
			val := strings.TrimSpace(string(raw))
			if strings.HasPrefix(strings.ToLower(val), "vulnerable") {
				vulnerable = append(vulnerable, name+": "+val)
			} else {
				mitigated++
			}
		}
		b.Observations = append(b.Observations, domain.Fact(c.HostID, "kernel.cpu_vulns_unmitigated", strconv.Itoa(len(vulnerable)), linux.Source(c.Sys, "devices/system/cpu/vulnerabilities"), "kernel", domain.Observed, at))
		if len(vulnerable) > 0 {
			b.Observations = append(b.Observations, domain.Fact(c.HostID, "kernel.cpu_vulns_detail", strings.Join(vulnerable, "; "), linux.Source(c.Sys, "devices/system/cpu/vulnerabilities"), "kernel", domain.Observed, at))
		}
		b.Observations = append(b.Observations, domain.Fact(c.HostID, "kernel.cpu_vulns_mitigated", strconv.Itoa(mitigated), linux.Source(c.Sys, "devices/system/cpu/vulnerabilities"), "kernel", domain.Observed, at))
	}

	// Persistent sysctl configuration vs runtime drift check
	if c.Root != nil {
		persistent := parsePersistentSysctls(c.Root)
		var conflicts []string
		for key, pVal := range persistent {
			if rVal, ok := runtimeValues[key]; ok && rVal != pVal {
				conflicts = append(conflicts, key+" (runtime="+rVal+" vs persistent="+pVal+")")
			}
		}
		sort.Strings(conflicts)
		b.Observations = append(b.Observations, domain.Fact(c.HostID, "kernel.sysctl_persistent_conflicts", strconv.Itoa(len(conflicts)), "/etc/sysctl.d", "kernel", domain.Observed, at))
		if len(conflicts) > 0 {
			b.Observations = append(b.Observations, domain.Fact(c.HostID, "kernel.sysctl_persistent_conflicts_detail", strings.Join(conflicts, "; "), "/etc/sysctl.d", "kernel", domain.Observed, at))
		}
	}

	c.collectHardeningExtensions(&b, at)

	return b
}

func parsePersistentSysctls(root linux.Reader) map[string]string {
	out := map[string]string{}
	apply := func(raw []byte) {
		for _, line := range strings.Split(string(raw), "\n") {
			s := strings.TrimSpace(line)
			if s == "" || strings.HasPrefix(s, "#") || strings.HasPrefix(s, ";") {
				continue
			}
			k, v, ok := strings.Cut(s, "=")
			if !ok {
				continue
			}
			key := strings.TrimLeft(strings.TrimSpace(k), "-")
			key = strings.ReplaceAll(key, "/", ".")
			val := strings.TrimSpace(stripSysctlInlineComment(v))
			if key != "" {
				out[key] = val
			}
		}
	}
	if raw, err := root.Read("etc/sysctl.conf"); err == nil {
		apply(raw)
	}
	if names, _, err := root.Names("etc/sysctl.d", 64); err == nil {
		sort.Strings(names)
		for _, n := range names {
			if strings.HasPrefix(n, ".") || !strings.HasSuffix(n, ".conf") {
				continue
			}
			if raw, err := root.Read("etc/sysctl.d/" + n); err == nil {
				apply(raw)
			}
		}
	}
	return out
}

// stripSysctlInlineComment strips whitespace-preceded inline '#' or ';' comments
// outside single or double quotes so annotated sysctl entries do not cause false
// runtime-vs-persistent drift conflicts.
func stripSysctlInlineComment(v string) string {
	var quote byte
	escaped := false
	for i := 0; i < len(v); i++ {
		ch := v[i]
		if escaped {
			escaped = false
			continue
		}
		if quote != 0 {
			if ch == '\\' && quote == '"' {
				escaped = true
			} else if ch == quote {
				quote = 0
			}
			continue
		}
		if ch == '"' || ch == '\'' {
			quote = ch
			continue
		}
		if (ch == '#' || ch == ';') && i > 0 && (v[i-1] == ' ' || v[i-1] == '\t') {
			return v[:i]
		}
	}
	return v
}

// populated reports whether a witness directory is visible and non-empty.
func populated(r linux.Reader, dir string) bool {
	names, _, e := r.Names(dir, 1)
	return e == nil && len(names) > 0
}

// plainCause removes scanner-internal descriptor paths (such as
// /proc/self/fd/N used to pin a file) from an error, keeping the errno text.
func plainCause(e error) string {
	var pathError *os.PathError
	if errors.As(e, &pathError) {
		return pathError.Err.Error()
	}
	return e.Error()
}
