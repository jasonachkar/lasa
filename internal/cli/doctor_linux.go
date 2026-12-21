//go:build linux

package cli

import (
	"errors"
	"fmt"
	"os"
	"runtime"
	"strconv"
	"strings"

	"github.com/jasonachkar/lasa/internal/diagnostics"
	"github.com/jasonachkar/lasa/internal/domain"
	linux "github.com/jasonachkar/lasa/internal/platform/linux"
	"golang.org/x/sys/unix"
)

func collectPlatformDoctorChecks() ([]DoctorCheck, string) {
	checks := []DoctorCheck{
		{Name: "platform", Required: true, State: domain.Observed, Detail: runtime.GOOS + "/" + runtime.GOARCH},
		{Name: "privilege", Required: false, State: domain.Observed, Detail: fmt.Sprintf("effective UID %d; no automatic elevation", os.Geteuid())},
	}
	proc := linux.FS{Root: "/proc", Limit: 1 << 20}
	checks = append(checks, openat2Check(), environmentCheck(proc))
	pid := strconv.Itoa(os.Getpid())
	for _, x := range []struct {
		name, path string
		required   bool
	}{{"procfs", pid + "/stat", true}, {"process_security", pid + "/status", true}, {"socket_visibility", pid + "/net/tcp", true}, {"mount_visibility", pid + "/mountinfo", false}, {"boot_identity", "sys/kernel/random/boot_id", true}} {
		item := DoctorCheck{Name: x.name, Required: x.required, State: domain.Observed, Detail: "readable: /proc/" + x.path}
		_, e := proc.Read(x.path)
		if e != nil {
			item.State = domain.Unknown
			d := diagnostics.New("doctor", "read", x.path, e)
			item.Diagnostic = &d
			item.Detail = d.Cause
		}
		checks = append(checks, item)
	}
	for _, x := range []struct{ name, path, code string }{{"ebpf_btf", "kernel/btf/vmlinux", "BTF_UNAVAILABLE"}, {"ebpf_tracepoints", "kernel/tracing/events/sched/sched_process_exec/format", "TRACEPOINT_UNAVAILABLE"}} {
		sys := linux.FS{Root: "/sys", Limit: 4096}
		h, e := linux.Open(sys.Root, x.path, 0)
		item := DoctorCheck{Name: x.name, State: domain.Observed, Detail: "optional sensor metadata visible"}
		if e != nil {
			item.State = domain.Unknown
			d := diagnostics.New("doctor", "open", sys.Root+"/"+x.path, e)
			d.Code = x.code
			d.Remediation = "Optional eBPF needs host BTF and tracefs visibility plus authorized BPF/perf permissions. Static scans remain available."
			item.Diagnostic = &d
			item.Detail = d.Cause
		} else {
			_ = h.Close()
		}
		checks = append(checks, item)
	}
	return checks, "BTF visibility alone does not prove BPF load, attachment, or event delivery. Container views and hidepid may conceal other processes."
}

// openat2Check probes the constrained path resolution every collector uses.
func openat2Check() DoctorCheck {
	item := DoctorCheck{Name: "openat2", Required: true, State: domain.Observed, Detail: "constrained path resolution (RESOLVE_BENEATH, RESOLVE_NO_SYMLINKS) is available"}
	h, e := linux.Open("/", "proc", unix.O_PATH|unix.O_DIRECTORY)
	if e == nil {
		_ = h.Close()
		return item
	}
	d := diagnostics.New("doctor", "openat2", "/proc", e)
	if errors.Is(e, unix.ENOSYS) || errors.Is(e, unix.EPERM) {
		d.Code = "HOST_UNSUPPORTED"
		d.Cause = "openat2 is unavailable (" + e.Error() + "); it requires Linux 5.6+ and a syscall policy that allows it"
		d.Remediation = "Use a supported kernel, or allow openat2 in the container or seccomp policy. LASA has no unsafe fallback."
	}
	item.State, item.Detail, item.Diagnostic = domain.Unknown, d.Cause, &d
	return item
}

func environmentCheck(proc linux.FS) DoctorCheck {
	osrelease, _ := proc.Read("sys/kernel/osrelease")
	_, wslInterop := proc.Read("sys/fs/binfmt_misc/WSLInterop")
	exists := func(path string) bool {
		h, e := linux.Open("/", path, unix.O_PATH)
		if e == nil {
			_ = h.Close()
		}
		return e == nil
	}
	name, notes := classifyEnvironment(strings.TrimSpace(string(osrelease)), wslInterop == nil, exists(".dockerenv"), exists("run/.containerenv"))
	return DoctorCheck{Name: "environment", State: domain.Observed, Detail: name + notes}
}
