package cli

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"runtime"
	"strconv"
	"strings"
	"time"

	"github.com/jasonachkar/lasa/internal/diagnostics"
	"github.com/jasonachkar/lasa/internal/domain"
	linux "github.com/jasonachkar/lasa/internal/platform/linux"
	"github.com/jasonachkar/lasa/internal/report"
	"github.com/spf13/cobra"
	"golang.org/x/sys/unix"
)

type DoctorCheck struct {
	Name       string             `json:"name"`
	Required   bool               `json:"required"`
	State      domain.State       `json:"state"`
	Detail     string             `json:"detail"`
	Diagnostic *domain.Diagnostic `json:"diagnostic,omitempty"`
}

func doctorCommand() *cobra.Command {
	var format string
	returnCommand := &cobra.Command{Use: "doctor", Short: "Inspect static scan visibility and optional sensor prerequisites", Args: cobra.NoArgs, RunE: func(c *cobra.Command, _ []string) error {
		if format != "json" && format != "terminal" {
			return failure("CONFIG_INVALID", "validate", "--format", fmt.Errorf("unsupported format %q; use terminal or json", format))
		}
		checks := []DoctorCheck{{Name: "platform", Required: true, State: domain.Observed, Detail: runtime.GOOS + "/" + runtime.GOARCH}, {Name: "privilege", Required: false, State: domain.Observed, Detail: fmt.Sprintf("effective UID %d; no automatic elevation", os.Geteuid())}}
		if runtime.GOOS != "linux" {
			checks[0].State = domain.NotApplicable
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
		for i := range checks {
			if d := checks[i].Diagnostic; d != nil {
				d.Impact = doctorImpact(checks[i])
			}
		}
		requiredOK := true
		for _, check := range checks {
			if check.Required && check.State != domain.Observed {
				requiredOK = false
			}
		}
		if format == "json" {
			raw, e := json.MarshalIndent(map[string]any{"schema": "lasa.doctor/v1", "at": time.Now().UTC(), "static_prerequisites_available": requiredOK, "checks": checks}, "", "  ")
			if e != nil {
				return e
			}
			if e = write(c, raw, ""); e != nil {
				return e
			}
		} else if interactive(c) {
			var reqRows, optRows [][]string
			var fixes []report.TerminalItem
			for _, check := range checks {
				row := []string{strings.ReplaceAll(check.Name, "_", " "), doctorStatus(check), check.Detail}
				if check.Required {
					reqRows = append(reqRows, row)
				} else {
					optRows = append(optRows, row)
				}
				if d := check.Diagnostic; d != nil && d.Remediation != "" {
					fixes = append(fixes, report.TerminalItem{
						Status: doctorStatus(check),
						Title:  strings.ReplaceAll(check.Name, "_", " "),
						Detail: d.Remediation,
					})
				}
			}
			summary := "Static scan prerequisites are available."
			if !requiredOK {
				summary = "Some required checks could not be completed."
			}
			sections := []report.TerminalSection{
				{
					Title: "Required prerequisites",
					Table: &report.TerminalTable{Headers: []string{"Check", "Status", "Detail"}, Rows: reqRows, StatusCol: 1},
				},
				{
					Title: "Optional capabilities & environment",
					Table: &report.TerminalTable{Headers: []string{"Capability", "Status", "Detail"}, Rows: optRows, StatusCol: 1},
				},
			}
			if len(fixes) > 0 {
				sections = append(sections, report.TerminalSection{Title: "Actionable fixes", Items: fixes})
			}
			if e := show(c, "Doctor", summary, sections...); e != nil {
				return e
			}
		} else {
			var b strings.Builder
			fmt.Fprintf(&b, "LASA doctor: static prerequisites available=%t\n", requiredOK)
			for _, check := range checks {
				fmt.Fprintf(&b, "%s required=%t state=%s: %s\n", check.Name, check.Required, check.State, report.Safe(check.Detail))
				if d := check.Diagnostic; d != nil {
					fmt.Fprintf(&b, "  %s: %s [%s %s]\n", report.Safe(d.Code), report.Safe(d.Cause), report.Safe(d.Operation), report.Safe(d.Target))
					fmt.Fprintf(&b, "  affects: %s\n", report.Safe(d.Impact))
					if d.Remediation != "" {
						fmt.Fprintf(&b, "  hint: %s\n", report.Safe(d.Remediation))
					}
				}
			}
			b.WriteString("BTF visibility alone does not prove BPF load, attachment, or event delivery. Container views and hidepid may conceal other processes.\n")
			if e := write(c, []byte(b.String()), ""); e != nil {
				return e
			}
		}
		if !requiredOK {
			return &ExitError{2, nil}
		}
		return nil
	}}
	returnCommand.Flags().StringVar(&format, "format", "terminal", "terminal or json")
	return returnCommand
}

func doctorStatus(check DoctorCheck) string {
	if check.Diagnostic != nil && check.Diagnostic.Code == "HOST_UNSUPPORTED" {
		return "UNSUPPORTED"
	}
	switch check.State {
	case domain.Observed:
		return "PASS"
	case domain.NotObserved:
		return "FAIL"
	case domain.NotApplicable:
		return "UNSUPPORTED"
	default:
		return "UNAVAILABLE"
	}
}

// openat2Check probes the constrained path resolution every collector uses.
// A kernel or seccomp policy without openat2 cannot run a scan safely, and
// LASA has no path-following fallback.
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

// environmentCheck reports execution environments whose visibility differs
// from a native host. It is informational and never fails doctor.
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

func classifyEnvironment(osrelease string, wslInterop, dockerenv, containerenv bool) (string, string) {
	lower := strings.ToLower(osrelease)
	switch {
	case strings.Contains(lower, "microsoft") || strings.Contains(lower, "wsl") || wslInterop:
		return "WSL2 (" + osrelease + ")", "; Windows processes and listeners are not visible; with NAT networking, listeners on all addresses can be reachable from Windows through localhost forwarding, and with mirrored networking they share the Windows interfaces; securityfs is usually not mounted, so LSM and lockdown controls stay unknown"
	case strings.Contains(lower, "gvisor"):
		return "gVisor sandbox", "; the sandbox kernel presents a partial, emulated view of the host"
	case dockerenv || containerenv:
		return "container", "; results describe the container's view, not the host; use --profile container to record that scope"
	}
	return "native Linux host", ""
}

// doctorImpact states what a failed prerequisite affects. Doctor checks gate
// scanning capabilities, not evidence, so generic evidence wording does not apply.
func doctorImpact(check DoctorCheck) string {
	switch {
	case check.Required:
		return "scans cannot run until this prerequisite is available"
	case strings.HasPrefix(check.Name, "ebpf_"):
		return "only --profile sensor; static scans are unaffected"
	case check.Name == "mount_visibility":
		return "mount and read-only context in reports will be unknown"
	}
	return "optional context only; scans still run"
}
