//go:build linux

package ebpf

import (
	"os"
	"strings"

	bpf "github.com/cilium/ebpf"
	"github.com/cilium/ebpf/btf"
	"github.com/cilium/ebpf/features"
)

// SensorCapabilities reports exact kernel compatibility, BTF/CO-RE readiness,
// tracefs visibility, privilege scope, and per-event support without loading
// BPF programs during ordinary scans.
type SensorCapabilities struct {
	KernelRelease       string   `json:"kernel_release,omitempty"`
	BTFAvailable        bool     `json:"btf_available"`
	COREApplicable      bool     `json:"core_applicable"`
	TracepointSupported bool     `json:"tracepoint_supported"`
	RingBufSupported    bool     `json:"ringbuf_supported"`
	TracefsAvailable    bool     `json:"tracefs_available"`
	EffectiveUID        int      `json:"effective_uid"`
	RequiredPrivileges  []string `json:"required_privileges"`
	SupportedEventKinds []string `json:"supported_event_kinds"`
	Limitations         []string `json:"limitations,omitempty"`
}

// ProbeCapabilities performs a read-only kernel feature and BTF compatibility
// probe so unsupported kernels or missing privileges are reported explicitly
// rather than failing silently.
func ProbeCapabilities() SensorCapabilities {
	cap := SensorCapabilities{
		EffectiveUID: os.Geteuid(),
		RequiredPrivileges: []string{
			"CAP_BPF and CAP_PERFMON (or CAP_SYS_ADMIN on older kernels) in initial user namespace",
		},
		SupportedEventKinds: []string{
			"process_exec",
			"connect_attempt",
			"bind_attempt",
			"accepted_connection",
			"unshare_succeeded",
		},
	}
	if raw, err := os.ReadFile("/proc/sys/kernel/osrelease"); err == nil {
		cap.KernelRelease = strings.TrimSpace(string(raw))
	}
	if _, err := os.Stat("/sys/kernel/btf/vmlinux"); err == nil {
		if _, berr := btf.LoadKernelSpec(); berr == nil {
			cap.BTFAvailable = true
			cap.COREApplicable = true
		} else {
			cap.Limitations = append(cap.Limitations, "BTF file exists but failed to load: "+berr.Error())
		}
	} else {
		cap.Limitations = append(cap.Limitations, "/sys/kernel/btf/vmlinux unavailable; CO-RE eBPF sensor cannot load")
	}
	if err := features.HaveProgramType(bpf.TracePoint); err == nil {
		cap.TracepointSupported = true
	} else {
		cap.Limitations = append(cap.Limitations, "BPF tracepoint programs unavailable: "+err.Error())
	}
	if err := features.HaveMapType(bpf.RingBuf); err == nil {
		cap.RingBufSupported = true
	} else {
		cap.Limitations = append(cap.Limitations, "BPF ringbuf maps unavailable: "+err.Error())
	}
	for _, tf := range []string{"/sys/kernel/tracing/events", "/sys/kernel/debug/tracing/events"} {
		if _, err := os.Stat(tf); err == nil {
			cap.TracefsAvailable = true
			break
		}
	}
	if !cap.TracefsAvailable {
		cap.Limitations = append(cap.Limitations, "tracefs not mounted or unreadable at /sys/kernel/tracing")
	}
	if cap.EffectiveUID != 0 {
		cap.Limitations = append(cap.Limitations, "running unprivileged (euid != 0); privileged attachment requires explicit CAP_BPF/CAP_PERFMON authorization")
	}
	return cap
}
