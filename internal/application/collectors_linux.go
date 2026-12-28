//go:build linux

package application

import (
	"context"
	"errors"
	"fmt"
	"os"
	"runtime"
	"strconv"
	"strings"
	"syscall"

	"github.com/jasonachkar/lasa/internal/collector"
	"github.com/jasonachkar/lasa/internal/collector/anomalies"
	"github.com/jasonachkar/lasa/internal/collector/auth"
	"github.com/jasonachkar/lasa/internal/collector/cloud"
	"github.com/jasonachkar/lasa/internal/collector/credentials"
	"github.com/jasonachkar/lasa/internal/collector/desktop"
	sensor "github.com/jasonachkar/lasa/internal/collector/ebpf"
	"github.com/jasonachkar/lasa/internal/collector/filesystem"
	"github.com/jasonachkar/lasa/internal/collector/firewall"
	"github.com/jasonachkar/lasa/internal/collector/hardening"
	"github.com/jasonachkar/lasa/internal/collector/identity"
	"github.com/jasonachkar/lasa/internal/collector/integrity"
	"github.com/jasonachkar/lasa/internal/collector/kernel"
	"github.com/jasonachkar/lasa/internal/collector/logging"
	"github.com/jasonachkar/lasa/internal/collector/mac"
	"github.com/jasonachkar/lasa/internal/collector/network"
	"github.com/jasonachkar/lasa/internal/collector/packages"
	"github.com/jasonachkar/lasa/internal/collector/platform"
	"github.com/jasonachkar/lasa/internal/collector/process"
	"github.com/jasonachkar/lasa/internal/collector/services"
	"github.com/jasonachkar/lasa/internal/collector/ssh"
	"github.com/jasonachkar/lasa/internal/collector/storage"
	"github.com/jasonachkar/lasa/internal/collector/sudo"
	"github.com/jasonachkar/lasa/internal/collector/workloads"
	"github.com/jasonachkar/lasa/internal/config"
	"github.com/jasonachkar/lasa/internal/diagnostics"
	"github.com/jasonachkar/lasa/internal/domain"
	linux "github.com/jasonachkar/lasa/internal/platform/linux"
	"github.com/jasonachkar/lasa/internal/rules"
)

func platformEngine(c config.Config, pack []rules.Rule) (Engine, error) {
	return Linux(c, pack)
}

func Linux(c config.Config, pack []rules.Rule) (Engine, error) {
	if runtime.GOOS != "linux" || (runtime.GOARCH != "amd64" && runtime.GOARCH != "arm64") {
		return Engine{}, fmt.Errorf("HOST_UNSUPPORTED: LASA requires Linux AMD64 or ARM64")
	}
	if e := c.Validate(); e != nil {
		return Engine{}, e
	}
	if c.OfflineRoot != "" {
		return OfflineRootEngine(c, pack)
	}
	if c.Profile == "deep" && os.Geteuid() != 0 {
		return Engine{}, fmt.Errorf("PERMISSION_DENIED: deep profile requires an explicitly authorized effective UID 0; scanner does not elevate")
	}
	proc := linux.FS{Root: c.Proc, Limit: c.MaxRead}
	sys := linux.FS{Root: "/sys", Limit: c.MaxRead}
	selfStat := strconv.Itoa(os.Getpid()) + "/stat"
	if _, err := proc.Read(selfStat); err != nil {
		d := diagnostics.New("host", "read_procfs", linux.Source(proc, selfStat), err)
		d.Code = "PROC_UNAVAILABLE"
		d.Recoverable = false
		if errors.Is(err, os.ErrPermission) {
			d.Code = "PROC_RESTRICTED"
		}
		if errors.Is(err, syscall.ENOSYS) {
			d.Code = "HOST_UNSUPPORTED"
			d.Requirement = "Linux openat2 allowed by the kernel and syscall policy"
			d.Remediation = "Use a supported Linux kernel and an authorized syscall policy that permits constrained metadata access."
		}
		return Engine{}, d
	}
	host, ds := hostInfo(proc, c.Profile)
	if host.BootID == "" {
		d := diagnostics.New("host", "identify_boot", linux.Source(proc, "sys/kernel/random/boot_id"), fmt.Errorf("boot identity is unavailable; reliable process execution identity cannot be established"))
		d.Code = "PROC_UNAVAILABLE"
		d.Recoverable = false
		return Engine{}, d
	}
	root := linux.FS{Root: "/", Limit: c.MaxRead}
	pkgRoot := linux.FS{Root: "/", Limit: 16 << 20}
	e := Engine{Host: host, Rules: pack, Diagnostics: ds, AssessControls: true}
	e.Stages = []Stage{func(*domain.Snapshot) []collector.Collector {
		sources := []collector.Collector{
			process.Collector{FS: proc, Config: c, Host: host},
			tracked(root, func(root linux.Reader) collector.Collector {
				return platform.Collector{Root: root, Proc: proc, Sys: sys, HostID: host.ID}
			}),
			tracked(root, func(root linux.Reader) collector.Collector {
				return kernel.Collector{Proc: proc, Sys: sys, Root: root, HostID: host.ID}
			}),
			tracked(root, func(root linux.Reader) collector.Collector { return auth.Collector{Root: root, HostID: host.ID} }),
			tracked(root, func(root linux.Reader) collector.Collector { return sudo.Collector{Root: root, HostID: host.ID} }),
			tracked(root, func(root linux.Reader) collector.Collector {
				return packages.Collector{Root: root, PkgRoot: pkgRoot, RootPath: "/", HostID: host.ID}
			}),
			tracked(root, func(root linux.Reader) collector.Collector {
				return storage.Collector{Root: root, RootPath: "/", HostID: host.ID}
			}),
			tracked(root, func(root linux.Reader) collector.Collector {
				return credentials.Collector{Root: root, RootPath: "/", HostID: host.ID}
			}),
			tracked(root, func(root linux.Reader) collector.Collector {
				return cloud.Collector{Root: root, Sys: sys, HostID: host.ID}
			}),
			tracked(root, func(root linux.Reader) collector.Collector {
				return hardening.Collector{Root: root, Proc: proc, RootPath: "/", HostID: host.ID}
			}),
			tracked(root, func(root linux.Reader) collector.Collector {
				return hardening.V4Collector{Root: root, Proc: proc, Sys: sys, RootPath: "/", HostID: host.ID}
			}),
			tracked(root, func(root linux.Reader) collector.Collector {
				return integrity.Collector{Root: root, BinaryRoot: pkgRoot, RootPath: "/", BaselinePath: c.IntegrityBaseline, HostID: host.ID}
			}),
		}
		if c.Profile == "sensor" {
			sources = append(sources, sensor.Collector{Duration: c.SensorDuration, MaxEvents: 4096, BootID: host.BootID})
		}
		return sources
	}, func(s *domain.Snapshot) []collector.Collector {
		return []collector.Collector{
			network.Collector{FS: proc, Processes: s.Processes, Host: host},
			identity.Collector{FS: proc, Processes: s.Processes, Host: host},
			tracked(root, func(root linux.Reader) collector.Collector {
				return ssh.Collector{Root: root, Processes: s.Processes, HostID: host.ID}
			}),
			tracked(root, func(root linux.Reader) collector.Collector {
				return services.Collector{Root: root, RootPath: "/", HostID: host.ID}
			}),
			tracked(root, func(root linux.Reader) collector.Collector {
				return logging.Collector{Root: root, RootPath: "/", Processes: s.Processes, HostID: host.ID}
			}),
		}
	}, func(s *domain.Snapshot) []collector.Collector {
		return []collector.Collector{
			filesystem.Collector{Config: c, HostID: host.ID},
			tracked(root, func(root linux.Reader) collector.Collector {
				return firewall.Collector{Root: root, Proc: proc, Processes: s.Processes, Sockets: s.Sockets, HostID: host.ID}
			}),
			tracked(root, func(root linux.Reader) collector.Collector {
				return mac.Collector{Root: root, Processes: s.Processes, Sockets: s.Sockets, HostID: host.ID}
			}),
			tracked(root, func(root linux.Reader) collector.Collector {
				return workloads.Collector{Root: root, Inventory: workloads.NewPresenceInventory(s), Processes: s.Processes, Sockets: s.Sockets, HostID: host.ID}
			}),
			tracked(root, func(root linux.Reader) collector.Collector {
				return desktop.Collector{Root: root, Processes: s.Processes, HostID: host.ID}
			}),
			tracked(root, func(root linux.Reader) collector.Collector {
				return anomalies.Collector{Root: root, RootPath: "/", Processes: s.Processes, HostID: host.ID}
			}),
		}
	}}
	return e, nil
}

// OfflineRootEngine builds a strictly read-only, non-executing scan engine
// scoped to an offline Linux rootfs directory (e.g., extracted container image
// or mounted VM disk). Live /proc, /sys, and Netlink probes are intentionally
// omitted so runtime-only controls honestly remain UNKNOWN.
func OfflineRootEngine(c config.Config, pack []rules.Rule) (Engine, error) {
	root := linux.FS{Root: c.OfflineRoot, Limit: c.MaxRead}
	pkgRoot := linux.FS{Root: c.OfflineRoot, Limit: 16 << 20}
	host := domain.Host{
		ID:           domain.Hash("lasa.offline-root/v1", c.OfflineRoot),
		OS:           "linux",
		Architecture: runtime.GOARCH,
		Scope:        "Offline rootfs scan (" + c.OfflineRoot + "): static configuration, packages, integrity, credentials, and workloads only; live kernel/process/netlink state not assessed.",
	}
	e := Engine{Host: host, Rules: pack, AssessControls: true}
	e.Stages = []Stage{func(*domain.Snapshot) []collector.Collector {
		return []collector.Collector{
			tracked(root, func(root linux.Reader) collector.Collector { return auth.Collector{Root: root, HostID: host.ID} }),
			tracked(root, func(root linux.Reader) collector.Collector { return sudo.Collector{Root: root, HostID: host.ID} }),
			tracked(root, func(root linux.Reader) collector.Collector { return ssh.Collector{Root: root, HostID: host.ID} }),
			tracked(root, func(root linux.Reader) collector.Collector {
				return packages.Collector{Root: root, PkgRoot: pkgRoot, RootPath: c.OfflineRoot, HostID: host.ID}
			}),
			tracked(root, func(root linux.Reader) collector.Collector {
				return integrity.Collector{Root: root, BinaryRoot: pkgRoot, RootPath: c.OfflineRoot, BaselinePath: c.IntegrityBaseline, HostID: host.ID}
			}),
			tracked(root, func(root linux.Reader) collector.Collector {
				return services.Collector{Root: root, RootPath: c.OfflineRoot, HostID: host.ID}
			}),
			tracked(root, func(root linux.Reader) collector.Collector {
				return logging.Collector{Root: root, RootPath: c.OfflineRoot, HostID: host.ID}
			}),
			tracked(root, func(root linux.Reader) collector.Collector {
				return storage.Collector{Root: root, RootPath: c.OfflineRoot, HostID: host.ID}
			}),
			tracked(root, func(root linux.Reader) collector.Collector {
				return credentials.Collector{Root: root, RootPath: c.OfflineRoot, HostID: host.ID}
			}),
			tracked(root, func(root linux.Reader) collector.Collector { return workloads.Collector{Root: root, HostID: host.ID} }),
			tracked(root, func(root linux.Reader) collector.Collector { return cloud.Collector{Root: root, HostID: host.ID} }),
			tracked(root, func(root linux.Reader) collector.Collector {
				return hardening.Collector{Root: root, RootPath: c.OfflineRoot, HostID: host.ID}
			}),
			tracked(root, func(root linux.Reader) collector.Collector { return desktop.Collector{Root: root, HostID: host.ID} }),
			tracked(root, func(root linux.Reader) collector.Collector {
				return anomalies.Collector{Root: root, RootPath: c.OfflineRoot, HostID: host.ID}
			}),
		}
	}}
	return e, nil
}
func hostInfo(proc linux.Reader, profile string) (domain.Host, []domain.Diagnostic) {
	h := domain.Host{OS: runtime.GOOS, Architecture: runtime.GOARCH, Scope: "Visible process and network namespaces; scoped file metadata. Host boundary and upstream reachability are not assumed."}
	switch profile {
	case "container":
		h.Scope = "Container-view scan: only namespaces and mounted metadata visible to this process; no claim of full host visibility."
	case "deep":
		h.Scope = "Elevated deep-profile scan (euid 0): expanded process, descriptor and privileged metadata budgets within visible namespaces. Host boundary and upstream reachability are not assumed."
	}
	var ds []domain.Diagnostic
	read := func(path string) string {
		b, e := proc.Read(path)
		if e != nil {
			ds = append(ds, diagnostics.New("host", "read_metadata", path, e))
			return ""
		}
		return strings.TrimSpace(string(b))
	}
	h.BootID = read("sys/kernel/random/boot_id")
	h.Kernel = read("sys/kernel/osrelease")
	system := linux.FS{Root: "/", Limit: 4096}
	machine, e := system.Read("etc/machine-id")
	if e != nil {
		machine, e = system.Read("var/lib/dbus/machine-id")
	}
	if e != nil || len(strings.TrimSpace(string(machine))) < 16 {
		ds = append(ds, diagnostics.New("host", "read_identity", "machine-id", fmt.Errorf("stable machine identity unavailable; boot-scoped fallback used")))
		machine = []byte(h.BootID)
	}
	h.ID = domain.Hash("lasa.host/v1", strings.TrimSpace(string(machine)))
	for _, path := range []string{"usr/lib/os-release", "etc/os-release"} {
		b, e := system.Read(path)
		if e == nil {
			for _, line := range strings.Split(string(b), "\n") {
				if k, v, ok := strings.Cut(line, "="); ok && k == "PRETTY_NAME" {
					h.Distribution = strings.Trim(v, "\"")
				}
			}
			break
		}
	}
	for _, ns := range []struct {
		name string
		dest *string
	}{{"pid", &h.PIDNamespace}, {"user", &h.UserNamespace}, {"net", &h.NetworkNamespace}, {"mnt", &h.MountNamespace}} {
		s, e := proc.Readlink(strconv.Itoa(os.Getpid()) + "/ns/" + ns.name)
		if e != nil {
			ds = append(ds, diagnostics.New("host", "read_namespace", ns.name, e))
		} else {
			*ns.dest = s
		}
	}
	return h, ds
}

// gapCollector gives one collector its own record of unread paths.
type gapCollector struct {
	collector.Collector
	gaps *linux.Gaps
}

func tracked(root linux.FS, build func(linux.Reader) collector.Collector) collector.Collector {
	gaps := &linux.Gaps{FS: root}
	return gapCollector{build(gaps), gaps}
}

func (c gapCollector) Collect(ctx context.Context) domain.Batch {
	batch := c.Collector.Collect(ctx)
	markPartial(batch.Observations, c.gaps.Missed())
	return batch
}
