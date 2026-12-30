//go:build linux

package kernel

import (
	"context"
	"io/fs"
	"strings"
	"testing"
)

type unavailable struct{}

func (unavailable) Read(string) ([]byte, error)               { return nil, fs.ErrPermission }
func (unavailable) Readlink(string) (string, error)           { return "", fs.ErrPermission }
func (unavailable) Names(string, int) ([]string, bool, error) { return nil, false, fs.ErrPermission }
func TestUnknownControls(t *testing.T) {
	b := (Collector{Proc: unavailable{}, Sys: unavailable{}, HostID: "h"}).Collect(context.Background())
	if b.Coverage.Complete || len(b.Controls) != len(controls) {
		t.Fatalf("controls not represented: got %d want %d", len(b.Controls), len(controls))
	}
	for _, o := range b.Observations {
		if o.State != "unknown" {
			t.Fatal("inaccessible control deemed secure")
		}
	}
}

// fake models a kernel interface: files map to contents and dirs list entries.
type fake struct {
	files map[string]string
	dirs  map[string][]string
	err   map[string]error
}

func (f fake) Read(p string) ([]byte, error) {
	if e, ok := f.err[p]; ok {
		return nil, e
	}
	if v, ok := f.files[p]; ok {
		return []byte(v), nil
	}
	return nil, fs.ErrNotExist
}
func (fake) Readlink(string) (string, error) { return "", fs.ErrNotExist }
func (f fake) Names(p string, limit int) ([]string, bool, error) {
	names, ok := f.dirs[p]
	if !ok {
		return nil, false, fs.ErrNotExist
	}
	return names[:min(limit, len(names))], len(names) > limit, nil
}

func TestAbsentControlsAreNotApplicableOnlyWithVisibleWitness(t *testing.T) {
	proc := fake{
		files: map[string]string{
			"sys/kernel/yama/ptrace_scope": "1\n", "sys/kernel/kptr_restrict": "1", "sys/kernel/dmesg_restrict": "0",
			"sys/kernel/unprivileged_bpf_disabled": "2", "sys/user/max_user_namespaces": "100",
		},
		dirs: map[string][]string{"sys/kernel": {"yama"}, "sys/user": {"max_user_namespaces"}, "sys/net/core": {"somaxconn"}},
		err:  map[string]error{"sys/net/core/bpf_jit_harden": &fs.PathError{Op: "open", Path: "/proc/self/fd/5", Err: fs.ErrPermission}},
	}
	sys := fake{
		files: map[string]string{"module/apparmor/parameters/enabled": "Y", "fs/cgroup/cgroup.controllers": "cpu io"},
		// securityfs is not mounted: the witness exists but is empty.
		dirs: map[string][]string{"kernel/security": {}, "module": {"apparmor"}, "fs": {"cgroup"}, "fs/cgroup": {"cgroup.controllers"}},
	}
	b := (Collector{Proc: proc, Sys: sys, HostID: "h"}).Collect(context.Background())
	states := map[string]string{}
	for _, c := range b.Controls {
		states[c.Name] = string(c.State)
	}
	for name, want := range map[string]string{
		"sys/kernel/unprivileged_userns_clone": "not_applicable", // Debian-only patch absent
		"fs/selinux/enforce":                   "not_applicable", // selinuxfs absent: SELinux disabled
		"kernel/security/lsm":                  "unknown",        // securityfs not mounted
		"kernel/security/lockdown":             "unknown",
		"sys/net/core/bpf_jit_harden":          "unknown", // permission denied
		"sys/kernel/yama/ptrace_scope":         "observed",
	} {
		if states[name] != want {
			t.Errorf("%s: state %q, want %q", name, states[name], want)
		}
	}
	if b.Coverage.Attempted != len(controls) || b.Coverage.Successful != 7 || b.Coverage.Unsupported == 0 || b.Coverage.Inconclusive == 0 || b.Coverage.Complete {
		t.Fatalf("unexpected coverage %+v", b.Coverage)
	}
	for _, d := range b.Diagnostics {
		if strings.Contains(d.Cause, "/proc/self/fd") {
			t.Fatalf("scanner-internal descriptor path leaked into cause: %q", d.Cause)
		}
	}
}

func TestOnlyExpectedAbsencesKeepKernelCoverageComplete(t *testing.T) {
	files := map[string]string{}
	for _, c := range controls {
		files[c.path] = "1"
	}
	delete(files, "fs/selinux/enforce")
	b := (Collector{Proc: fake{files: files}, Sys: fake{files: files, dirs: map[string][]string{"fs": {"cgroup"}}}, HostID: "h"}).Collect(context.Background())
	if !b.Coverage.Complete || b.Coverage.Unsupported != 1 {
		t.Fatalf("an established absence must not make coverage incomplete: %+v", b.Coverage)
	}
}

func TestParsePersistentSysctlsInlineCommentsAndDotfiles(t *testing.T) {
	root := fake{
		files: map[string]string{
			"etc/sysctl.conf": strings.Join([]string{
				"# full line comment",
				"kernel.kptr_restrict = 2 # CIS 1.5.3",
				"kernel.dmesg_restrict = 1 ; legacy comment",
				"kernel.core_pattern = \"|/bin/cat #keep\"",
				"kernel/yama/ptrace_scope = 1\t# tab comment",
				"vm.mmap_min_addr = 65536#not-a-comment",
				"-fs.protected_symlinks = 1 # ignore error prefix",
			}, "\n"),
			"etc/sysctl.d/.hidden.conf":  "kernel.kptr_restrict = 0\n",
			"etc/sysctl.d/99-local.conf": "kernel.dmesg_restrict = 0 # override\n",
		},
		dirs: map[string][]string{
			"etc/sysctl.d": {".hidden.conf", "99-local.conf"},
		},
	}
	got := parsePersistentSysctls(root)
	want := map[string]string{
		"kernel.kptr_restrict":     "2",
		"kernel.dmesg_restrict":    "0",
		"kernel.core_pattern":      "\"|/bin/cat #keep\"",
		"kernel.yama.ptrace_scope": "1",
		"vm.mmap_min_addr":         "65536#not-a-comment",
		"fs.protected_symlinks":    "1",
	}
	for k, w := range want {
		if got[k] != w {
			t.Errorf("parsePersistentSysctls[%q] = %q, want %q", k, got[k], w)
		}
	}
}

func TestCPUVulnerabilityCaseInsensitiveDetection(t *testing.T) {
	sys := fake{
		files: map[string]string{
			"devices/system/cpu/vulnerabilities/meltdown": "Mitigation: PTI",
			"devices/system/cpu/vulnerabilities/spectre":  "vulnerable: missing microcode",
		},
		dirs: map[string][]string{
			"devices/system/cpu/vulnerabilities": {"meltdown", "spectre"},
		},
	}
	b := (Collector{Proc: unavailable{}, Sys: sys, HostID: "h"}).Collect(context.Background())
	got := map[string]string{}
	for _, o := range b.Observations {
		got[o.Key] = o.Value
	}
	if got["kernel.cpu_vulns_unmitigated"] != "1" {
		t.Fatalf("cpu_vulns_unmitigated = %q, want 1", got["kernel.cpu_vulns_unmitigated"])
	}
	if got["kernel.cpu_vulns_mitigated"] != "1" {
		t.Fatalf("cpu_vulns_mitigated = %q, want 1", got["kernel.cpu_vulns_mitigated"])
	}
}
