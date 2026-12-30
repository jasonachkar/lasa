//go:build linux

package platform

import (
	"context"
	"io/fs"
	"strings"
	"testing"

	"github.com/jasonachkar/lasa/internal/domain"
)

type memReader struct {
	files map[string]string
	dirs  map[string][]string
}

func (m memReader) Read(p string) ([]byte, error) {
	if v, ok := m.files[p]; ok {
		return []byte(v), nil
	}
	return nil, fs.ErrNotExist
}
func (m memReader) Readlink(string) (string, error) { return "", fs.ErrNotExist }
func (m memReader) Names(p string, limit int) ([]string, bool, error) {
	if d, ok := m.dirs[p]; ok {
		return d[:min(limit, len(d))], len(d) > limit, nil
	}
	return nil, false, fs.ErrNotExist
}

func TestPlatformDetectWSL2AndDrvFs(t *testing.T) {
	root := memReader{
		files: map[string]string{
			"etc/os-release": "ID=ubuntu\nVERSION_ID=\"24.04\"\nID_LIKE=debian\n",
			"etc/wsl.conf":   "[interop]\nenabled=false\nappendWindowsPath=false\n[automount]\nenabled=true\noptions=\"metadata,umask=22\"\n[boot]\nsystemd=true\n",
		},
		dirs: map[string][]string{
			"var/lib/dpkg": {"status"},
		},
	}
	proc := memReader{
		files: map[string]string{
			"sys/kernel/osrelease": "5.15.153.1-microsoft-standard-WSL2\n",
			"version":              "Linux version 5.15.153.1-microsoft-standard-WSL2",
			"1/comm":               "systemd\n",
			"self/uid_map":         "         0          0 4294967295\n",
			"self/mountinfo":       "42 29 0:38 / /mnt/c rw,noatime - 9p drvfs rw,dirsync,aname=drvfs;path=C:\\;metadata;symlinkroot=/mnt/\n",
		},
	}
	b := (Collector{Root: root, Proc: proc, Sys: memReader{}, HostID: "h1"}).Collect(context.Background())
	if b.Platform == nil {
		t.Fatal("expected PlatformInfo")
	}
	if b.Platform.Environment != "wsl2" || b.Platform.WSLVersion != 2 {
		t.Fatalf("expected wsl2, got %+v", b.Platform)
	}
	if b.Platform.DistroID != "ubuntu" || b.Platform.DistroFamily != "debian" {
		t.Fatalf("unexpected distro: %+v", b.Platform)
	}
	if b.Platform.WSLInterop != domain.NotObserved || b.Platform.WSLAutomountMeta != domain.Observed {
		t.Fatalf("unexpected WSL config states: %+v", b.Platform)
	}
	if len(b.Platform.Limitations) == 0 {
		t.Fatal("expected explicit WSL scope limitations")
	}
}

func TestPlatformDetectRootlessContainer(t *testing.T) {
	root := memReader{
		files: map[string]string{
			"etc/os-release": "ID=alpine\nVERSION_ID=3.20.3\n",
			".dockerenv":     "",
		},
		dirs: map[string][]string{"lib/apk/db": {"installed"}},
	}
	proc := memReader{
		files: map[string]string{
			"sys/kernel/osrelease": "6.8.0-generic\n",
			"1/comm":               "sh\n",
			"1/cgroup":             "0::/docker/abcdef\n",
			"self/uid_map":         "         0       1000          1\n",
		},
	}
	b := (Collector{Root: root, Proc: proc, Sys: memReader{}, HostID: "h1"}).Collect(context.Background())
	if b.Platform == nil || b.Platform.Environment != "rootless-container" || b.Platform.DistroFamily != "alpine" {
		t.Fatalf("expected rootless-container alpine, got %+v", b.Platform)
	}
}

func TestPlatformWSLMissingMountinfoAndPendingRestartDrift(t *testing.T) {
	obsByKey := func(b domain.Batch) map[string]domain.Observation {
		m := make(map[string]domain.Observation, len(b.Observations))
		for _, o := range b.Observations {
			m[o.Key] = o
		}
		return m
	}

	// Case 1: Missing /proc/self/mountinfo -> wsl.windows_mounts* MUST be Unknown (never 0!)
	rootNoMount := memReader{
		files: map[string]string{
			"etc/os-release": "ID=ubuntu\nVERSION_ID=\"24.04\"\n",
			"etc/wsl.conf":   "[automount]\nenabled=false\n",
		},
	}
	procNoMount := memReader{
		files: map[string]string{
			"sys/kernel/osrelease": "5.15.153.1-microsoft-standard-WSL2\n",
			"1/comm":               "init\n",
		},
	}
	b1 := (Collector{Root: rootNoMount, Proc: procNoMount, Sys: memReader{}, HostID: "h1"}).Collect(context.Background())
	o1 := obsByKey(b1)
	if o1["wsl.windows_mounts"].State != domain.Unknown || o1["wsl.windows_mounts_without_metadata"].State != domain.Unknown {
		t.Fatalf("expected Unknown WSL mount observations when mountinfo missing, got %+v %+v", o1["wsl.windows_mounts"], o1["wsl.windows_mounts_without_metadata"])
	}

	// Case 2: Saved /etc/wsl.conf disables interop & automount, but runtime still has
	// binfmt_misc/WSLInterop enabled AND a manual /mnt/c DrvFs mount without metadata (pending restart!)
	rootDrift := memReader{
		files: map[string]string{
			"etc/os-release": "ID=ubuntu\nVERSION_ID=\"24.04\"\n",
			"etc/wsl.conf":   "[interop]\nenabled=false\n[automount]\nenabled=false\n[boot]\nsystemd=true\n",
		},
	}
	procDrift := memReader{
		files: map[string]string{
			"sys/kernel/osrelease":          "5.15.153.1-microsoft-standard-WSL2\n",
			"1/comm":                        "init\n",
			"sys/fs/binfmt_misc/WSLInterop": "enabled\ninterpreter /init\n",
			"self/mountinfo":                "42 29 0:38 / /mnt/c rw,noatime - 9p drvfs rw,dirsync,aname=drvfs;path=C:\\;symlinkroot=/mnt/\n",
		},
	}
	b2 := (Collector{Root: rootDrift, Proc: procDrift, Sys: memReader{}, HostID: "h1"}).Collect(context.Background())
	o2 := obsByKey(b2)
	if o2["wsl.runtime_interop_enabled"].Value != "true" {
		t.Fatalf("expected runtime_interop_enabled=true, got %+v", o2["wsl.runtime_interop_enabled"])
	}
	if o2["wsl.windows_mounts"].Value != "1" || o2["wsl.windows_mounts_without_metadata"].Value != "1" {
		t.Fatalf("expected 1 manual DrvFs mount without metadata, got %+v %+v", o2["wsl.windows_mounts"], o2["wsl.windows_mounts_without_metadata"])
	}
	if o2["wsl.config_runtime_drift_count"].Value != "3" {
		t.Fatalf("expected 3 drift items (interop, systemd, automount), got %+v (%s)", o2["wsl.config_runtime_drift_count"], o2["wsl.config_runtime_drift_detail"].Value)
	}
}

func TestPlatformWSLCommentsMetadataTokensAndCgroupSegments(t *testing.T) {
	cfg := parseWSLConf(strings.Join([]string{
		"[interop]",
		"enabled = true # explicit enable",
		"appendWindowsPath = false ; disable",
		"[automount]",
		`options = "metadata,umask=22" # preserve perms`,
		"options = umask=22 # override removes metadata",
		"[boot]",
		"systemd = true # enable systemd",
	}, "\n"))
	if !cfg.interopEnabled || cfg.appendWindowsPath || cfg.automountMetadata || !cfg.systemdEnabled {
		t.Fatalf("unexpected WSL config parsed with comments: %+v", cfg)
	}

	mountinfo := strings.Join([]string{
		"42 29 0:38 / /mnt/c rw,noatime - 9p drvfs rw,aname=drvfs;metadata_custom;umask=22",
		"43 29 0:39 / /mnt/d rw,noatime - 9p drvfs rw,aname=drvfs;metadata;umask=22",
	}, "\n")
	total, noMeta := countWSLDrvFsMountinfo(mountinfo)
	if total != 2 || noMeta != 1 {
		t.Fatalf("expected total=2 noMeta=1 for exact metadata token match, got total=%d noMeta=%d", total, noMeta)
	}

	for _, tc := range []struct {
		cg   string
		want bool
	}{
		{"0::/system.slice/docker.service\n", false},
		{"0::/system.slice/containerd.service\n", false},
		{"0::/system.slice/podman.service\n", false},
		{"0::/system.slice/docker-abcdef012345.scope\n", true},
		{"0::/kubepods.slice/kubepods-burstable.slice\n", true},
		{"0::/docker/abcdef\n", true},
		{"0::/user.slice/podman-1234.scope\n", true},
	} {
		if got := isContainerCgroup(tc.cg); got != tc.want {
			t.Errorf("isContainerCgroup(%q) = %v, want %v", tc.cg, got, tc.want)
		}
	}
}
