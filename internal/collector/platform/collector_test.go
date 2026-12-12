package platform

import (
	"context"
	"io/fs"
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
