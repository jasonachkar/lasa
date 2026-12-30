//go:build linux

package packages

import (
	"context"
	"io/fs"
	"os"
	"testing"
	"time"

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

type fakeFI struct{ mod time.Time }

func (f fakeFI) Name() string       { return "f" }
func (f fakeFI) Size() int64        { return 10 }
func (f fakeFI) Mode() fs.FileMode  { return 0o644 }
func (f fakeFI) ModTime() time.Time { return f.mod }
func (f fakeFI) IsDir() bool        { return false }
func (f fakeFI) Sys() any           { return nil }

func TestPackagesCollectorAPTAndRepoTrust(t *testing.T) {
	now := time.Date(2026, 12, 12, 12, 0, 0, 0, time.UTC)
	root := memReader{
		files: map[string]string{
			"etc/os-release":                     "ID=ubuntu\nVERSION_ID=\"24.04\"\n",
			"var/lib/dpkg/status":                "Package: libssl3t64\nStatus: install ok installed\nArchitecture: amd64\nSource: openssl (3.0.13-0ubuntu3.4)\nVersion: 3.0.13-0ubuntu3.4\n\nPackage: removed-pkg\nStatus: deinstall ok config-files\nVersion: 1.0\n",
			"etc/apt/sources.list":               "deb [trusted=yes] http://archive.ubuntu.com/ubuntu noble main\n",
			"etc/apt/apt.conf.d/20auto-upgrades": "APT::Periodic::Unattended-Upgrade \"1\";\n",
		},
		dirs: map[string][]string{
			"etc/apt/apt.conf.d": {"20auto-upgrades"},
		},
	}
	stat := func(string) (os.FileInfo, error) { return fakeFI{mod: now.Add(-12 * time.Hour)}, nil }
	b := (Collector{Root: root, Stat: stat, HostID: "h1", Now: func() time.Time { return now }}).Collect(context.Background())
	if len(b.Packages) != 1 || b.Packages[0].Name != "libssl3t64" || b.Packages[0].Source != "openssl" {
		t.Fatalf("unexpected APT packages: %+v", b.Packages)
	}
	obs := map[string]domain.Observation{}
	for _, o := range b.Observations {
		obs[o.Key] = o
	}
	if obs["pkg.repo_unsigned_count"].Value != "1" || obs["pkg.repo_insecure_http_count"].Value != "1" || obs["pkg.auto_updates_enabled"].Value != "1" {
		t.Fatalf("unexpected APT repo observations: %+v", obs)
	}
}

func TestPackagesCollectorAPKPacmanAndRPM(t *testing.T) {
	// APK
	apkRoot := memReader{
		files: map[string]string{
			"etc/os-release":       "ID=alpine\nVERSION_ID=3.20.3\n",
			"lib/apk/db/installed": "P:openssl\nV:3.3.1-r3\nA:x86_64\no:openssl\n\n",
			"etc/apk/repositories": "https://dl-cdn.alpinelinux.org/alpine/v3.20/main\n",
		},
		dirs: map[string][]string{"etc/apk/keys": {"alpine-devel@lists.alpinelinux.org-6165ee59.rsa.pub"}},
	}
	b := (Collector{Root: apkRoot, HostID: "h1"}).Collect(context.Background())
	if len(b.Packages) != 1 || b.Packages[0].Manager != "apk" {
		t.Fatalf("unexpected APK packages: %+v", b.Packages)
	}

	// Pacman
	pacRoot := memReader{
		files: map[string]string{
			"etc/os-release": "ID=arch\n",
			"var/lib/pacman/local/openssl-3.3.1-1/desc": "%NAME%\nopenssl\n\n%VERSION%\n3.3.1-1\n\n%BASE%\nopenssl\n\n%ARCH%\nx86_64\n",
			"etc/pacman.conf": "[options]\nSigLevel = Required DatabaseOptional\n[core]\nServer = https://geo.mirror.pkgbuild.com/$repo/os/$arch\n",
		},
		dirs: map[string][]string{"var/lib/pacman/local": {"openssl-3.3.1-1"}},
	}
	bp := (Collector{Root: pacRoot, HostID: "h1"}).Collect(context.Background())
	if len(bp.Packages) != 1 || bp.Packages[0].Manager != "pacman" {
		t.Fatalf("unexpected Pacman packages: %+v", bp.Packages)
	}

	// RPM
	rpmRoot := memReader{
		files: map[string]string{
			"etc/os-release":            "ID=rocky\nVERSION_ID=\"9.4\"\n",
			"etc/dnf/dnf.conf":          "[main]\ngpgcheck=1\n",
			"etc/yum.repos.d/base.repo": "[baseos]\nenabled=1\ngpgcheck=1\nbaseurl=https://dl.rockylinux.org/pub/rocky/9/BaseOS/x86_64/os/\n",
		},
		dirs: map[string][]string{"etc/yum.repos.d": {"base.repo"}},
	}
	rpmRun := func(context.Context, string, ...string) ([]byte, error) {
		return []byte("openssl-libs\t1\t3.0.7\t27.el9_4\tx86_64\topenssl-3.0.7-27.el9_4.src.rpm\n"), nil
	}
	br := (Collector{Root: rpmRoot, Run: rpmRun, HostID: "h1"}).Collect(context.Background())
	if len(br.Packages) != 1 || br.Packages[0].Source != "openssl" || br.Packages[0].Version != "1:3.0.7-27.el9_4" {
		t.Fatalf("unexpected RPM packages: %+v", br.Packages)
	}
}

func TestPackagesRepoTrustEdgeCases(t *testing.T) {
	now := time.Date(2026, 12, 12, 12, 0, 0, 0, time.UTC)
	root := memReader{
		files: map[string]string{
			"etc/os-release":              "ID=debian\nVERSION_ID=\"12\"\n",
			"var/lib/dpkg/status":         "Package: curl\nStatus: install ok installed\nVersion: 7.88.1\n",
			"etc/apt/sources.list":        "deb\thttp://mirror1.example/debian bookworm main\ndeb [arch=amd64]http://mirror2.example/debian bookworm main\n",
			"etc/apt/apt.conf.d/99custom": "APT::Get::AllowUnauthenticated=\"true\";\nAPT::Periodic::Unattended-Upgrade=\"1\";\n",
		},
		dirs: map[string][]string{"etc/apt/apt.conf.d": {"99custom"}},
	}
	b := (Collector{Root: root, HostID: "h-edge", Now: func() time.Time { return now }}).Collect(context.Background())
	obs := map[string]domain.Observation{}
	for _, o := range b.Observations {
		obs[o.Key] = o
	}
	if obs["pkg.repo_count"].Value != "2" {
		t.Errorf("pkg.repo_count = %q, want \"2\"", obs["pkg.repo_count"].Value)
	}
	if obs["pkg.repo_insecure_http_count"].Value != "2" {
		t.Errorf("pkg.repo_insecure_http_count = %q, want \"2\"", obs["pkg.repo_insecure_http_count"].Value)
	}
	if obs["pkg.repo_unsigned_count"].Value != "1" {
		t.Errorf("pkg.repo_unsigned_count = %q, want \"1\"", obs["pkg.repo_unsigned_count"].Value)
	}
	if obs["pkg.auto_updates_enabled"].Value != "1" {
		t.Errorf("pkg.auto_updates_enabled = %q, want \"1\"", obs["pkg.auto_updates_enabled"].Value)
	}

	_, _, httpCount := parseINIRepos("[base]\nbaseurl=https://good.example http://bad.example\n", true)
	if httpCount != 1 {
		t.Errorf("parseINIRepos multi-URL httpCount = %d, want 1", httpCount)
	}
}
