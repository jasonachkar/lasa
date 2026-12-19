//go:build linux

package services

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

type fakeFI struct{ mode fs.FileMode }

func (f fakeFI) Name() string       { return "f" }
func (f fakeFI) Size() int64        { return 10 }
func (f fakeFI) Mode() fs.FileMode  { return f.mode }
func (f fakeFI) ModTime() time.Time { return time.Now() }
func (f fakeFI) IsDir() bool        { return false }
func (f fakeFI) Sys() any           { return nil }

func TestServicesAndPersistenceCollector(t *testing.T) {
	root := memReader{
		files: map[string]string{
			"etc/systemd/system/app.service":           "[Service]\nExecStart=/usr/local/bin/app\nEnvironmentFile=/etc/app.env\n",
			"etc/systemd/system/app.service.d/10.conf": "[Service]\nNoNewPrivileges=no\n",
			"etc/ld.so.preload":                        "/tmp/evil.so\n",
		},
		dirs: map[string][]string{
			"etc/systemd/system":                         {"app.service", "backup.timer"},
			"etc/systemd/system/app.service.d":           {"10.conf"},
			"etc/systemd/system/multi-user.target.wants": {"app.service"},
			"etc/profile.d":                              {"hook.sh"},
		},
	}
	stat := func(rel string) (os.FileInfo, error) {
		switch rel {
		case "usr/local/bin/app":
			return fakeFI{mode: 0o777}, nil
		case "etc/app.env":
			return fakeFI{mode: 0o644}, nil
		case "etc/crontab":
			return fakeFI{mode: 0o644}, nil
		case "etc/profile.d/hook.sh":
			return fakeFI{mode: 0o777}, nil
		case "etc/systemd/system/app.service":
			return fakeFI{mode: 0o644}, nil
		default:
			return nil, fs.ErrNotExist
		}
	}
	b := (Collector{Root: root, Stat: stat, HostID: "h1"}).Collect(context.Background())
	obs := map[string]domain.Observation{}
	for _, o := range b.Observations {
		obs[o.Key] = o
	}
	if obs["svc.writable_exec_count"].Value != "1" || obs["svc.permissive_env_files"].Value != "1" || obs["svc.root_unhardened_count"].Value != "1" {
		t.Fatalf("unexpected service observations: %+v", obs)
	}
	if obs["persist.ld_so_preload_present"].Value != "1" || obs["persist.writable_hooks_count"].Value != "1" || obs["cron.unsafe_perms_count"].Value != "1" {
		t.Fatalf("unexpected persistence observations: %+v", obs)
	}
}
