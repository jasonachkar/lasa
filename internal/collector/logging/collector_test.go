//go:build linux

package logging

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

func TestLoggingCollectorAuditsAllServices(t *testing.T) {
	root := memReader{
		files: map[string]string{
			"etc/audit/auditd.conf":          "max_log_file_action = keep_logs\nspace_left_action = email\n",
			"etc/audit/rules.d/50-sec.rules": "-w /etc/passwd -p wa -k identity\n-w /etc/sudoers -p wa -k scope\n-a always,exit -F arch=b64 -S init_module -k modules\n-e 2\n",
			"etc/systemd/journald.conf":      "[Journal]\nStorage=persistent\nCompress=yes\n",
		},
		dirs: map[string][]string{"etc/audit/rules.d": {"50-sec.rules"}},
	}
	stat := func(rel string) (os.FileInfo, error) {
		switch rel {
		case "etc/audit/auditd.conf", "var/log/journal", "etc/logrotate.conf", "etc/chrony/chrony.conf":
			return fakeFI{mode: 0o640}, nil
		case "var/log":
			return fakeFI{mode: 0o755}, nil
		default:
			return nil, fs.ErrNotExist
		}
	}
	procs := []domain.Process{{Name: "auditd"}, {Name: "systemd-journald"}, {Name: "chronyd"}}
	b := (Collector{Root: root, Stat: stat, Processes: procs, HostID: "h1"}).Collect(context.Background())
	obs := map[string]domain.Observation{}
	for _, o := range b.Observations {
		obs[o.Key] = o
	}
	for _, k := range []string{"audit.running", "audit.immutable", "audit.covers_identity", "audit.covers_sudo", "audit.covers_modules", "log.journald_persistent", "log.any_logging_active", "time.sync_running"} {
		if obs[k].Value != "1" {
			t.Errorf("expected %s=1, got %+v", k, obs[k])
		}
	}
}

func TestLoggingCollectorInlineCommentsAndExactImmutableFlag(t *testing.T) {
	root := memReader{
		files: map[string]string{
			"etc/audit/auditd.conf":          "max_log_file_action = keep_logs # keep\n",
			"etc/audit/rules.d/50-sec.rules": "-e 20\n-w /var/log/auth.log -p r # init_module not audited\n",
			"etc/systemd/journald.conf":      "[Journal]\nStorage=persistent # keep logs\nCompress=no # disabled\n",
		},
		dirs: map[string][]string{"etc/audit/rules.d": {"50-sec.rules"}},
	}
	stat := func(rel string) (os.FileInfo, error) {
		switch rel {
		case "etc/audit/auditd.conf":
			return fakeFI{mode: 0o640}, nil
		default:
			return nil, fs.ErrNotExist
		}
	}
	procs := []domain.Process{{Name: "auditd"}, {Name: "systemd-journald"}}
	b := (Collector{Root: root, Stat: stat, Processes: procs, HostID: "h1"}).Collect(context.Background())
	obs := map[string]domain.Observation{}
	for _, o := range b.Observations {
		obs[o.Key] = o
	}
	if obs["audit.max_log_file_action"].Value != "keep_logs" {
		t.Errorf("audit.max_log_file_action = %q, want \"keep_logs\"", obs["audit.max_log_file_action"].Value)
	}
	if obs["audit.immutable"].Value != "0" {
		t.Errorf("audit.immutable with -e 20 = %q, want \"0\"", obs["audit.immutable"].Value)
	}
	if obs["audit.covers_modules"].Value != "0" {
		t.Errorf("audit.covers_modules from inline comment = %q, want \"0\"", obs["audit.covers_modules"].Value)
	}
	if obs["log.journald_persistent"].Value != "1" {
		t.Errorf("log.journald_persistent = %q, want \"1\"", obs["log.journald_persistent"].Value)
	}
	if obs["log.journald_compress"].Value != "0" {
		t.Errorf("log.journald_compress = %q, want \"0\"", obs["log.journald_compress"].Value)
	}
}
