//go:build linux

package logging

import (
	"context"
	"io/fs"
	"os"
	"testing"

	"github.com/jasonachkar/lasa/internal/domain"
	linux "github.com/jasonachkar/lasa/internal/platform/linux"
)

type permLogFS struct {
	files map[string]string
	deny  map[string]bool
}

func (f permLogFS) Read(p string) ([]byte, error) {
	if f.deny[p] {
		return nil, os.ErrPermission
	}
	if v, ok := f.files[p]; ok {
		return []byte(v), nil
	}
	return nil, fs.ErrNotExist
}
func (f permLogFS) Readlink(string) (string, error) { return "", fs.ErrNotExist }
func (f permLogFS) Names(string, int) ([]string, bool, error) {
	return nil, false, fs.ErrNotExist
}

func TestLoggingCollectorKeepsPermissionUnknownAndEmitsOptionalAbsence(t *testing.T) {
	absent := Collector{
		Root: permLogFS{files: map[string]string{}},
		Stat: func(string) (os.FileInfo, error) { return nil, fs.ErrNotExist },
	}
	got := map[string]domain.Observation{}
	for _, o := range absent.Collect(context.Background()).Observations {
		got[o.Key] = o
	}
	for _, key := range []string{"audit.installed", "time.chrony_present", "journald.present"} {
		o, ok := got[key]
		if !ok || o.State != domain.Observed || o.Value != "0" {
			t.Fatalf("confirmed absence must emit %s=0, got %+v", key, o)
		}
	}
	if o, ok := got["log.journald_persistent"]; !ok || o.State != domain.NotApplicable {
		t.Fatalf("confirmed journald absence must emit log.journald_persistent NOT_APPLICABLE, got %+v", o)
	}

	denied := Collector{
		Root: permLogFS{files: map[string]string{}, deny: map[string]bool{"etc/audit/auditd.conf": true, "etc/chrony/chrony.conf": true, "etc/chrony.conf": true, "etc/systemd/journald.conf": true, "usr/lib/systemd/systemd-journald": true, "lib/systemd/systemd-journald": true}},
		Stat: func(rel string) (os.FileInfo, error) {
			if rel == "etc/audit/auditd.conf" || rel == "etc/chrony/chrony.conf" || rel == "etc/chrony.conf" || rel == "etc/systemd/journald.conf" || rel == "usr/lib/systemd/systemd-journald" || rel == "lib/systemd/systemd-journald" {
				return nil, os.ErrPermission
			}
			return nil, fs.ErrNotExist
		},
	}
	got = map[string]domain.Observation{}
	for _, o := range denied.Collect(context.Background()).Observations {
		got[o.Key] = o
	}
	for _, key := range []string{"audit.installed", "time.chrony_present", "journald.present"} {
		o, ok := got[key]
		if !ok || o.State != domain.Unknown || o.Value == "0" {
			t.Fatalf("permission-denied %s must stay UNKNOWN, got %+v", key, o)
		}
	}
	if o := got["log.journald_persistent"]; o.State != domain.Unknown || o.Value == "0" {
		t.Fatalf("permission-denied journald evidence must keep log.journald_persistent UNKNOWN, got %+v", o)
	}
}

func TestLoggingCollectorTreatsMissingJournaldAsAbsentDespiteLibSymlink(t *testing.T) {
	root := t.TempDir()
	if err := os.MkdirAll(root+"/usr/lib", 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(root+"/etc/systemd", 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("usr/lib", root+"/lib"); err != nil {
		t.Fatal(err)
	}
	c := Collector{Root: linux.FS{Root: root, Limit: 1 << 20}, RootPath: root, HostID: "h-log"}
	got := map[string]domain.Observation{}
	for _, o := range c.Collect(context.Background()).Observations {
		got[o.Key] = o
	}
	if o := got["journald.present"]; o.State != domain.Observed || o.Value != "0" {
		t.Fatalf("missing journald with a /lib symlink must emit journald.present=0, got %+v", o)
	}
	if o := got["log.journald_persistent"]; o.State != domain.NotApplicable {
		t.Fatalf("missing journald must emit log.journald_persistent NOT_APPLICABLE, got %+v", o)
	}
}
