//go:build linux

package anomalies

import (
	"context"
	"os"
	"testing"

	"github.com/jasonachkar/lasa/internal/domain"
)

type fakeFS map[string][]byte

func (f fakeFS) Read(p string) ([]byte, error) {
	if b, ok := f[p]; ok {
		return b, nil
	}
	return nil, os.ErrNotExist
}
func (f fakeFS) Readlink(string) (string, error)           { return "", os.ErrNotExist }
func (f fakeFS) Names(string, int) ([]string, bool, error) { return nil, false, os.ErrNotExist }

func TestAnomaliesPreloadAndVolatileExecs(t *testing.T) {
	c := Collector{
		Root: fakeFS{"etc/ld.so.preload": []byte("/usr/local/lib/hook.so\n")},
		Processes: []domain.Process{
			{PID: 42, Name: "runner", Executable: "/dev/shm/payload"},
			{PID: 43, Name: "mem", Executable: "/memfd:stage (deleted)"},
			{PID: 44, Name: "sshd", Executable: "/usr/sbin/sshd"},
		},
		HostID: "h-anom",
	}
	b := c.Collect(context.Background())
	got := map[string]string{}
	for _, o := range b.Observations {
		got[o.Key] = o.Value
	}
	if got["anomaly.ld_so_preload_entries"] != "1" {
		t.Fatalf("expected 1 ld.so.preload entry, got %q", got["anomaly.ld_so_preload_entries"])
	}
	if got["anomaly.volatile_path_processes"] != "2" {
		t.Fatalf("expected 2 volatile path processes, got %q", got["anomaly.volatile_path_processes"])
	}
}

type deniedPreloadFS struct{}

func (deniedPreloadFS) Read(string) ([]byte, error)     { return nil, os.ErrPermission }
func (deniedPreloadFS) Readlink(string) (string, error) { return "", os.ErrPermission }
func (deniedPreloadFS) Names(string, int) ([]string, bool, error) {
	return nil, false, os.ErrPermission
}

func TestAnomaliesDeniedPreloadStaysUnknown(t *testing.T) {
	b := (Collector{Root: deniedPreloadFS{}, HostID: "h-den"}).Collect(context.Background())
	for _, o := range b.Observations {
		if o.Key == "anomaly.ld_so_preload_entries" {
			if o.State != domain.Unknown || o.ErrorCode != "PERMISSION_DENIED" {
				t.Fatalf("denied ld.so.preload = (%s, code=%q), want (unknown, PERMISSION_DENIED)", o.State, o.ErrorCode)
			}
			return
		}
	}
	t.Fatal("missing anomaly.ld_so_preload_entries")
}
