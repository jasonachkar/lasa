//go:build linux

package workloads

import (
	"context"
	"net"
	"os"
	"testing"

	"github.com/jasonachkar/lasa/internal/domain"
	linux "github.com/jasonachkar/lasa/internal/platform/linux"
)

type permFS struct {
	files map[string][]byte
	deny  map[string]bool
}

func (f permFS) Read(p string) ([]byte, error) {
	if f.deny[p] {
		return nil, os.ErrPermission
	}
	if b, ok := f.files[p]; ok {
		return b, nil
	}
	return nil, os.ErrNotExist
}
func (f permFS) Readlink(string) (string, error) { return "", os.ErrNotExist }
func (f permFS) Names(dir string, _ int) ([]string, bool, error) {
	if f.deny[dir] {
		return nil, false, os.ErrPermission
	}
	return nil, false, os.ErrNotExist
}

func TestWorkloadCollectorEmitsProvenAbsenceAndKeepsPermissionUnknown(t *testing.T) {
	absent := Collector{Root: permFS{files: map[string][]byte{}}, HostID: "h-wkl"}
	got := map[string]domain.Observation{}
	for _, o := range absent.Collect(context.Background()).Observations {
		got[o.Key] = o
	}
	for _, key := range []string{"workload.nginx.present", "workload.redis.present", "workload.samba.present", "workload.postfix.present", "workload.mysql.present", "workload.docker.present", "workload.containerd.present"} {
		o, ok := got[key]
		if !ok || o.State != domain.Observed || o.Value != "0" {
			t.Fatalf("confirmed absence must emit %s=0, got %+v", key, o)
		}
	}

	denied := Collector{
		Root: permFS{
			files: map[string][]byte{},
			deny:  map[string]bool{"etc/nginx/nginx.conf": true, "etc/nginx/conf.d": true, "etc/nginx/sites-enabled": true},
		},
		HostID: "h-wkl",
	}
	var present domain.Observation
	found := false
	for _, o := range denied.Collect(context.Background()).Observations {
		if o.Key == "workload.nginx.present" {
			present = o
			found = true
		}
	}
	if !found || present.State != domain.Unknown || present.Value == "0" {
		t.Fatalf("unreadable nginx config must keep workload.nginx.present UNKNOWN, got %+v", present)
	}

	deniedDocker := Collector{
		Root: permFS{
			files: map[string][]byte{},
			deny:  map[string]bool{"etc/docker/daemon.json": true, "etc/docker": true, "run/docker.sock": true},
		},
		HostID: "h-wkl",
	}
	found = false
	for _, o := range deniedDocker.Collect(context.Background()).Observations {
		if o.Key == "workload.docker.present" {
			found = true
			if o.State != domain.Unknown || o.Value == "0" {
				t.Fatalf("unreadable docker evidence must keep workload.docker.present UNKNOWN, got %+v", o)
			}
		}
	}
	if !found {
		t.Fatal("unreadable docker evidence must emit workload.docker.present")
	}
}

func TestWorkloadCollectorTreatsMissingRuntimeSocketsAsAbsentDespiteVarRunSymlink(t *testing.T) {
	root := t.TempDir()
	if err := os.Mkdir(root+"/run", 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(root+"/var", 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("/run", root+"/var/run"); err != nil {
		t.Fatal(err)
	}
	c := Collector{Root: linux.FS{Root: root, Limit: 1 << 20}, HostID: "h-wkl"}
	got := map[string]domain.Observation{}
	for _, o := range c.Collect(context.Background()).Observations {
		got[o.Key] = o
	}
	for _, key := range []string{"workload.docker.present", "workload.containerd.present"} {
		o, ok := got[key]
		if !ok || o.State != domain.Observed || o.Value != "0" {
			t.Fatalf("missing runtime sockets with a /var/run symlink must emit %s=0, got %+v", key, o)
		}
	}
}

func TestWorkloadCollectorDetectsUnixRuntimeSocketsAsPresent(t *testing.T) {
	root := t.TempDir()
	if err := os.MkdirAll(root+"/run/containerd", 0o755); err != nil {
		t.Fatal(err)
	}
	dockerLn, err := net.Listen("unix", root+"/run/docker.sock")
	if err != nil {
		t.Fatal(err)
	}
	defer dockerLn.Close()
	containerdLn, err := net.Listen("unix", root+"/run/containerd/containerd.sock")
	if err != nil {
		t.Fatal(err)
	}
	defer containerdLn.Close()

	c := Collector{Root: linux.FS{Root: root, Limit: 1 << 20}, HostID: "h-wkl"}
	got := map[string]domain.Observation{}
	for _, o := range c.Collect(context.Background()).Observations {
		got[o.Key] = o
	}
	for _, key := range []string{"workload.docker.present", "workload.containerd.present"} {
		o, ok := got[key]
		if !ok || o.State != domain.Observed || o.Value != "1" {
			t.Fatalf("unix runtime socket must emit %s=1, got %+v", key, o)
		}
	}
}
