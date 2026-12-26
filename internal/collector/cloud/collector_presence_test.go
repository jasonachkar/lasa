//go:build linux

package cloud

import (
	"context"
	"os"
	"testing"

	"github.com/jasonachkar/lasa/internal/domain"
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
func (f permFS) Names(string, int) ([]string, bool, error) {
	return nil, false, os.ErrNotExist
}

func TestCloudCollectorEmitsProvenAbsenceAndKeepsPermissionUnknown(t *testing.T) {
	absent := Collector{Root: permFS{files: map[string][]byte{}}, HostID: "h-cld"}
	got := map[string]domain.Observation{}
	for _, o := range absent.Collect(context.Background()).Observations {
		got[o.Key] = o
	}
	for _, key := range []string{"cloud.cloud_init_present", "cloud.waagent_present", "cloud.gcp_agent_present"} {
		o, ok := got[key]
		if !ok || o.State != domain.Observed || o.Value != "0" {
			t.Fatalf("confirmed absence must emit %s=0, got %+v", key, o)
		}
	}

	denied := Collector{
		Root: permFS{
			files: map[string][]byte{},
			deny:  map[string]bool{"etc/cloud/cloud.cfg": true, "etc/waagent.conf": true, "etc/default/instance_configs.cfg": true},
		},
		HostID: "h-cld",
	}
	got = map[string]domain.Observation{}
	for _, o := range denied.Collect(context.Background()).Observations {
		got[o.Key] = o
	}
	for _, key := range []string{"cloud.cloud_init_present", "cloud.waagent_present", "cloud.gcp_agent_present"} {
		o, ok := got[key]
		if !ok || o.State != domain.Unknown {
			t.Fatalf("permission-denied %s must stay UNKNOWN, got %+v", key, o)
		}
		if o.Value == "0" {
			t.Fatalf("permission-denied %s must not be treated as absent", key)
		}
	}
}
