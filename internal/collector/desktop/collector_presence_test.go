//go:build linux

package desktop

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

func TestDesktopCollectorEmitsProvenAbsenceAndKeepsPermissionUnknown(t *testing.T) {
	absent := Collector{Root: permFS{files: map[string][]byte{}}, HostID: "h-dsk"}
	var present domain.Observation
	found := false
	for _, o := range absent.Collect(context.Background()).Observations {
		if o.Key == "desktop.display_manager_present" {
			present = o
			found = true
		}
	}
	if !found || present.State != domain.Observed || present.Value != "0" {
		t.Fatalf("confirmed absence must emit desktop.display_manager_present=0, got %+v", present)
	}

	denied := Collector{
		Root: permFS{
			files: map[string][]byte{},
			deny: map[string]bool{
				"etc/gdm3/custom.conf":     true,
				"etc/gdm/custom.conf":      true,
				"etc/lightdm/lightdm.conf": true,
				"etc/sddm.conf":            true,
			},
		},
		HostID: "h-dsk",
	}
	found = false
	for _, o := range denied.Collect(context.Background()).Observations {
		if o.Key == "desktop.display_manager_present" {
			found = true
			if o.State != domain.Unknown || o.Value == "0" {
				t.Fatalf("permission-denied display manager must stay UNKNOWN, got %+v", o)
			}
		}
	}
	if !found {
		t.Fatal("permission-denied display manager must emit an UNKNOWN presence observation")
	}
}
