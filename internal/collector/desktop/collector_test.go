//go:build linux

package desktop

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

func TestDesktopAutoLoginAndPeripheralDaemons(t *testing.T) {
	c := Collector{
		Root: fakeFS{
			"etc/gdm3/custom.conf": []byte("[daemon]\nAutomaticLoginEnable = true\n"),
		},
		Processes: []domain.Process{
			{Name: "cupsd", Executable: "/usr/sbin/cupsd"},
			{Name: "avahi-daemon", Executable: "/usr/sbin/avahi-daemon"},
		},
		HostID: "h-dsk",
	}
	b := c.Collect(context.Background())
	got := map[string]string{}
	for _, o := range b.Observations {
		got[o.Key] = o.Value
	}
	if got["desktop.autologin_enabled"] != "1" {
		t.Fatalf("expected autologin=1, got %q", got["desktop.autologin_enabled"])
	}
	if got["desktop.peripheral_daemons_count"] != "2" {
		t.Fatalf("expected 2 peripheral daemons, got %q", got["desktop.peripheral_daemons_count"])
	}
}
