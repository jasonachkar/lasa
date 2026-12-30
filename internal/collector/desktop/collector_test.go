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

func TestDisplayManagerAutoLoginAndDconfCommentParsing(t *testing.T) {
	cases := []struct {
		name string
		path string
		body string
		want bool
	}{
		{"gdm commented", "etc/gdm3/custom.conf", "[daemon]\n# AutomaticLoginEnable = true\n", false},
		{"gdm disabled", "etc/gdm3/custom.conf", "[daemon]\nAutomaticLoginEnable = false # AutomaticLoginEnable=true\n", false},
		{"gdm enabled", "etc/gdm3/custom.conf", "[daemon]\nAutomaticLoginEnable = true # kiosk\n", true},
		{"gdm override false", "etc/gdm3/custom.conf", "[daemon]\nAutomaticLoginEnable = true\nAutomaticLoginEnable = false\n", false},
		{"lightdm commented value", "etc/lightdm/lightdm.conf", "[Seat:*]\nautologin-user = # none\n", false},
		{"lightdm active", "etc/lightdm/lightdm.conf", "[Seat:*]\nautologin-user = alice # kiosk\n", true},
		{"sddm empty section", "etc/sddm.conf", "[Autologin]\nUser=\n", false},
		{"sddm wrong section", "etc/sddm.conf", "[Users]\nUser=alice\n", false},
		{"sddm enabled", "etc/sddm.conf", "[Autologin]\nUser = bob\n", true},
	}
	for _, tc := range cases {
		if got := parseDisplayManagerAutoLogin(tc.path, tc.body); got != tc.want {
			t.Errorf("%s: got %v, want %v", tc.name, got, tc.want)
		}
	}

	lk, am, amo := parseDconfPolicyFlags("# lock-enabled=true\n# automount=false\nautomount-open = false\n")
	if lk || am || !amo {
		t.Fatalf("unexpected commented dconf flags: lk=%v am=%v amo=%v", lk, am, amo)
	}
	lk2, am2, amo2 := parseDconfPolicyFlags("[org/gnome/desktop/screensaver]\nlock-enabled = true # enforce\nautomount = false\n")
	if !lk2 || !am2 || amo2 {
		t.Fatalf("unexpected active dconf flags: lk=%v am=%v amo=%v", lk2, am2, amo2)
	}
}
