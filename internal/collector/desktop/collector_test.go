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

type desktopFS struct {
	files map[string]string
	dirs  map[string][]string
	errs  map[string]error
}

func (d desktopFS) Read(p string) ([]byte, error) {
	if err, ok := d.errs[p]; ok {
		return nil, err
	}
	if v, ok := d.files[p]; ok {
		return []byte(v), nil
	}
	return nil, os.ErrNotExist
}
func (d desktopFS) Readlink(string) (string, error) { return "", os.ErrNotExist }
func (d desktopFS) Names(dir string, limit int) ([]string, bool, error) {
	if list, ok := d.dirs[dir]; ok {
		return list[:min(limit, len(list))], len(list) > limit, nil
	}
	return nil, false, os.ErrNotExist
}

func TestDesktopLastWinsDconfLightDMSectionAndErrorCodes(t *testing.T) {
	// 1. LightDM ignores autologin-user outside [Seat:*]/[SeatDefaults]
	if parseDisplayManagerAutoLogin("etc/lightdm/lightdm.conf", "[LightDM]\nautologin-user = alice\n") {
		t.Error("LightDM autologin-user outside Seat section must not enable autologin")
	}

	// 2. dconf last-assignment-wins within a single file
	lk, am, amo := parseDconfPolicyFlags("lock-enabled=true\nlock-enabled=false\nautomount=false\nautomount=true\nautomount-open=false\nautomount-open=true\n")
	if lk || am || amo {
		t.Errorf("later dconf assignments must override earlier ones: lk=%v am=%v amo=%v", lk, am, amo)
	}

	// 3. dconf sorted drop-in override (99-override beats 00-defaults)
	c := Collector{
		Root: desktopFS{
			files: map[string]string{
				"etc/dconf/db/local.d/00-defaults": "lock-enabled=true\nautomount=false\nautomount-open=false\n",
				"etc/dconf/db/local.d/99-override": "lock-enabled=false\nautomount=true\n",
			},
			dirs: map[string][]string{
				// Deliberately unsorted input order
				"etc/dconf/db/local.d": {"99-override", "00-defaults"},
			},
			errs: map[string]error{
				"etc/gdm3/custom.conf": os.ErrInvalid,
			},
		},
		HostID: "h-dsk",
	}
	b := c.Collect(context.Background())
	obs := map[string]domain.Observation{}
	for _, o := range b.Observations {
		obs[o.Key] = o
	}
	if obs["desktop.screen_lock_configured"].Value != "0" {
		t.Errorf("99-override lock-enabled=false must beat 00-defaults, got %+v", obs["desktop.screen_lock_configured"])
	}
	if obs["desktop.automount_disabled"].Value != "0" {
		t.Errorf("99-override automount=true must beat 00-defaults, got %+v", obs["desktop.automount_disabled"])
	}
	if obs["desktop.display_manager_present"].ErrorCode == "PERMISSION_DENIED" {
		t.Errorf("non-permission error on gdm3/custom.conf must not report PERMISSION_DENIED, got %+v", obs["desktop.display_manager_present"])
	}
}
