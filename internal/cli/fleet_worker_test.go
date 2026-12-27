package cli

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/jasonachkar/lasa/internal/fleet"
)

func TestFleetRunScheduleAndUnverifiedInput(t *testing.T) {
	path := filepath.Join(t.TempDir(), "fleet", "state.json")
	source := filepath.Join(t.TempDir(), "offline.uci")
	if err := os.WriteFile(source, []byte("config wifi-iface 'guest'\n option isolate '1'\n"), 0600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("LASA_ENROLL_TOKEN", "fixture-only")
	run := func(args ...string) error {
		_, _, err := runFleetCLI(t, append([]string{"fleet", "--state", path}, args...)...)
		return err
	}
	if err := run("enroll", "--class", "router", "--asset", "r1", "--scope", "org", "--provider", "openwrt-offline", "--import", source); err != nil {
		t.Fatal(err)
	}
	if err := run("run"); err != nil {
		t.Fatal(err)
	}
	st, err := fleet.Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if d := st.Devices[0]; !d.LastAssessedAt.IsZero() || d.LastVerdict != "" || d.LastAttemptAt.IsZero() {
		t.Error("unverified inventory refreshed assessed posture or did not record attempt")
	}
	for _, args := range [][]string{{"run", "--loop", "--interval", "1s"}, {"schedule", "--host-workers", "0"}, {"schedule", "--device-workers", "3000"}, {"schedule", "--stale-after", "0s"}, {"schedule", "--device-every", "60s"}} {
		if run(args...) == nil {
			t.Errorf("accepted invalid schedule %v", args)
		}
	}
	if err := run("schedule", "--device-every", "50m", "--host-every", "48h", "--critical-every", "2h", "--health-every", "10m", "--stale-after", "80h", "--host-workers", "3", "--device-workers", "2"); err != nil {
		t.Fatal(err)
	}
	st, err = fleet.Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if st.Devices[0].ScheduleEvery != "" || st.Settings.MaxHostConcurrency != 3 || st.Settings.MaxDeviceConcurrency != 2 {
		t.Fatal("ignored fleet schedule")
	}
	for got, want := range map[string]time.Duration{st.Settings.DeviceInterval: 50 * time.Minute, st.Settings.HostInterval: 48 * time.Hour, st.Settings.CriticalReassess: 2 * time.Hour, st.Settings.HealthInterval: 10 * time.Minute, st.Settings.StaleAfter: 80 * time.Hour} {
		if d, err := time.ParseDuration(got); err != nil || d != want {
			t.Errorf("schedule %s, expected %s", got, want)
		}
	}
}
