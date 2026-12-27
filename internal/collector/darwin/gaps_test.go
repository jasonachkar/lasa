package darwin

import (
	"fmt"
	"os"
	"testing"

	"github.com/jasonachkar/lasa/internal/domain"
)

func observationByKey(t *testing.T, snapshot domain.Snapshot, key string) domain.Observation {
	t.Helper()
	for _, o := range snapshot.Observations {
		if o.Key == key {
			return o
		}
	}
	t.Fatalf("no observation %q", key)
	return domain.Observation{}
}

// A zero count is a statement about everything in a directory. It cannot be
// made when an entry could not be inspected or the listing was cut short.
func TestIncompleteInspectionNeverReportsZero(t *testing.T) {
	t.Run("unreadable entry", func(t *testing.T) {
		h := makeHardenedMacFixture()
		h.Dirs["/Library/LaunchDaemons"] = append(h.Dirs["/Library/LaunchDaemons"], "locked.plist")
		h.StatErrors = map[string]error{"/Library/LaunchDaemons/locked.plist": os.ErrPermission}
		s := runAllCollectors(t.Context(), h, "host")
		o := observationByKey(t, s, "macos.launch.daemons.plist_perm_issues")
		if o.State != domain.Unknown || o.ReasonCode != domain.ReasonPermissionDenied {
			t.Fatalf("got state=%s value=%q reason=%s, want unknown: permission denied", o.State, o.Value, o.ReasonCode)
		}
	})

	t.Run("truncated listing", func(t *testing.T) {
		h := makeHardenedMacFixture()
		for i := range MaxLaunchItems + 1 {
			h.Dirs["/Library/LaunchDaemons"] = append(h.Dirs["/Library/LaunchDaemons"], fmt.Sprintf("z%05d.txt", i))
		}
		s := runAllCollectors(t.Context(), h, "host")
		o := observationByKey(t, s, "macos.launch.daemons.unsigned_binary_count")
		if o.State != domain.Unknown || o.ReasonCode != domain.ReasonBudgetExhausted {
			t.Fatalf("got state=%s value=%q reason=%s, want unknown: budget exhausted", o.State, o.Value, o.ReasonCode)
		}
	})

	t.Run("a positive count is still a finding", func(t *testing.T) {
		h := makeInsecureMacFixture()
		before := observationByKey(t, runAllCollectors(t.Context(), h, "host"), "macos.launch.daemons.plist_perm_issues")
		h.Dirs["/Library/LaunchDaemons"] = append(h.Dirs["/Library/LaunchDaemons"], "locked.plist")
		h.StatErrors = map[string]error{"/Library/LaunchDaemons/locked.plist": os.ErrPermission}
		after := observationByKey(t, runAllCollectors(t.Context(), h, "host"), "macos.launch.daemons.plist_perm_issues")
		if before.Value == "0" || after.State != domain.Observed || after.Value != before.Value {
			t.Fatalf("lower bound lost: before=%q after state=%s value=%q", before.Value, after.State, after.Value)
		}
	})

	t.Run("unreadable sshd drop-in", func(t *testing.T) {
		h := makeHardenedMacFixture()
		h.Dirs["/etc/ssh/sshd_config.d"] = append(h.Dirs["/etc/ssh/sshd_config.d"], "99-locked.conf")
		h.Files["/etc/ssh/sshd_config.d/99-locked.conf"] = make([]byte, MaxConfigBytes+1)
		s := runAllCollectors(t.Context(), h, "host")
		o := observationByKey(t, s, "macos.ssh.permit_empty_passwords")
		if o.State != domain.Unknown {
			t.Fatalf("got state=%s value=%q, want unknown", o.State, o.Value)
		}
	})
}
