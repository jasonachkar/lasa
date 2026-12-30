package fim

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"
)

func TestIsWithinAuthorizedRoots(t *testing.T) {
	cases := []struct {
		target string
		roots  []string
		want   bool
	}{
		{"", []string{"/etc"}, false},
		{"/etc/ssh", nil, false},
		{"/etc/ssh", []string{" "}, false},
		{"/etc/ssh/sshd_config", []string{"/etc"}, true},
		{"/etc", []string{"/etc"}, true},
		{"/etc-backup/sshd_config", []string{"/etc"}, false},
		{"/etc/../var/log", []string{"/etc"}, false},
		{"/var/log", []string{"/"}, true},
	}
	for _, tc := range cases {
		if got := IsWithinAuthorizedRoots(tc.target, tc.roots); got != tc.want {
			t.Errorf("IsWithinAuthorizedRoots(%q, %v) = %v, want %v", tc.target, tc.roots, got, tc.want)
		}
	}
}

func TestIsFilesystemReassessableControl(t *testing.T) {
	if !IsFilesystemReassessableControl("LASA-FS-002") {
		t.Fatal("expected LASA-FS-002 to be filesystem-reassessable")
	}
	for _, id := range []string{"LASA-SSH-001", "LASA-AUTH-001", "LASA-NET-001", ""} {
		if IsFilesystemReassessableControl(id) {
			t.Errorf("expected %q not to be filesystem-reassessable", id)
		}
	}
}

func TestMapPathToControlsBoundariesAndDarwinPrivate(t *testing.T) {
	cases := []struct {
		path   string
		domain string
	}{
		{"/etc/ssh/sshd_config", "ssh"},
		{`\etc\ssh\sshd_config`, "ssh"},
		{"/etc/ssh", "ssh"},
		{"/private/etc/ssh/sshd_config", "ssh"},
		{"/etc/sudoers", "sudo"},
		{"/etc/sudoers.d/ops", "sudo"},
		{"/private/etc/sudoers.d/ops", "sudo"},
		{"/etc/passwd", "auth"},
		{"/etc/shadow", "auth"},
		{"/etc/group", "auth"},
		{"/etc/pam.d/sshd", "auth"},
		{"/etc/systemd/system/app.service", "services"},
		{"/etc/init.d/app", "services"},
		{"/etc/crontab", "persistence"},
		{"/etc/cron.d/backup", "persistence"},
		{"/etc/cron.daily/logrotate", "persistence"},
		{"/etc/cron.allow", "persistence"},
		{"/var/spool/cron/crontabs/root", "persistence"},
		{"/etc/nftables.conf", "network"},
		{"/etc/nftables/rules.nft", "network"},
		{"/etc/iptables/rules.v4", "network"},
		{"/etc/iptables.rules", "network"},
		{"/etc/ufw/user.rules", "network"},
		{"/var/lib/dpkg/status", "packages"},
		{"/var/lib/rpm/rpmdb.sqlite", "packages"},
		{"/lib/apk/db/installed", "packages"},
		{"/etc/sysctl.conf", "kernel"},
		{"/etc/sysctl.d/99-hardening.conf", "kernel"},
		{"/usr/bin/sudo", "integrity"},
		{"/usr/sbin/sshd", "integrity"},
		// False-prefix regressions: must fall back to generic filesystem domain.
		{"/etc/ssh-backup/sshd_config", "filesystem"},
		{"/usr/bin_extra/tool", "filesystem"},
		{"/usr/sbin_old/daemon", "filesystem"},
		{"/etc/systemd-notes/readme.txt", "filesystem"},
		{"/etc/sudoers-old", "filesystem"},
		{"/etc/sysctl-notes.txt", "filesystem"},
		{"/etc/cron-notes/readme.txt", "filesystem"},
		{"/etc/pam.d-backup/sshd", "filesystem"},
		{"/etc/ufw-backup/user.rules", "filesystem"},
		{"/etc/nftables-backup/rules", "filesystem"},
		{"/etc/iptables-backup/rules", "filesystem"},
		{"/var/lib/dpkg-old/status", "filesystem"},
		{"/opt/custom/file.conf", "filesystem"},
	}
	for _, tc := range cases {
		doms, ctrls := MapPathToControls(tc.path)
		if len(doms) == 0 || doms[0] != tc.domain || len(ctrls) == 0 {
			t.Errorf("MapPathToControls(%q) = %v, %v; want primary domain %q", tc.path, doms, ctrls, tc.domain)
		}
	}
}

func TestScheduleReassessmentCoalescingAndErrors(t *testing.T) {
	// Empty events and nil callback.
	emptyRes, err := ScheduleReassessment(context.Background(), nil, 0, nil)
	if err != nil || emptyRes.EventCount != 0 {
		t.Fatalf("empty ScheduleReassessment: err=%v res=%+v", err, emptyRes)
	}
	nilFnRes, err := ScheduleReassessment(context.Background(), []Event{{Path: "/etc/ssh/sshd_config"}}, 0, nil)
	if err != nil || !reflect.DeepEqual(nilFnRes.Domains, []string{"ssh"}) {
		t.Fatalf("nil fn ScheduleReassessment: err=%v res=%+v", err, nilFnRes)
	}

	// Coalesces and deduplicates pre-populated and path-derived domains/controls.
	var gotDoms, gotCtrls []string
	res, err := ScheduleReassessment(context.Background(), []Event{
		{Path: "/etc/ssh/sshd_config"},
		{Path: "/etc/ssh/ssh_config"},
		{Path: "/tmp/custom", ImpactedDomains: []string{"custom"}, ImpactedControls: []string{"LASA-FS-001"}},
	}, 0, func(_ context.Context, doms, ctrls []string) (string, error) {
		gotDoms = doms
		gotCtrls = ctrls
		return "ok", nil
	})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if res.Detail != "ok" || res.EventCount != 3 {
		t.Fatalf("unexpected result: %+v", res)
	}
	if !reflect.DeepEqual(gotDoms, []string{"custom", "ssh"}) {
		t.Fatalf("domains = %v, want [custom ssh]", gotDoms)
	}
	if len(gotCtrls) != 6 {
		t.Fatalf("controls = %v, want 6 deduplicated entries", gotCtrls)
	}

	// Callback error preserved without BudgetExhausted/Cancelled.
	boom := errors.New("collector unavailable")
	errRes, err := ScheduleReassessment(context.Background(), []Event{{Path: "/etc/passwd"}}, time.Second, func(_ context.Context, _, _ []string) (string, error) {
		return "partial", boom
	})
	if !errors.Is(err, boom) || errRes.Error != boom.Error() || errRes.BudgetExhausted || errRes.Cancelled {
		t.Fatalf("unexpected error result: err=%v res=%+v", err, errRes)
	}

	// Deadline exhaustion.
	timeoutRes, err := ScheduleReassessment(context.Background(), []Event{{Path: "/etc/passwd"}}, 10*time.Millisecond, func(ctx context.Context, _, _ []string) (string, error) {
		<-ctx.Done()
		return "", ctx.Err()
	})
	if !errors.Is(err, context.DeadlineExceeded) || !timeoutRes.BudgetExhausted {
		t.Fatalf("expected budget exhausted, got err=%v res=%+v", err, timeoutRes)
	}

	// Parent cancellation.
	cctx, cancel := context.WithCancel(context.Background())
	cancel()
	cancelRes, err := ScheduleReassessment(cctx, []Event{{Path: "/etc/passwd"}}, 0, func(ctx context.Context, _, _ []string) (string, error) {
		return "", ctx.Err()
	})
	if !errors.Is(err, context.Canceled) || !cancelRes.Cancelled {
		t.Fatalf("expected cancelled, got err=%v res=%+v", err, cancelRes)
	}
}

func TestReconcileSymlinkReplacementAndCheckpointNonRegular(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "config.conf")
	decoy := filepath.Join(dir, "decoy.conf")
	if err := os.WriteFile(target, []byte("original\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(decoy, []byte("decoy\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	base, err := CaptureBaseline([]string{dir}, TrustLocalGenerated, 64)
	if err != nil {
		t.Fatal(err)
	}
	if !base.Complete {
		t.Fatalf("expected complete baseline, got %+v", base)
	}
	// Replace baselined regular file with a symlink.
	if err := os.Remove(target); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(decoy, target); err != nil {
		t.Fatal(err)
	}
	rep, err := Reconcile(base, 64)
	if err != nil {
		t.Fatal(err)
	}
	if rep.Complete {
		t.Fatalf("reconcile after symlink replacement must set Complete=false, got %+v", rep)
	}
	found := false
	for _, d := range rep.Drifts {
		if d.Path == target && d.Kind == "integrity_unknown" {
			found = true
		}
	}
	if !found {
		t.Fatalf("expected integrity_unknown drift for symlink-replaced file %s, got %+v", target, rep.Drifts)
	}

	if _, err := LoadCheckpoint(dir); err == nil || !strings.Contains(err.Error(), "not a regular file") {
		t.Fatalf("expected LoadCheckpoint to reject directory as not a regular file, got %v", err)
	}
}
