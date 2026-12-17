//go:build linux

package fim

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestRecursiveDynamicDirsRenameCorrelationAndReconciliation(t *testing.T) {
	dir := t.TempDir()
	cpPath := filepath.Join(t.TempDir(), "fim-checkpoint.json")
	orig := filepath.Join(dir, "base.conf")
	if err := os.WriteFile(orig, []byte("v1\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	// Capture trusted user-approved baseline before changes.
	base, err := CaptureBaseline([]string{dir}, TrustUserApproved, 512)
	if err != nil {
		t.Fatalf("CaptureBaseline: %v", err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan Summary, 1)
	errCh := make(chan error, 1)
	go func() {
		sum, werr := Watch(ctx, Options{
			Paths:          []string{dir},
			Duration:       3 * time.Second,
			Recursive:      true,
			SameDeviceOnly: true,
			CoalesceWindow: 10 * time.Millisecond,
			CheckpointPath: cpPath,
		})
		if werr != nil {
			errCh <- werr
			return
		}
		done <- sum
	}()

	time.Sleep(150 * time.Millisecond)
	// 1. Dynamically create a subdirectory and write a file inside it!
	sub := filepath.Join(dir, "subdir")
	if err := os.Mkdir(sub, 0o755); err != nil {
		t.Fatal(err)
	}
	time.Sleep(120 * time.Millisecond)
	subFile := filepath.Join(sub, "nested.conf")
	if err := os.WriteFile(subFile, []byte("nested\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	// 2. Rename base.conf -> renamed.conf to test cookie correlation!
	renamed := filepath.Join(dir, "renamed.conf")
	if err := os.Rename(orig, renamed); err != nil {
		t.Fatal(err)
	}
	time.Sleep(250 * time.Millisecond)
	cancel()

	select {
	case werr := <-errCh:
		t.Fatalf("Watch failed: %v", werr)
	case sum := <-done:
		if sum.DynamicDirsAdded < 1 {
			t.Errorf("expected >= 1 dynamic subdir added, got %d", sum.DynamicDirsAdded)
		}
		if sum.Health == nil || !sum.Health.Healthy {
			t.Errorf("expected healthy monitoring report, got %+v", sum.Health)
		}
		foundRename := false
		foundNested := false
		for _, ev := range sum.Events {
			if ev.Path == renamed && ev.RenamedFrom == orig {
				foundRename = true
			}
			if ev.Path == subFile {
				foundNested = true
			}
		}
		if !foundRename {
			t.Errorf("expected rename correlation %s -> %s in events: %+v", orig, renamed, sum.Events)
		}
		if !foundNested {
			t.Errorf("expected event inside dynamically created subdir %s", subFile)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Watch timed out on cancel")
	}

	// Verify persistent checkpoint was written and loads cleanly.
	cp, err := LoadCheckpoint(cpPath)
	if err != nil || cp.EventCount == 0 {
		t.Fatalf("expected valid checkpoint with events, got err=%v cp=%+v", err, cp)
	}

	// Verify baseline reconciliation detects removal + additions without modifying base!
	rep, err := Reconcile(base, 512)
	if err != nil {
		t.Fatalf("Reconcile: %v", err)
	}
	if rep.TrustSource != TrustUserApproved || rep.DriftCount < 2 {
		t.Fatalf("expected >= 2 drifts against user_approved baseline, got %+v", rep)
	}

	// Verify event-to-control mapping for SSH and systemd paths.
	doms, ctrls := MapPathToControls("/etc/ssh/sshd_config")
	if len(doms) == 0 || doms[0] != "ssh" || len(ctrls) == 0 {
		t.Fatalf("unexpected control mapping for /etc/ssh/sshd_config: %v %v", doms, ctrls)
	}

	// Verify incomplete budget reconciliation reports enumeration_incomplete_unknown (never confirmed_removed!)
	budgetDir := t.TempDir()
	_ = os.WriteFile(filepath.Join(budgetDir, "a.conf"), []byte("1"), 0o600)
	_ = os.WriteFile(filepath.Join(budgetDir, "b.conf"), []byte("2"), 0o600)
	fullBase, err := CaptureBaseline([]string{budgetDir}, TrustUserApproved, 10)
	if err != nil || !fullBase.Complete || len(fullBase.Entries) != 2 {
		t.Fatalf("expected complete 2-file baseline, got %+v err=%v", fullBase, err)
	}
	truncRep, err := Reconcile(fullBase, 1) // budget=1 forces truncation while b.conf still exists!
	if err != nil || truncRep.Complete {
		t.Fatalf("expected incomplete reconciliation report on budget=1, got %+v err=%v", truncRep, err)
	}
	for _, dr := range truncRep.Drifts {
		if dr.Kind == "confirmed_removed" {
			t.Fatalf("FALSE REMOVAL: existing file omitted by budget=1 must NEVER be marked confirmed_removed: %+v", dr)
		}
	}

	// Verify ScheduleReassessment coalesces events and invokes callback within budget.
	called := false
	reRes, err := ScheduleReassessment(context.Background(), []Event{
		{Path: "/etc/ssh/sshd_config"},
		{Path: "/etc/sudoers.d/admin"},
	}, 2*time.Second, func(_ context.Context, domains, controls []string) (string, error) {
		called = true
		if len(domains) < 2 || len(controls) < 3 {
			t.Errorf("expected coalesced ssh+sudo domains/controls, got %v %v", domains, controls)
		}
		return "reassessed", nil
	})
	if err != nil || !called || reRes.Detail != "reassessed" {
		t.Fatalf("ScheduleReassessment failed: err=%v called=%v res=%+v", err, called, reRes)
	}
}

func TestFIMPrunesWatchesWhenDirectoryMovesOutsideAuthorizedRoot(t *testing.T) {
	monitored := t.TempDir()
	outside := t.TempDir()
	sub := filepath.Join(monitored, "child")
	if err := os.Mkdir(sub, 0o755); err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan Summary, 1)
	go func() {
		sum, _ := Watch(ctx, Options{
			Paths:            []string{monitored},
			Duration:         2 * time.Second,
			Recursive:        true,
			MoveExpireWindow: 150 * time.Millisecond,
		})
		done <- sum
	}()

	time.Sleep(150 * time.Millisecond)
	movedOut := filepath.Join(outside, "child")
	if err := os.Rename(sub, movedOut); err != nil {
		t.Fatal(err)
	}
	time.Sleep(350 * time.Millisecond)
	cancel()

	sum := <-done
	if sum.OutOfScopePruned < 1 {
		t.Fatalf("expected moved-out directory watch to be pruned (OutOfScopePruned >= 1), got %+v", sum)
	}
	for _, wp := range sum.WatchedPaths {
		if wp == sub || wp == movedOut {
			t.Fatalf("moved-out directory %q must NOT remain in active WatchedPaths: %v", wp, sum.WatchedPaths)
		}
	}
}

func TestFIMMovedOutTreeSuppressesGhostEventsAndPendingMovesExhaustion(t *testing.T) {
	// Part A: Writing inside a moved-out directory BEFORE MoveExpireWindow elapses
	// MUST NOT emit ghost events under the stale original in-scope path!
	monitored := t.TempDir()
	outside := t.TempDir()
	sub := filepath.Join(monitored, "child")
	if err := os.Mkdir(sub, 0o755); err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan Summary, 1)
	go func() {
		sum, _ := Watch(ctx, Options{
			Paths:            []string{monitored},
			Duration:         2 * time.Second,
			Recursive:        true,
			MoveExpireWindow: 400 * time.Millisecond,
		})
		done <- sum
	}()

	time.Sleep(120 * time.Millisecond)
	movedOut := filepath.Join(outside, "child")
	if err := os.Rename(sub, movedOut); err != nil {
		t.Fatal(err)
	}
	// Write inside outside/child IMMEDIATELY while move cookie is still pending!
	time.Sleep(40 * time.Millisecond)
	if err := os.WriteFile(filepath.Join(movedOut, "ghost.conf"), []byte("out-of-scope"), 0o600); err != nil {
		t.Fatal(err)
	}
	time.Sleep(500 * time.Millisecond)
	cancel()

	sum := <-done
	for _, ev := range sum.Events {
		if filepath.Base(ev.Path) == "ghost.conf" {
			t.Fatalf("GHOST EVENT: file written inside moved-out dir was emitted as in-scope event: %+v", ev)
		}
	}
	if sum.OutOfScopePruned < 1 {
		t.Fatalf("expected moved-out subtree to be pruned, got %+v", sum)
	}

	// Part B: Pending rename-cookie table exhaustion MUST mark PendingMovesExhausted + GapDetected + unhealthy!
	m2 := t.TempDir()
	o2 := t.TempDir()
	f1 := filepath.Join(m2, "f1.conf")
	f2 := filepath.Join(m2, "f2.conf")
	_ = os.WriteFile(f1, []byte("1"), 0o600)
	_ = os.WriteFile(f2, []byte("2"), 0o600)

	ctx2, cancel2 := context.WithCancel(context.Background())
	defer cancel2()
	done2 := make(chan Summary, 1)
	go func() {
		s2, _ := Watch(ctx2, Options{
			Paths:            []string{m2},
			Duration:         2 * time.Second,
			Recursive:        true,
			MaxPendingMoves:  1,
			MoveExpireWindow: 5 * time.Second,
		})
		done2 <- s2
	}()
	time.Sleep(120 * time.Millisecond)
	_ = os.Rename(f1, filepath.Join(o2, "f1.conf"))
	_ = os.Rename(f2, filepath.Join(o2, "f2.conf"))
	time.Sleep(200 * time.Millisecond)
	cancel2()

	s2 := <-done2
	if !s2.PendingMovesExhausted || !s2.GapDetected || s2.Health == nil || s2.Health.Healthy {
		t.Fatalf("expected PendingMovesExhausted + GapDetected + unhealthy on rename table overflow, got %+v health=%+v", s2, s2.Health)
	}
}
