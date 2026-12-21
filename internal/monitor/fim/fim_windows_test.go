//go:build windows

package fim

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// TestWindowsFIMCreateModifyRenameDelete exercises the real
// ReadDirectoryChangesW watch loop against a real NTFS directory -- the
// first time this package's windows-only code has ever run, since
// internal/monitor/fim had no test file covering it before this commit.
func TestWindowsFIMCreateModifyRenameDelete(t *testing.T) {
	dir := t.TempDir()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	done := make(chan Summary, 1)
	errCh := make(chan error, 1)
	go func() {
		sum, err := Watch(ctx, Options{
			Paths:     []string{dir},
			Duration:  5 * time.Second,
			Recursive: true,
		})
		if err != nil {
			errCh <- err
			return
		}
		done <- sum
	}()

	time.Sleep(150 * time.Millisecond)

	alpha := filepath.Join(dir, "alpha.conf")
	if err := os.WriteFile(alpha, []byte("v1\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	time.Sleep(150 * time.Millisecond)

	f, err := os.OpenFile(alpha, os.O_WRONLY|os.O_APPEND, 0)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.WriteString("v2-modified\n"); err != nil {
		_ = f.Close()
		t.Fatal(err)
	}
	_ = f.Close()
	time.Sleep(150 * time.Millisecond)

	renamed := filepath.Join(dir, "alpha-renamed.conf")
	if err := os.Rename(alpha, renamed); err != nil {
		t.Fatal(err)
	}
	time.Sleep(150 * time.Millisecond)

	if err := os.Remove(renamed); err != nil {
		t.Fatal(err)
	}
	time.Sleep(200 * time.Millisecond)
	cancel()

	select {
	case err := <-errCh:
		t.Fatalf("Watch failed: %v", err)
	case sum := <-done:
		if len(sum.Events) == 0 {
			t.Fatal("expected at least one real FIM event; ReadDirectoryChangesW reported nothing")
		}
		var sawCreate, sawModify, sawRename, sawDelete bool
		for _, ev := range sum.Events {
			for _, action := range ev.Actions {
				switch action {
				case "create":
					sawCreate = true
				case "modify":
					sawModify = true
				case "rename", "moved_to":
					sawRename = true
				case "delete":
					sawDelete = true
				}
			}
		}
		if !sawCreate {
			t.Errorf("expected a create event among %+v", sum.Events)
		}
		if !sawModify {
			t.Errorf("expected a modify event among %+v", sum.Events)
		}
		if !sawRename {
			t.Errorf("expected a rename event among %+v", sum.Events)
		}
		if !sawDelete {
			t.Errorf("expected a delete event among %+v", sum.Events)
		}
		if sum.Health == nil {
			t.Error("expected a non-nil HealthReport")
		}
		if len(sum.WatchedPaths) != 1 {
			t.Errorf("expected exactly one watched path, got %+v", sum.WatchedPaths)
		}
	case <-time.After(6 * time.Second):
		t.Fatal("Watch did not exit cleanly")
	}
}

// TestWindowsFIMMaxEventsCap confirms a bounded event queue reports
// EventCapHit/GapDetected and an unhealthy backpressure HealthReport rather
// than silently growing without limit or silently dropping events unseen.
func TestWindowsFIMMaxEventsCap(t *testing.T) {
	dir := t.TempDir()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	done := make(chan Summary, 1)
	errCh := make(chan error, 1)
	go func() {
		sum, err := Watch(ctx, Options{
			Paths:     []string{dir},
			Duration:  4 * time.Second,
			MaxEvents: 2,
		})
		if err != nil {
			errCh <- err
			return
		}
		done <- sum
	}()

	time.Sleep(150 * time.Millisecond)
	for i := 0; i < 6; i++ {
		p := filepath.Join(dir, string(rune('a'+i))+".conf")
		if err := os.WriteFile(p, []byte("burst\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		time.Sleep(40 * time.Millisecond)
	}
	time.Sleep(200 * time.Millisecond)
	cancel()

	select {
	case err := <-errCh:
		t.Fatalf("Watch failed: %v", err)
	case sum := <-done:
		if !sum.EventCapHit {
			t.Errorf("expected EventCapHit=true, got %+v", sum)
		}
		if !sum.GapDetected {
			t.Error("expected GapDetected=true on EventCapHit")
		}
		if len(sum.Events) > 2 {
			t.Errorf("expected at most 2 events (bounded), got %d", len(sum.Events))
		}
		if sum.Health == nil || sum.Health.Healthy {
			t.Errorf("expected an unhealthy HealthReport on event-cap backpressure, got %+v", sum.Health)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Watch did not exit cleanly")
	}
}

// TestWindowsFIMCheckpointRoundTrip confirms a persisted checkpoint is
// written on completion and a subsequent run picks up a recorded gap.
func TestWindowsFIMCheckpointRoundTrip(t *testing.T) {
	dir := t.TempDir()
	cpPath := filepath.Join(t.TempDir(), "fim-checkpoint.json")

	ctx, cancel := context.WithTimeout(context.Background(), 1500*time.Millisecond)
	defer cancel()
	sum, err := Watch(ctx, Options{
		Paths:          []string{dir},
		Duration:       1 * time.Second,
		CheckpointPath: cpPath,
	})
	if err != nil {
		t.Fatalf("first Watch failed: %v", err)
	}
	if sum.Health == nil || sum.Health.PriorCheckpointFound {
		t.Errorf("expected no prior checkpoint on the first run, got %+v", sum.Health)
	}

	cp, err := LoadCheckpoint(cpPath)
	if err != nil {
		t.Fatalf("LoadCheckpoint after first run: %v", err)
	}
	if len(cp.WatchedPaths) != 1 {
		t.Errorf("expected one watched path in the persisted checkpoint, got %+v", cp.WatchedPaths)
	}

	ctx2, cancel2 := context.WithTimeout(context.Background(), 1500*time.Millisecond)
	defer cancel2()
	sum2, err := Watch(ctx2, Options{
		Paths:          []string{dir},
		Duration:       1 * time.Second,
		CheckpointPath: cpPath,
	})
	if err != nil {
		t.Fatalf("second Watch failed: %v", err)
	}
	if sum2.Health == nil || !sum2.Health.PriorCheckpointFound {
		t.Errorf("expected the second run to find the prior checkpoint, got %+v", sum2.Health)
	}
}

// TestWindowsFIMInstantCancel confirms CancelIoEx-based shutdown returns
// promptly rather than blocking for the full requested Duration.
func TestWindowsFIMInstantCancel(t *testing.T) {
	dir := t.TempDir()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	done := make(chan Summary, 1)
	errCh := make(chan error, 1)
	go func() {
		sum, err := Watch(ctx, Options{
			Paths:    []string{dir},
			Duration: 10 * time.Second,
		})
		if err != nil {
			errCh <- err
			return
		}
		done <- sum
	}()

	time.Sleep(150 * time.Millisecond)
	cancelAt := time.Now()
	cancel()

	select {
	case err := <-errCh:
		t.Fatalf("Watch failed: %v", err)
	case <-done:
		if elapsed := time.Since(cancelAt); elapsed > 1*time.Second {
			t.Errorf("expected prompt cancellation (<1s), took %v", elapsed)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Watch did not cancel cleanly")
	}
}

// TestWindowsFIMNoPathsRejected confirms Watch refuses an empty Paths list
// rather than silently watching nothing and reporting a clean summary.
func TestWindowsFIMNoPathsRejected(t *testing.T) {
	_, err := Watch(context.Background(), Options{})
	if err == nil {
		t.Fatal("expected an error for zero watch paths")
	}
}
