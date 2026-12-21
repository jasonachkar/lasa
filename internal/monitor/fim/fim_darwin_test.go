//go:build darwin

package fim

import (
	"context"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

func TestDarwinKqueueFIMCreateModifyRenameDeleteAndControls(t *testing.T) {
	dir := t.TempDir()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	done := make(chan Summary, 1)
	errCh := make(chan error, 1)
	go func() {
		sum, err := Watch(ctx, Options{
			Paths:          []string{dir},
			Duration:       5 * time.Second,
			Recursive:      true,
			SameDeviceOnly: true,
		})
		if err != nil {
			errCh <- err
			return
		}
		done <- sum
	}()

	time.Sleep(120 * time.Millisecond)

	alpha := filepath.Join(dir, "alpha.conf")
	if err := os.WriteFile(alpha, []byte("v1\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	time.Sleep(120 * time.Millisecond)

	// In-place modify (append/overwrite) on the dynamically watched file.
	f, err := os.OpenFile(alpha, os.O_WRONLY|os.O_APPEND, 0)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.WriteString("v2-modified\n"); err != nil {
		_ = f.Close()
		t.Fatal(err)
	}
	_ = f.Close()
	time.Sleep(120 * time.Millisecond)

	// Attribute change.
	if err := os.Chmod(alpha, 0o640); err != nil {
		t.Fatal(err)
	}
	time.Sleep(120 * time.Millisecond)

	// Rename inside monitored directory.
	beta := filepath.Join(dir, "beta.conf")
	if err := os.Rename(alpha, beta); err != nil {
		t.Fatal(err)
	}
	time.Sleep(120 * time.Millisecond)

	// Delete renamed file.
	if err := os.Remove(beta); err != nil {
		t.Fatal(err)
	}
	time.Sleep(150 * time.Millisecond)

	cancel()

	select {
	case err := <-errCh:
		t.Fatalf("Watch failed: %v", err)
	case sum := <-done:
		if sum.Health == nil {
			t.Fatalf("expected non-nil HealthReport")
		}
		if !slices.Equal(sum.Health.ActiveSensors, []string{"darwin_kqueue_vnode"}) {
			t.Errorf("expected ActiveSensors=[darwin_kqueue_vnode], got %v", sum.Health.ActiveSensors)
		}
		if !sum.Health.Healthy {
			t.Errorf("expected Healthy=true, got health=%+v summary=%+v", sum.Health, sum)
		}

		var gotCreate, gotModify, gotAttrib, gotRename, gotDelete bool
		for _, ev := range sum.Events {
			if len(ev.ImpactedControls) == 0 || len(ev.ImpactedDomains) == 0 {
				t.Errorf("expected ImpactedControls and ImpactedDomains on event %+v", ev)
			}
			if ev.Path == alpha && slices.Contains(ev.Actions, "create") {
				gotCreate = true
			}
			if ev.Path == alpha && (slices.Contains(ev.Actions, "modify") || slices.Contains(ev.Actions, "extend")) {
				gotModify = true
			}
			if ev.Path == alpha && slices.Contains(ev.Actions, "attrib") {
				gotAttrib = true
			}
			if ev.Path == beta && slices.Contains(ev.Actions, "rename") && ev.RenamedFrom == alpha {
				gotRename = true
			}
			if ev.Path == beta && slices.Contains(ev.Actions, "delete") {
				gotDelete = true
			}
		}
		if !gotCreate || !gotModify || !gotAttrib || !gotRename || !gotDelete {
			t.Fatalf("missing expected lifecycle events (create=%v modify=%v attrib=%v rename=%v delete=%v); events=%+v",
				gotCreate, gotModify, gotAttrib, gotRename, gotDelete, sum.Events)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("Watch did not exit cleanly on cancellation")
	}
}

func TestDarwinKqueueFIMDynamicRecursiveSubdir(t *testing.T) {
	dir := t.TempDir()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	done := make(chan Summary, 1)
	errCh := make(chan error, 1)
	go func() {
		sum, err := Watch(ctx, Options{
			Paths:          []string{dir},
			Duration:       5 * time.Second,
			Recursive:      true,
			SameDeviceOnly: true,
		})
		if err != nil {
			errCh <- err
			return
		}
		done <- sum
	}()

	time.Sleep(120 * time.Millisecond)

	sub := filepath.Join(dir, "nested")
	if err := os.Mkdir(sub, 0o750); err != nil {
		t.Fatal(err)
	}
	time.Sleep(150 * time.Millisecond)

	child := filepath.Join(sub, "child.conf")
	if err := os.WriteFile(child, []byte("hello\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	time.Sleep(150 * time.Millisecond)

	cancel()

	select {
	case err := <-errCh:
		t.Fatalf("Watch failed: %v", err)
	case sum := <-done:
		if sum.DynamicDirsAdded < 1 {
			t.Errorf("expected DynamicDirsAdded >= 1, got %d", sum.DynamicDirsAdded)
		}
		if sum.Health == nil || !sum.Health.Healthy {
			t.Errorf("expected Healthy=true, got %+v", sum.Health)
		}
		foundChild := false
		for _, ev := range sum.Events {
			if ev.Path == child {
				foundChild = true
				break
			}
		}
		if !foundChild {
			t.Fatalf("expected event on dynamically watched nested file %s; events=%+v", child, sum.Events)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("Watch did not exit cleanly")
	}
}

func TestDarwinKqueueFIMSymlinkRejection(t *testing.T) {
	outside := t.TempDir()
	outsideFile := filepath.Join(outside, "secret.txt")
	if err := os.WriteFile(outsideFile, []byte("init\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	// 1. Explicit symlink root must be rejected.
	linkDir := t.TempDir()
	explicitLink := filepath.Join(linkDir, "explicit-link")
	if err := os.Symlink(outsideFile, explicitLink); err != nil {
		t.Fatal(err)
	}
	sum, err := Watch(context.Background(), Options{
		Paths:    []string{explicitLink},
		Duration: 200 * time.Millisecond,
	})
	if err == nil {
		t.Fatalf("expected error watching symlink-only root, got sum=%+v", sum)
	}
	if len(sum.WatchErrors) == 0 || !strings.Contains(sum.WatchErrors[0], "symlink not watched") {
		t.Errorf("expected symlink watch error, got %v", sum.WatchErrors)
	}

	// 2. Symlink inside a watched directory must never be followed or watched.
	watchDir := t.TempDir()
	innerLink := filepath.Join(watchDir, "escape")
	if err := os.Symlink(outsideFile, innerLink); err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan Summary, 1)
	errCh := make(chan error, 1)
	go func() {
		s, werr := Watch(ctx, Options{
			Paths:     []string{watchDir},
			Duration:  2 * time.Second,
			Recursive: true,
		})
		if werr != nil {
			errCh <- werr
			return
		}
		done <- s
	}()

	time.Sleep(120 * time.Millisecond)
	if err := os.WriteFile(outsideFile, []byte("modified-outside\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	time.Sleep(150 * time.Millisecond)
	cancel()

	select {
	case werr := <-errCh:
		t.Fatalf("Watch failed: %v", werr)
	case s := <-done:
		for _, wp := range s.WatchedPaths {
			if wp == innerLink || wp == outsideFile {
				t.Fatalf("symlink or target must never be watched; WatchedPaths=%v", s.WatchedPaths)
			}
		}
		if len(s.Events) != 0 {
			t.Fatalf("modifying external symlink target must not emit events; got %+v", s.Events)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("Watch timed out")
	}
}

func TestDarwinKqueueFIMMaxWatchesCap(t *testing.T) {
	dir := t.TempDir()
	for i := 0; i < 5; i++ {
		p := filepath.Join(dir, string(rune('a'+i))+".conf")
		if err := os.WriteFile(p, []byte("x\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}

	sum, err := Watch(context.Background(), Options{
		Paths:      []string{dir},
		Duration:   150 * time.Millisecond,
		MaxWatches: 2,
		Recursive:  true,
	})
	if err != nil {
		t.Fatalf("Watch failed: %v", err)
	}
	if len(sum.WatchedPaths) > 2 {
		t.Errorf("expected at most 2 watched paths, got %d (%v)", len(sum.WatchedPaths), sum.WatchedPaths)
	}
	if !sum.GapDetected {
		t.Errorf("expected GapDetected=true when MaxWatches cap hit, got %+v", sum)
	}
	if sum.Health == nil || sum.Health.Healthy {
		t.Errorf("expected Health.Healthy=false when MaxWatches cap hit, got %+v", sum.Health)
	}
	if sum.Health.WatchedCount >= sum.Health.ExpectedWatchCount {
		t.Errorf("expected WatchedCount (%d) < ExpectedWatchCount (%d)", sum.Health.WatchedCount, sum.Health.ExpectedWatchCount)
	}
}

func TestDarwinKqueueFIMMaxEventsCap(t *testing.T) {
	dir := t.TempDir()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	done := make(chan Summary, 1)
	errCh := make(chan error, 1)
	go func() {
		sum, err := Watch(ctx, Options{
			Paths:     []string{dir},
			Duration:  3 * time.Second,
			MaxEvents: 2,
		})
		if err != nil {
			errCh <- err
			return
		}
		done <- sum
	}()

	time.Sleep(120 * time.Millisecond)
	for i := 0; i < 6; i++ {
		p := filepath.Join(dir, string(rune('a'+i))+".conf")
		if err := os.WriteFile(p, []byte("burst\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		time.Sleep(30 * time.Millisecond)
	}
	time.Sleep(120 * time.Millisecond)
	cancel()

	select {
	case err := <-errCh:
		t.Fatalf("Watch failed: %v", err)
	case sum := <-done:
		if !sum.EventCapHit {
			t.Errorf("expected EventCapHit=true, got %+v", sum)
		}
		if !sum.GapDetected {
			t.Errorf("expected GapDetected=true on EventCapHit")
		}
		if len(sum.Events) != 2 {
			t.Errorf("expected len(Events)==2, got %d", len(sum.Events))
		}
		if sum.Health == nil || sum.Health.Healthy || !sum.Health.Backpressure || sum.Health.KnownDroppedEvents == 0 {
			t.Errorf("expected unhealthy backpressure HealthReport with dropped events, got %+v", sum.Health)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("Watch did not exit cleanly")
	}
}

func TestDarwinKqueueFIMCoalesceAndInstantCancel(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "burst.conf")
	if err := os.WriteFile(target, []byte("init\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan Summary, 1)
	errCh := make(chan error, 1)
	go func() {
		sum, err := Watch(ctx, Options{
			Paths:          []string{dir},
			Duration:       10 * time.Second,
			CoalesceWindow: 300 * time.Millisecond,
		})
		if err != nil {
			errCh <- err
			return
		}
		done <- sum
	}()

	time.Sleep(120 * time.Millisecond)
	for i := 0; i < 4; i++ {
		f, err := os.OpenFile(target, os.O_WRONLY|os.O_APPEND, 0)
		if err != nil {
			t.Fatal(err)
		}
		_, _ = f.WriteString("line\n")
		_ = f.Close()
		time.Sleep(25 * time.Millisecond)
	}
	time.Sleep(100 * time.Millisecond)

	cancelAt := time.Now()
	cancel()

	select {
	case err := <-errCh:
		t.Fatalf("Watch failed: %v", err)
	case sum := <-done:
		if elapsed := time.Since(cancelAt); elapsed > 500*time.Millisecond {
			t.Errorf("expected prompt cancellation (<500ms), took %v", elapsed)
		}
		coalesced := false
		for _, ev := range sum.Events {
			if ev.Path == target && ev.CoalescedCount > 1 {
				coalesced = true
				break
			}
		}
		if !coalesced {
			t.Errorf("expected coalesced event with CoalescedCount > 1 for %s; events=%+v", target, sum.Events)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("Watch did not cancel cleanly")
	}
}

func TestDarwinKqueueFIMRootReplacedInvalidation(t *testing.T) {
	parent := t.TempDir()
	rootDir := filepath.Join(parent, "monitored-root")
	if err := os.Mkdir(rootDir, 0o750); err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan Summary, 1)
	errCh := make(chan error, 1)
	go func() {
		sum, err := Watch(ctx, Options{
			Paths:    []string{rootDir},
			Duration: 3 * time.Second,
		})
		if err != nil {
			errCh <- err
			return
		}
		done <- sum
	}()

	time.Sleep(120 * time.Millisecond)
	movedAway := filepath.Join(parent, "moved-root")
	if err := os.Rename(rootDir, movedAway); err != nil {
		t.Fatal(err)
	}
	time.Sleep(150 * time.Millisecond)
	cancel()

	select {
	case err := <-errCh:
		t.Fatalf("Watch failed: %v", err)
	case sum := <-done:
		if !sum.RootReplaced {
			t.Errorf("expected RootReplaced=true after root rename, got %+v", sum)
		}
		if sum.InvalidatedWDs < 1 {
			t.Errorf("expected InvalidatedWDs >= 1, got %d", sum.InvalidatedWDs)
		}
		if !sum.GapDetected {
			t.Errorf("expected GapDetected=true after root rename")
		}
		if sum.Health == nil || sum.Health.Healthy {
			t.Errorf("expected Health.Healthy=false after root rename, got %+v", sum.Health)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("Watch timed out")
	}
}

func TestDarwinKqueueFIMCheckpointRoundTripAndBaseline(t *testing.T) {
	dir := t.TempDir()
	cpPath := filepath.Join(t.TempDir(), "fim-checkpoint.json")
	orig := filepath.Join(dir, "base.conf")
	if err := os.WriteFile(orig, []byte("baseline-v1\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	// Verify CaptureBaseline + Reconcile work cleanly on macOS.
	base, err := CaptureBaseline([]string{dir}, TrustUserApproved, 128)
	if err != nil || !base.Complete || len(base.Entries) != 1 {
		t.Fatalf("CaptureBaseline failed: err=%v base=%+v", err, base)
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan Summary, 1)
	errCh := make(chan error, 1)
	go func() {
		sum, werr := Watch(ctx, Options{
			Paths:          []string{dir},
			Duration:       3 * time.Second,
			CheckpointPath: cpPath,
		})
		if werr != nil {
			errCh <- werr
			return
		}
		done <- sum
	}()

	time.Sleep(120 * time.Millisecond)
	if err := os.WriteFile(orig, []byte("baseline-v2-changed\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	time.Sleep(150 * time.Millisecond)
	cancel()

	select {
	case werr := <-errCh:
		t.Fatalf("Watch failed: %v", werr)
	case sum := <-done:
		if len(sum.Events) == 0 {
			t.Fatalf("expected >=1 event before checkpoint save, got %+v", sum)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("Watch timed out")
	}

	cp, err := LoadCheckpoint(cpPath)
	if err != nil {
		t.Fatalf("LoadCheckpoint failed: %v", err)
	}
	if cp.Schema != "lasa.fim-checkpoint/v1" || cp.EventCount == 0 || len(cp.WatchedPaths) == 0 {
		t.Fatalf("unexpected checkpoint contents: %+v", cp)
	}

	// Verify baseline reconciliation detects the content modification on macOS.
	rep, err := Reconcile(base, 128)
	if err != nil || !rep.Complete || rep.DriftCount != 1 || rep.Drifts[0].Kind != "modified_content" {
		t.Fatalf("expected 1 modified_content drift, got err=%v rep=%+v", err, rep)
	}

	// Second session loading a gap-flagged checkpoint must carry forward gap awareness.
	cp.GapDetected = true
	cp.GapReason = "simulated prior offline gap"
	if err := SaveCheckpoint(cpPath, cp); err != nil {
		t.Fatalf("SaveCheckpoint: %v", err)
	}
	sum2, err := Watch(context.Background(), Options{
		Paths:          []string{dir},
		Duration:       120 * time.Millisecond,
		CheckpointPath: cpPath,
	})
	if err != nil {
		t.Fatalf("second Watch failed: %v", err)
	}
	if sum2.Health == nil || !sum2.Health.PriorCheckpointFound {
		t.Errorf("expected PriorCheckpointFound=true, got %+v", sum2.Health)
	}
	if !sum2.GapDetected || sum2.Health.Healthy {
		t.Errorf("expected carried-forward gap and Healthy=false, got sum=%+v health=%+v", sum2, sum2.Health)
	}
}
