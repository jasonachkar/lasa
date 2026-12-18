//go:build linux

package fim

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestReconcileDetectsSUIDChangeAndMissingDigestUnknown(t *testing.T) {
	dir := t.TempDir()
	f := filepath.Join(dir, "tool")
	if err := os.WriteFile(f, []byte("hello"), 0o755); err != nil {
		t.Fatal(err)
	}
	base, err := CaptureBaseline([]string{dir}, TrustLocalGenerated, 100)
	if err != nil {
		t.Fatal(err)
	}
	// Apply SUID bit while keeping perm bits 0755 identical.
	if err := os.Chmod(f, 0o755|os.ModeSetuid); err != nil {
		t.Fatal(err)
	}
	rep, err := Reconcile(base, 100)
	if err != nil {
		t.Fatal(err)
	}
	foundMeta := false
	for _, d := range rep.Drifts {
		if d.Path == f && d.Kind == "modified_metadata" {
			foundMeta = true
		}
	}
	if !foundMeta {
		t.Fatalf("expected Reconcile to detect SUID bit addition as modified_metadata, got %+v", rep.Drifts)
	}

	// Simulate >32 MiB file whose digest was skipped (empty SHA256): Reconcile must report integrity_unknown & Complete=false.
	entry := base.Entries[f]
	entry.SHA256 = ""
	entry.DigestSkippedReason = "exceeds_max_hash_bytes"
	entry.Mode = 0o4755
	base.Entries[f] = entry
	rep2, err := Reconcile(base, 100)
	if err != nil {
		t.Fatal(err)
	}
	if rep2.Complete {
		t.Fatalf("expected Complete=false when content digest is unavailable, got %+v", rep2)
	}
	foundUnk := false
	for _, d := range rep2.Drifts {
		if d.Path == f && d.Kind == "integrity_unknown" {
			foundUnk = true
		}
	}
	if !foundUnk {
		t.Fatalf("expected integrity_unknown drift for unhashed entry, got %+v", rep2.Drifts)
	}
}

func TestMovedMonitoredRootDropsWatchesAndStopsEmitting(t *testing.T) {
	parent := t.TempDir()
	root := filepath.Join(parent, "monitored")
	moved := filepath.Join(parent, "outside")
	if err := os.MkdirAll(root, 0o755); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()

	done := make(chan Summary, 1)
	go func() {
		sum, _ := Watch(ctx, Options{Paths: []string{root}, Recursive: true, Duration: 1200 * time.Millisecond})
		done <- sum
	}()

	time.Sleep(150 * time.Millisecond)
	if err := os.Rename(root, moved); err != nil {
		t.Fatal(err)
	}
	time.Sleep(200 * time.Millisecond)
	// Write inside the moved-out directory; LASA must NOT emit ghost events under old root path.
	if err := os.WriteFile(filepath.Join(moved, "ghost.txt"), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}

	sum := <-done
	if !sum.RootReplaced || !sum.GapDetected {
		t.Fatalf("expected RootReplaced=true and GapDetected=true after moving root, got %+v", sum)
	}
	for _, ev := range sum.Events {
		if filepath.Base(ev.Path) == "ghost.txt" {
			t.Fatalf("moved-out root emitted ghost event %+v", ev)
		}
	}
}
