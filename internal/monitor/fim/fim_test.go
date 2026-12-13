//go:build linux

package fim

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestInotifyFIMDetectsCreateModifyAndBounds(t *testing.T) {
	dir := t.TempDir()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	done := make(chan Summary, 1)
	errCh := make(chan error, 1)
	go func() {
		sum, err := Watch(ctx, Options{
			Paths:    []string{dir},
			Duration: 2 * time.Second,
		})
		if err != nil {
			errCh <- err
			return
		}
		done <- sum
	}()

	time.Sleep(150 * time.Millisecond)
	target := filepath.Join(dir, "watched.conf")
	if err := os.WriteFile(target, []byte("v1\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(target, []byte("v2\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	time.Sleep(250 * time.Millisecond)
	cancel()

	select {
	case err := <-errCh:
		t.Fatalf("Watch failed: %v", err)
	case sum := <-done:
		if len(sum.WatchedPaths) != 1 || len(sum.Events) == 0 {
			t.Fatalf("expected >=1 FIM event on watched file, got %+v", sum)
		}
		if sum.QueueOverflow {
			t.Fatalf("unexpected queue overflow on 2 writes: %+v", sum)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Watch did not terminate cleanly on cancellation")
	}
}
