//go:build darwin || linux || windows

package storage

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestRejectAliasedPrivateFile(t *testing.T) {
	p := filepath.Join(t.TempDir(), "private")
	d, err := OpenState(p)
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	if err = d.AtomicFile("registry", []byte("fixture")); err != nil {
		t.Fatal(err)
	}
	if err = os.Link(filepath.Join(p, "registry"), filepath.Join(p, "alias")); err != nil {
		t.Fatal(err)
	}
	if _, err = d.ReadPrivateFile("registry", 64, PrivateFilePolicy{MaxModeBits: 0600, RequireOwnerEUID: true}); err == nil {
		t.Error("private file also visible through second link")
	}
}

func TestWaitForStateLock(t *testing.T) {
	path := filepath.Join(t.TempDir(), "private")
	d, err := OpenState(path)
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	d2, err := OpenExistingState(path)
	if err != nil {
		t.Fatal(err)
	}
	defer d2.Close()
	if err = d.LockExclusive(); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Millisecond)
	defer cancel()
	if err = d2.LockExclusiveContext(ctx); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("unexpected lock error %v", err)
	}
	if err = d.Unlock(); err != nil {
		t.Fatal(err)
	}
	if err = d2.LockExclusiveContext(t.Context()); err != nil {
		t.Fatal(err)
	}
	if err = d2.Unlock(); err != nil {
		t.Fatal(err)
	}
}
