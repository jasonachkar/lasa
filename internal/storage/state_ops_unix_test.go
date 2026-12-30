//go:build linux || darwin

package storage

import (
	"fmt"
	"os"
	"path/filepath"
	"testing"
)

func TestAtomicWithParentsAndValidBaseName(t *testing.T) {
	base := t.TempDir()
	target := filepath.Join(base, "nested", "priv", "report.json")
	if err := AtomicWithParents(target, []byte(`{"ok":true}`)); err != nil {
		t.Fatalf("AtomicWithParents: %v", err)
	}
	got, err := Read(target, 128)
	if err != nil || string(got) != `{"ok":true}` {
		t.Fatalf("Read after AtomicWithParents = (%q, %v)", got, err)
	}

	// Symlink parent must be rejected.
	outside := t.TempDir()
	link := filepath.Join(base, "link")
	if err := os.Symlink(outside, link); err != nil {
		t.Fatal(err)
	}
	if err := AtomicWithParents(filepath.Join(link, "escaped.json"), []byte("bad")); err == nil {
		t.Fatal("AtomicWithParents followed symlink parent")
	}

	for _, bad := range []string{"", ".", "..", "a/b", `a\b`, "a\x00b"} {
		if err := validBaseName(bad); err == nil {
			t.Errorf("validBaseName(%q) unexpectedly accepted", bad)
		}
	}
	if err := validBaseName("valid-file.json"); err != nil {
		t.Errorf("validBaseName rejected valid name: %v", err)
	}
	if os.Geteuid() != 0 {
		if _, _, ok := invokingOwner(uint32(os.Geteuid())); ok {
			t.Error("invokingOwner unexpectedly returned true for non-root")
		}
	}
}

func TestStateFileOpsUnix(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "state")
	s, err := OpenState(dir)
	if err != nil {
		t.Fatalf("OpenState: %v", err)
	}
	defer s.Close()

	// CreateExclusiveFile: rejects permissive mode, succeeds once, fails on duplicate.
	if err := s.CreateExclusiveFile("badmode", []byte("x"), 0o644); err == nil {
		t.Fatal("CreateExclusiveFile accepted group/other mode bits")
	}
	if err := s.CreateExclusiveFile("secret", []byte("hello"), 0o600); err != nil {
		t.Fatalf("CreateExclusiveFile: %v", err)
	}
	if err := s.CreateExclusiveFile("secret", []byte("again"), 0o600); err == nil {
		t.Fatal("CreateExclusiveFile overwrote existing file")
	}

	// FileExists: true for regular, false for missing/dir, error for symlink.
	if ok, err := s.FileExists("secret"); err != nil || !ok {
		t.Fatalf("FileExists(secret) = (%v, %v), want (true, nil)", ok, err)
	}
	if ok, err := s.FileExists("absent"); err != nil || ok {
		t.Fatalf("FileExists(absent) = (%v, %v), want (false, nil)", ok, err)
	}
	if err := os.Mkdir(filepath.Join(dir, "subdir"), 0o700); err != nil {
		t.Fatal(err)
	}
	if ok, err := s.FileExists("subdir"); err != nil || ok {
		t.Fatalf("FileExists(subdir) = (%v, %v), want (false, nil)", ok, err)
	}
	if err := os.Symlink(filepath.Join(dir, "secret"), filepath.Join(dir, "sym")); err != nil {
		t.Fatal(err)
	}
	if _, err := s.FileExists("sym"); err == nil {
		t.Fatal("FileExists followed symlink")
	}

	// ReadFile: round-trip, size cap, symlink refusal, invalid name.
	if data, err := s.ReadFile("secret", 10); err != nil || string(data) != "hello" {
		t.Fatalf("ReadFile(secret) = (%q, %v)", data, err)
	}
	if _, err := s.ReadFile("secret", 4); err == nil {
		t.Fatal("ReadFile ignored size limit")
	}
	if _, err := s.ReadFile("sym", 10); err == nil {
		t.Fatal("ReadFile followed symlink")
	}
	if _, err := s.ReadFile("../escape", 10); err == nil {
		t.Fatal("ReadFile accepted traversal name")
	}

	// UnlinkRegularFile: refuses symlink & directory, removes regular file.
	if err := s.UnlinkRegularFile("sym"); err == nil {
		t.Fatal("UnlinkRegularFile unlinked symlink")
	}
	if err := s.UnlinkRegularFile("subdir"); err == nil {
		t.Fatal("UnlinkRegularFile unlinked directory")
	}
	if err := s.UnlinkRegularFile("secret"); err != nil {
		t.Fatalf("UnlinkRegularFile(secret): %v", err)
	}
	if ok, err := s.FileExists("secret"); err != nil || ok {
		t.Fatalf("secret still exists after unlink: (%v, %v)", ok, err)
	}

	// Latest & Prune on State.
	if name, _, err := s.Latest(1024); err != nil || name != "" {
		t.Fatalf("Latest(empty) = (%q, %v), want empty", name, err)
	}
	for i := 1; i <= 3; i++ {
		name := fmt.Sprintf("scan-20261201T00000%d.000000000Z-%032x.json", i, i)
		if err := s.WriteSnapshot(name, []byte(fmt.Sprintf(`{"n":%d}`, i))); err != nil {
			t.Fatalf("WriteSnapshot(%d): %v", i, err)
		}
	}
	wantLatest := fmt.Sprintf("scan-20261201T000003.000000000Z-%032x.json", 3)
	if name, data, err := s.Latest(1024); err != nil || name != wantLatest || string(data) != `{"n":3}` {
		t.Fatalf("Latest = (%q, %q, %v)", name, data, err)
	}
	if _, err := s.Prune(0); err == nil {
		t.Fatal("Prune(0) unexpectedly succeeded")
	}
	removed, err := s.Prune(1)
	if err != nil || len(removed) != 2 {
		t.Fatalf("Prune(1) = (%v, %v), want 2 removed", removed, err)
	}
}
