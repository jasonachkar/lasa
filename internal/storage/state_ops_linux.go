//go:build linux

package storage

import (
	"fmt"
	"io"
	"os"
	"strings"

	"golang.org/x/sys/unix"
)

func validBaseName(base string) error {
	if base == "" || base == "." || base == ".." || strings.ContainsAny(base, `/\`) || strings.ContainsRune(base, 0) {
		return fmt.Errorf("invalid base filename %q", base)
	}
	return nil
}

// LockExclusive acquires a non-blocking exclusive flock directly on the pinned
// state directory descriptor (never reopening a replaceable path).
func (s *State) LockExclusive() error {
	if s == nil || s.dir == nil {
		return fmt.Errorf("state directory is closed")
	}
	if err := unix.Flock(int(s.dir.Fd()), unix.LOCK_EX|unix.LOCK_NB); err != nil {
		return fmt.Errorf("state directory is locked by another operation: %w", err)
	}
	return nil
}

// Unlock releases the flock held on the pinned state directory descriptor.
func (s *State) Unlock() error {
	if s == nil || s.dir == nil {
		return nil
	}
	return unix.Flock(int(s.dir.Fd()), unix.LOCK_UN)
}

// AtomicFile writes b atomically to base inside the pinned state directory
// using openat(O_CREAT|O_EXCL|O_NOFOLLOW), fsync, renameat, and dir fsync.
func (s *State) AtomicFile(base string, b []byte) error {
	if s == nil || s.dir == nil {
		return fmt.Errorf("state directory is closed")
	}
	if err := validBaseName(base); err != nil {
		return err
	}
	return atomicAt(s.dir, base, b)
}

// ReadFile reads a bounded regular file directly beneath the pinned state
// directory descriptor using openat(O_RDONLY|O_NOFOLLOW|O_NONBLOCK|O_CLOEXEC).
func (s *State) ReadFile(base string, limit int64) ([]byte, error) {
	if s == nil || s.dir == nil {
		return nil, fmt.Errorf("state directory is closed")
	}
	if err := validBaseName(base); err != nil {
		return nil, err
	}
	fd, err := unix.Openat(int(s.dir.Fd()), base, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	f := os.NewFile(uintptr(fd), base)
	defer func() { _ = f.Close() }()
	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil {
		return nil, err
	}
	if st.Mode&unix.S_IFMT != unix.S_IFREG {
		return nil, fmt.Errorf("state file %q is not a regular file", base)
	}
	if st.Size > limit {
		return nil, fmt.Errorf("state file %q exceeds %d byte cap", base, limit)
	}
	raw, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(raw)) > limit {
		return nil, fmt.Errorf("state file %q exceeds %d byte cap", base, limit)
	}
	return raw, nil
}
