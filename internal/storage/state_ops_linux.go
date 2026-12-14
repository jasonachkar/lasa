//go:build linux

package storage

import (
	"fmt"
	"io"
	"os"
	"path/filepath"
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

// PrivateFilePolicy constrains ownership and permission bits for sensitive
// descriptor-relative reads (signing keys, trust stores).
type PrivateFilePolicy struct {
	// MaxModeBits are the permission bits that may be set (e.g. 0o600).
	MaxModeBits uint32
	// RequireOwnerEUID requires the opened file to be owned by the caller.
	RequireOwnerEUID bool
}

// ReadPrivateFile reads a bounded regular file beneath the pinned directory
// after validating type, ownership, and permission bits on the opened FD.
func (s *State) ReadPrivateFile(base string, limit int64, pol PrivateFilePolicy) ([]byte, error) {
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
	mode := st.Mode & 0o777
	if pol.MaxModeBits != 0 && mode&^pol.MaxModeBits != 0 {
		return nil, fmt.Errorf("state file %q mode %04o exceeds allowed mask %04o", base, mode, pol.MaxModeBits)
	}
	if mode&0o177 != 0 {
		return nil, fmt.Errorf("state file %q must not be group/other accessible (mode %04o)", base, mode)
	}
	if pol.RequireOwnerEUID && int(st.Uid) != os.Geteuid() {
		return nil, fmt.Errorf("state file %q must be owned by the calling user", base)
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

// CreateExclusiveFile creates base with O_EXCL beneath the pinned directory.
// It refuses to replace an existing file. Mode must not grant group/other access.
func (s *State) CreateExclusiveFile(base string, b []byte, mode uint32) error {
	if s == nil || s.dir == nil {
		return fmt.Errorf("state directory is closed")
	}
	if err := validBaseName(base); err != nil {
		return err
	}
	if mode&0o177 != 0 {
		return fmt.Errorf("exclusive create mode must not grant group/other access")
	}
	fd, err := unix.Openat(int(s.dir.Fd()), base, unix.O_WRONLY|unix.O_CREAT|unix.O_EXCL|unix.O_NOFOLLOW|unix.O_CLOEXEC, mode)
	if err != nil {
		return err
	}
	f := os.NewFile(uintptr(fd), base)
	defer func() { _ = f.Close() }()
	if _, err := f.Write(b); err != nil {
		_ = unix.Unlinkat(int(s.dir.Fd()), base, 0)
		return err
	}
	if err := f.Sync(); err != nil {
		_ = unix.Unlinkat(int(s.dir.Fd()), base, 0)
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	return s.dir.Sync()
}

// UnlinkRegularFile removes a regular file beneath the pinned directory.
// Symlinks and non-regular files are refused.
func (s *State) UnlinkRegularFile(base string) error {
	if s == nil || s.dir == nil {
		return fmt.Errorf("state directory is closed")
	}
	if err := validBaseName(base); err != nil {
		return err
	}
	var st unix.Stat_t
	if err := unix.Fstatat(int(s.dir.Fd()), base, &st, unix.AT_SYMLINK_NOFOLLOW); err != nil {
		return err
	}
	if st.Mode&unix.S_IFMT == unix.S_IFLNK {
		return fmt.Errorf("refusing to unlink symlink %q", base)
	}
	if st.Mode&unix.S_IFMT != unix.S_IFREG {
		return fmt.Errorf("refusing to unlink non-regular state file %q", base)
	}
	return unix.Unlinkat(int(s.dir.Fd()), base, 0)
}

// FileExists reports whether a regular file named base exists beneath the
// pinned directory without following symlinks.
func (s *State) FileExists(base string) (bool, error) {
	if s == nil || s.dir == nil {
		return false, fmt.Errorf("state directory is closed")
	}
	if err := validBaseName(base); err != nil {
		return false, err
	}
	var st unix.Stat_t
	err := unix.Fstatat(int(s.dir.Fd()), base, &st, unix.AT_SYMLINK_NOFOLLOW)
	if err != nil {
		if err == unix.ENOENT {
			return false, nil
		}
		return false, err
	}
	if st.Mode&unix.S_IFMT == unix.S_IFLNK {
		return false, fmt.Errorf("state path %q is a symlink", base)
	}
	return st.Mode&unix.S_IFMT == unix.S_IFREG, nil
}

// OpenExistingState opens an already-initialized 0700 state directory without
// creating missing path components. Intended for read-only key/trust loading.
func OpenExistingState(path string) (*State, error) {
	p, e := filepath.Abs(path)
	if e != nil {
		return nil, e
	}
	fd, e := unix.Open("/", unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if e != nil {
		return nil, e
	}
	defer func() {
		if fd >= 0 {
			_ = unix.Close(fd)
		}
	}()
	for _, part := range strings.Split(strings.TrimPrefix(p, "/"), "/") {
		if part == "" {
			continue
		}
		next, e := unix.Openat(fd, part, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
		if e != nil {
			return nil, fmt.Errorf("open existing state path %q: %w", p, e)
		}
		_ = unix.Close(fd)
		fd = next
	}
	var st unix.Stat_t
	if e = unix.Fstat(fd, &st); e != nil {
		return nil, e
	}
	if int64(st.Uid) != int64(os.Geteuid()) || st.Mode&0077 != 0 {
		return nil, fmt.Errorf("state directory must be owned by the scanner user and grant no group or other access")
	}
	dir := os.NewFile(uintptr(fd), p)
	fd = -1
	return &State{dir: dir}, nil
}
