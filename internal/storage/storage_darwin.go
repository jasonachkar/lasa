//go:build darwin

package storage

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"unsafe"

	"golang.org/x/sys/unix"
)

// canonicalDarwinPath maps Apple's immutable Signed System Volume root symlinks
// (/tmp, /var, /etc) to /private/... before strict component-wise O_NOFOLLOW
// traversal so legitimate system temp paths work without following user symlinks.
func canonicalDarwinPath(abs string) string {
	switch {
	case abs == "/var" || strings.HasPrefix(abs, "/var/"):
		return "/private" + abs
	case abs == "/tmp" || strings.HasPrefix(abs, "/tmp/"):
		return "/private" + abs
	case abs == "/etc" || strings.HasPrefix(abs, "/etc/"):
		return "/private" + abs
	default:
		return abs
	}
}

func openDirNoFollow(abs string, createMissing bool) (*os.File, error) {
	if strings.ContainsRune(abs, 0) {
		return nil, fmt.Errorf("invalid path containing NUL byte")
	}
	clean := canonicalDarwinPath(filepath.Clean(abs))
	// Reject any explicit symlink component in the path before opening.
	if err := rejectDarwinSymlinkComponents(clean); err != nil {
		return nil, err
	}
	fd, err := unix.Open(clean, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW_ANY|unix.O_CLOEXEC, 0)
	if createMissing && errors.Is(err, unix.ENOENT) {
		if mkErr := mkdirAllPrivateNoFollow(clean); mkErr != nil {
			return nil, mkErr
		}
		fd, err = unix.Open(clean, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW_ANY|unix.O_CLOEXEC, 0)
	}
	if err != nil {
		return nil, err
	}
	// Verify via kernel F_GETPATH on the pinned FD that no intermediate component
	// resolved through a symlink (defeating path-swap races even through 0711 parents).
	realPath, gerr := fdGetPath(fd)
	if gerr != nil {
		_ = unix.Close(fd)
		return nil, gerr
	}
	if filepath.Clean(realPath) != clean {
		_ = unix.Close(fd)
		return nil, fmt.Errorf("refusing symlinked path component (%q resolved to %q)", clean, realPath)
	}
	return os.NewFile(uintptr(fd), clean), nil
}

// fdGetPath resolves an open fd back to its path via fcntl(F_GETPATH), which
// takes a buffer pointer x/sys/unix has no typed wrapper for (FcntlInt only
// accepts an int argument). staticcheck's SA1019 on unix.SYS_FCNTL says to
// prefer libSystem wrappers, but doing that here means cgo, which this
// project avoids for static, cross-compilable builds -- a real tradeoff, not
// an oversight.
func fdGetPath(fd int) (string, error) {
	var buf [4096]byte
	//lint:ignore SA1019 no pointer-argument fcntl wrapper exists in x/sys/unix without cgo -- see the doc comment above
	_, _, errno := unix.Syscall(unix.SYS_FCNTL, uintptr(fd), uintptr(unix.F_GETPATH), uintptr(unsafe.Pointer(&buf[0])))
	if errno != 0 {
		return "", errno
	}
	n := 0
	for n < len(buf) && buf[n] != 0 {
		n++
	}
	return string(buf[:n]), nil
}

func rejectDarwinSymlinkComponents(clean string) error {
	cur := "/"
	for _, part := range strings.Split(strings.TrimPrefix(clean, "/"), "/") {
		if part == "" || part == "." {
			continue
		}
		if part == ".." {
			return fmt.Errorf("path traversal component not allowed")
		}
		cur = filepath.Join(cur, part)
		var st unix.Stat_t
		if err := unix.Lstat(cur, &st); err != nil {
			if errors.Is(err, unix.ENOENT) {
				return nil
			}
			// Ignore EACCES/EPERM on unreadable ancestor directories; F_GETPATH
			// on the final pinned FD will still verify zero symlinks in the path.
			if errors.Is(err, unix.EACCES) || errors.Is(err, unix.EPERM) {
				continue
			}
			return err
		}
		if uint32(st.Mode)&unix.S_IFMT == unix.S_IFLNK {
			return fmt.Errorf("refusing symlink component %q", cur)
		}
	}
	return nil
}

func mkdirAllPrivateNoFollow(clean string) error {
	// Find the nearest readable, existing ancestor in a single kernel lookup.
	// O_NOFOLLOW_ANY rejects symlinks in every component, including a swap after
	// validation. Create each remaining child relative to the checked descriptor.
	current := canonicalDarwinPath(filepath.Clean(clean))
	if !filepath.IsAbs(current) {
		return fmt.Errorf("state directory requires an absolute path")
	}
	var missing []string
	const flags = unix.O_RDONLY | unix.O_DIRECTORY | unix.O_NOFOLLOW_ANY | unix.O_CLOEXEC
	for {
		fd, err := unix.Open(current, flags, 0)
		if errors.Is(err, unix.ENOENT) && current != "/" {
			missing = append(missing, filepath.Base(current))
			current = filepath.Dir(current)
			continue
		}
		if err != nil {
			return err
		}
		defer func() { _ = unix.Close(fd) }()
		for i := len(missing) - 1; i >= 0; i-- {
			child := missing[i]
			if err := unix.Mkdirat(fd, child, 0700); err != nil && !errors.Is(err, unix.EEXIST) {
				return err
			}
			next, err := unix.Openat(fd, child, flags, 0)
			if err != nil {
				return err
			}
			_ = unix.Close(fd)
			fd = next
		}
		return nil
	}
}

func parent(path string) (*os.File, string, error) {
	absolute, e := filepath.Abs(path)
	if e != nil {
		return nil, "", e
	}
	if strings.ContainsRune(path, 0) || filepath.Base(absolute) == "/" {
		return nil, "", fmt.Errorf("invalid file path")
	}
	dir, e := openDirNoFollow(filepath.Dir(absolute), false)
	if e != nil {
		return nil, "", e
	}
	return dir, filepath.Base(absolute), nil
}

// Atomic writes b privately to path using directory-relative O_NOFOLLOW creation,
// fsync, atomic renameat, and directory sync.
func Atomic(path string, b []byte) error {
	dir, base, e := parent(path)
	if e != nil {
		return fmt.Errorf("open output directory: %w", e)
	}
	defer func() { _ = dir.Close() }()
	return atomicAt(dir, base, b)
}

func atomicAt(dir *os.File, base string, b []byte) error {
	var parentStat unix.Stat_t
	if e := unix.Fstat(int(dir.Fd()), &parentStat); e != nil {
		return e
	}
	if !ownerAllowed(parentStat.Uid, os.Geteuid(), os.Getenv("SUDO_UID")) && uint32(parentStat.Mode)&unix.S_ISVTX == 0 {
		return fmt.Errorf("output directory is owned by uid %d; it must be owned by the scanner user (uid %d), root, or the sudo invoking user, or be a sticky directory such as /tmp", parentStat.Uid, os.Geteuid())
	}
	if uint32(parentStat.Mode)&0o022 != 0 && uint32(parentStat.Mode)&unix.S_ISVTX == 0 {
		return fmt.Errorf("output parent is writable by other users without sticky-bit protection")
	}
	var st unix.Stat_t
	if e := unix.Fstatat(int(dir.Fd()), base, &st, unix.AT_SYMLINK_NOFOLLOW); e == nil && uint32(st.Mode)&unix.S_IFMT != unix.S_IFREG {
		return fmt.Errorf("output %q exists and is not a regular file", base)
	} else if e != nil && !errors.Is(e, unix.ENOENT) {
		return e
	}
	var token [12]byte
	if _, e := rand.Read(token[:]); e != nil {
		return e
	}
	tmp := ".lasa-" + hex.EncodeToString(token[:]) + ".tmp"
	fd, e := unix.Openat(int(dir.Fd()), tmp, unix.O_WRONLY|unix.O_CREAT|unix.O_EXCL|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0o600)
	if e != nil {
		return e
	}
	h := os.NewFile(uintptr(fd), tmp)
	defer func() { _ = h.Close(); _ = unix.Unlinkat(int(dir.Fd()), tmp, 0) }()
	if owner, group, ok := invokingOwner(parentStat.Uid); ok {
		if e = unix.Fchown(fd, owner, group); e != nil {
			return fmt.Errorf("assign report to the invoking user: %w", e)
		}
	}
	if _, e = h.Write(b); e != nil {
		return e
	}
	if e = h.Sync(); e != nil {
		return e
	}
	if e = h.Close(); e != nil {
		return e
	}
	if e = unix.Renameat(int(dir.Fd()), tmp, int(dir.Fd()), base); e != nil {
		return e
	}
	if e = dir.Sync(); e != nil {
		return fmt.Errorf("file renamed but directory durability uncertain: %w", e)
	}
	return nil
}

// Read reads a bounded regular file without following symlinks.
func Read(path string, limit int64) ([]byte, error) {
	dir, base, e := parent(path)
	if e != nil {
		return nil, e
	}
	defer func() { _ = dir.Close() }()
	fd, e := unix.Openat(int(dir.Fd()), base, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
	if e != nil {
		return nil, e
	}
	h := os.NewFile(uintptr(fd), base)
	defer func() { _ = h.Close() }()
	var st unix.Stat_t
	if e = unix.Fstat(fd, &st); e != nil {
		return nil, e
	}
	if uint32(st.Mode)&unix.S_IFMT != unix.S_IFREG {
		return nil, fmt.Errorf("input %q is not a regular file", base)
	}
	if st.Size > limit {
		return nil, fmt.Errorf("input exceeds %d bytes", limit)
	}
	b, e := io.ReadAll(io.LimitReader(h, limit+1))
	if e != nil {
		return nil, e
	}
	if int64(len(b)) > limit {
		return nil, fmt.Errorf("input exceeds %d bytes", limit)
	}
	return b, nil
}

// State keeps a validated private 0700 directory pinned by file descriptor.
type State struct {
	dir *os.File
}

// OpenState creates (if absent) and opens a private 0700 state directory owned
// by the calling user without following user-controlled symlinks.
func OpenState(path string) (*State, error) {
	p, e := filepath.Abs(path)
	if e != nil {
		return nil, e
	}
	dir, e := openDirNoFollow(p, true)
	if e != nil {
		return nil, e
	}
	var st unix.Stat_t
	if e = unix.Fstat(int(dir.Fd()), &st); e != nil {
		_ = dir.Close()
		return nil, e
	}
	if int64(st.Uid) != int64(os.Geteuid()) || uint32(st.Mode)&0o077 != 0 {
		_ = dir.Close()
		return nil, fmt.Errorf("state directory must be owned by the scanner user and grant no group or other access")
	}
	return &State{dir: dir}, nil
}

// OpenExistingState opens an already-initialized 0700 state directory without
// creating missing path components.
func OpenExistingState(path string) (*State, error) {
	p, e := filepath.Abs(path)
	if e != nil {
		return nil, e
	}
	dir, e := openDirNoFollow(p, false)
	if e != nil {
		return nil, fmt.Errorf("open existing state path %q: %w", p, e)
	}
	var st unix.Stat_t
	if e = unix.Fstat(int(dir.Fd()), &st); e != nil {
		_ = dir.Close()
		return nil, e
	}
	if int64(st.Uid) != int64(os.Geteuid()) || uint32(st.Mode)&0o077 != 0 {
		_ = dir.Close()
		return nil, fmt.Errorf("state directory must be owned by the scanner user and grant no group or other access")
	}
	return &State{dir: dir}, nil
}

func (s *State) Close() error {
	if s == nil || s.dir == nil {
		return nil
	}
	return s.dir.Close()
}

func (s *State) WriteSnapshot(name string, data []byte) error {
	if !snapshotName.MatchString(name) {
		return fmt.Errorf("invalid snapshot name")
	}
	return atomicAt(s.dir, name, data)
}

func (s *State) Lock() (*os.File, error) {
	const name = ".daemon.lock"
	fd, e := unix.Openat(int(s.dir.Fd()), name, unix.O_RDWR|unix.O_CREAT|unix.O_NOFOLLOW|unix.O_CLOEXEC|unix.O_NONBLOCK, 0o600)
	if e != nil {
		return nil, e
	}
	h := os.NewFile(uintptr(fd), name)
	var st unix.Stat_t
	if e = unix.Fstat(fd, &st); e != nil {
		_ = h.Close()
		return nil, e
	}
	if uint32(st.Mode)&unix.S_IFMT != unix.S_IFREG || int64(st.Uid) != int64(os.Geteuid()) || uint32(st.Mode)&0o077 != 0 || st.Nlink != 1 {
		_ = h.Close()
		return nil, fmt.Errorf("daemon lock must be a private regular file owned by the scanner")
	}
	if e = unix.Flock(fd, unix.LOCK_EX|unix.LOCK_NB); e != nil {
		_ = h.Close()
		return nil, fmt.Errorf("another daemon holds this state directory: %w", e)
	}
	return h, nil
}

func (s *State) LockExclusive() error {
	if s == nil || s.dir == nil {
		return fmt.Errorf("state directory is closed")
	}
	if err := unix.Flock(int(s.dir.Fd()), unix.LOCK_EX|unix.LOCK_NB); err != nil {
		if errors.Is(err, unix.EWOULDBLOCK) {
			return fmt.Errorf("%w: %w", errStateBusy, err)
		}
		return fmt.Errorf("lock state directory: %w", err)
	}
	return nil
}

func (s *State) Unlock() error {
	if s == nil || s.dir == nil {
		return nil
	}
	return unix.Flock(int(s.dir.Fd()), unix.LOCK_UN)
}

func (s *State) AtomicFile(base string, b []byte) error {
	if s == nil || s.dir == nil {
		return fmt.Errorf("state directory is closed")
	}
	if err := validBaseName(base); err != nil {
		return err
	}
	return atomicAt(s.dir, base, b)
}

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
	if uint32(st.Mode)&unix.S_IFMT != unix.S_IFREG {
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
	if uint32(st.Mode)&unix.S_IFMT != unix.S_IFREG {
		return nil, fmt.Errorf("state file %q is not a regular file", base)
	}
	mode := uint32(st.Mode) & 0o777
	if pol.MaxModeBits != 0 && mode&^pol.MaxModeBits != 0 {
		return nil, fmt.Errorf("state file %q mode %04o exceeds allowed mask %04o", base, mode, pol.MaxModeBits)
	}
	if mode&0o177 != 0 {
		return nil, fmt.Errorf("state file %q must not be group/other accessible (mode %04o)", base, mode)
	}
	if st.Nlink != 1 {
		return nil, fmt.Errorf("private state requires a single file link")
	}
	if pol.RequireOwnerEUID && int64(st.Uid) != int64(os.Geteuid()) {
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
	if uint32(st.Mode)&unix.S_IFMT == unix.S_IFLNK {
		return fmt.Errorf("refusing to unlink symlink %q", base)
	}
	if uint32(st.Mode)&unix.S_IFMT != unix.S_IFREG {
		return fmt.Errorf("refusing to unlink non-regular state file %q", base)
	}
	return unix.Unlinkat(int(s.dir.Fd()), base, 0)
}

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
		if errors.Is(err, unix.ENOENT) {
			return false, nil
		}
		return false, err
	}
	if uint32(st.Mode)&unix.S_IFMT == unix.S_IFLNK {
		return false, fmt.Errorf("state path %q is a symlink", base)
	}
	return uint32(st.Mode)&unix.S_IFMT == unix.S_IFREG, nil
}

// Prune keeps the newest keep managed snapshots in path and returns removed names.
func Prune(path string, keep int) ([]string, error) {
	p, e := filepath.Abs(path)
	if e != nil {
		return nil, e
	}
	h, e := openDirNoFollow(p, false)
	if e != nil {
		return nil, e
	}
	defer func() { _ = h.Close() }()
	return pruneAt(h, keep)
}

func (s *State) Prune(keep int) ([]string, error) {
	h, e := s.stream()
	if e != nil {
		return nil, e
	}
	defer func() { _ = h.Close() }()
	return pruneAt(h, keep)
}

func (s *State) stream() (*os.File, error) {
	fd, e := unix.Openat(int(s.dir.Fd()), ".", unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if e != nil {
		return nil, e
	}
	return os.NewFile(uintptr(fd), s.dir.Name()), nil
}

func managedSnapshots(h *os.File) ([]string, error) {
	names, e := h.Readdirnames(20001)
	if e != nil && !errors.Is(e, io.EOF) {
		return nil, e
	}
	if len(names) > 20000 {
		return nil, fmt.Errorf("state directory entry budget exceeded")
	}
	var managed []string
	for _, name := range names {
		if !snapshotName.MatchString(name) {
			continue
		}
		var st unix.Stat_t
		if e = unix.Fstatat(int(h.Fd()), name, &st, unix.AT_SYMLINK_NOFOLLOW); e != nil {
			return nil, e
		}
		if uint32(st.Mode)&unix.S_IFMT == unix.S_IFREG && int64(st.Uid) == int64(os.Geteuid()) {
			managed = append(managed, name)
		}
	}
	sort.Strings(managed)
	return managed, nil
}

func pruneAt(h *os.File, keep int) ([]string, error) {
	if keep < 1 {
		return nil, fmt.Errorf("retention must be positive")
	}
	managed, e := managedSnapshots(h)
	if e != nil {
		return nil, e
	}
	var removed []string
	for len(managed) > keep {
		if e = unix.Unlinkat(int(h.Fd()), managed[0], 0); e != nil {
			return removed, e
		}
		removed = append(removed, managed[0])
		managed = managed[1:]
	}
	return removed, h.Sync()
}

func (s *State) Latest(limit int64) (string, []byte, error) {
	h, e := s.stream()
	if e != nil {
		return "", nil, e
	}
	defer func() { _ = h.Close() }()
	managed, e := managedSnapshots(h)
	if e != nil || len(managed) == 0 {
		return "", nil, e
	}
	name := managed[len(managed)-1]
	data, e := s.ReadFile(name, limit)
	return name, data, e
}
