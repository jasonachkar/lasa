// Package storage persists private files using directory-relative atomic operations.
package storage

import (
	"context"
	"errors"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// AtomicWithParents preserves Atomic's normal handling of existing report
// directories. Only a missing parent may be created, through private storage.
func AtomicWithParents(path string, b []byte) error {
	err := Atomic(path, b)
	if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	d, err := OpenState(filepath.Dir(path))
	if err != nil {
		return err
	}
	defer func() { _ = d.Close() }()
	return d.AtomicFile(filepath.Base(path), b)
}

var errStateBusy = errors.New("state directory is locked by another operation")

// LockExclusiveContext waits only for lock contention. Ownership or filesystem
// errors fail immediately, and callers must hold the lock until after commit.
func (s *State) LockExclusiveContext(ctx context.Context) error {
	for delay := time.Millisecond; ; delay = min(delay*2, 32*time.Millisecond) {
		if err := ctx.Err(); err != nil {
			return err
		}
		err := s.LockExclusive()
		if !errors.Is(err, errStateBusy) {
			return err
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(delay):
		}
	}
}

var snapshotName = regexp.MustCompile(`^scan-[0-9]{8}T[0-9]{6}\.[0-9]{9}Z-[a-f0-9]{32}\.json$`)

// PrivateFilePolicy constrains ownership and permission bits for sensitive
// directory-relative reads (signing keys, trust stores).
type PrivateFilePolicy struct {
	// MaxModeBits are the permission bits that may be set (e.g. 0o600).
	MaxModeBits uint32
	// RequireOwnerEUID requires the opened file to be owned by the caller.
	RequireOwnerEUID bool
}

func validBaseName(base string) error {
	if base == "" || base == "." || base == ".." || strings.ContainsAny(base, `/\`) || strings.ContainsRune(base, 0) {
		return fmt.Errorf("invalid base filename %q", base)
	}
	return nil
}

// ownerAllowed reports whether a Unix directory owner is trusted for private
// output: the scanner user, root, or, for a root scan started through sudo,
// the invoking user.
// Called from storage.go (linux) and storage_darwin.go; storage_windows.go
// uses Windows SIDs, not POSIX UID/GID, so it never calls this on Windows.
//
//lint:ignore U1000 called from storage.go/storage_darwin.go, not storage_windows.go
func ownerAllowed(owner uint32, euid int, sudoUID string) bool {
	if int64(owner) == int64(euid) || owner == 0 {
		return true
	}
	if euid != 0 || sudoUID == "" {
		return false
	}
	invoking, e := strconv.ParseUint(sudoUID, 10, 32)
	return e == nil && uint32(invoking) == owner
}

// invokingOwner returns the sudo invoking user and group when running as root
// and the destination directory belongs to that user. Called from storage.go
// (linux) and storage_darwin.go; storage_windows.go uses Windows SIDs for
// ownership, not POSIX UID/GID, so it has no caller in a Windows build --
// correctly detected as unused in that specific build graph, not dead code.
//
//lint:ignore U1000 called from storage.go/storage_darwin.go, not storage_windows.go -- see comment above
func invokingOwner(dirOwner uint32) (int, int, bool) {
	if os.Geteuid() != 0 || dirOwner == 0 {
		return 0, 0, false
	}
	uid, e1 := strconv.ParseUint(os.Getenv("SUDO_UID"), 10, 32)
	gid, e2 := strconv.ParseUint(os.Getenv("SUDO_GID"), 10, 32)
	if e1 != nil || e2 != nil || uid > math.MaxInt32 || gid > math.MaxInt32 || uint32(uid) != dirOwner {
		return 0, 0, false
	}
	return int(uid), int(gid), true
}
