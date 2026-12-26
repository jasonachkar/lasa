//go:build windows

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

	"golang.org/x/sys/windows"
)

func currentUserSID() (*windows.SID, error) {
	var tok windows.Token
	if err := windows.OpenProcessToken(windows.CurrentProcess(), windows.TOKEN_QUERY, &tok); err != nil {
		return nil, fmt.Errorf("open process token: %w", err)
	}
	defer func() { _ = tok.Close() }()
	tu, err := tok.GetTokenUser()
	if err != nil {
		return nil, fmt.Errorf("query token user SID: %w", err)
	}
	return tu.User.Sid.Copy()
}

func ownerOnlySecurityDescriptor(owner *windows.SID) (*windows.SECURITY_DESCRIPTOR, error) {
	ea := []windows.EXPLICIT_ACCESS{{
		AccessPermissions: windows.GENERIC_ALL,
		AccessMode:        windows.SET_ACCESS,
		Inheritance:       windows.SUB_CONTAINERS_AND_OBJECTS_INHERIT,
		Trustee: windows.TRUSTEE{
			TrusteeForm:  windows.TRUSTEE_IS_SID,
			TrusteeType:  windows.TRUSTEE_IS_USER,
			TrusteeValue: windows.TrusteeValueFromSID(owner),
		},
	}}
	acl, err := windows.ACLFromEntries(ea, nil)
	if err != nil {
		return nil, fmt.Errorf("build owner-only ACL: %w", err)
	}
	sd, err := windows.NewSecurityDescriptor()
	if err != nil {
		return nil, fmt.Errorf("create security descriptor: %w", err)
	}
	if err := sd.SetOwner(owner, false); err != nil {
		return nil, fmt.Errorf("set SD owner: %w", err)
	}
	if err := sd.SetDACL(acl, true, false); err != nil {
		return nil, fmt.Errorf("set SD DACL: %w", err)
	}
	if err := sd.SetControl(windows.SE_DACL_PROTECTED, windows.SE_DACL_PROTECTED); err != nil {
		return nil, fmt.Errorf("protect SD DACL: %w", err)
	}
	return sd, nil
}

func rejectReparsePoint(path string) error {
	if strings.ContainsRune(path, 0) {
		return fmt.Errorf("invalid path containing NUL byte")
	}
	p16, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return err
	}
	attrs, err := windows.GetFileAttributes(p16)
	if err != nil {
		return err
	}
	if attrs&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0 {
		return fmt.Errorf("refusing reparse point / symlink at %q", path)
	}
	return nil
}

func verifyNoReparseAncestors(abs string) error {
	clean := filepath.Clean(abs)
	vol := filepath.VolumeName(clean)
	rest := strings.TrimPrefix(clean, vol)
	parts := strings.Split(strings.TrimLeft(rest, `\/`), `\`)
	cur := vol + `\`
	for _, p := range parts {
		if p == "" || p == "." {
			continue
		}
		if p == ".." {
			return fmt.Errorf("path traversal component not allowed")
		}
		cur = filepath.Join(cur, p)
		err := rejectReparsePoint(cur)
		if err != nil {
			if errors.Is(err, windows.ERROR_FILE_NOT_FOUND) || errors.Is(err, windows.ERROR_PATH_NOT_FOUND) {
				return nil
			}
			return err
		}
	}
	return nil
}

// verifyPrivateOwnerAndDACL validates via GetSecurityInfo on an open handle that
// the owner is the current user (or SYSTEM/Administrators when allowAdminOwner is true)
// and that no Allow ACE grants access to Everyone, Users, or Authenticated Users.
func verifyPrivateOwnerAndDACL(h windows.Handle, allowAdminOwner bool) error {
	me, err := currentUserSID()
	if err != nil {
		return err
	}
	sd, err := windows.GetSecurityInfo(
		h,
		windows.SE_FILE_OBJECT,
		windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION,
	)
	if err != nil {
		return fmt.Errorf("query handle security descriptor: %w", err)
	}
	owner, _, err := sd.Owner()
	if err != nil || owner == nil {
		return fmt.Errorf("handle owner SID unavailable: %w", err)
	}
	ownerOK := owner.Equals(me)
	if !ownerOK && allowAdminOwner {
		if sysSID, err := windows.CreateWellKnownSid(windows.WinLocalSystemSid); err == nil && owner.Equals(sysSID) {
			ownerOK = true
		}
		if admSID, err := windows.CreateWellKnownSid(windows.WinBuiltinAdministratorsSid); err == nil && owner.Equals(admSID) {
			ownerOK = true
		}
	}
	if !ownerOK {
		return fmt.Errorf("file or state directory owner %s does not match current user %s", owner.String(), me.String())
	}
	dacl, defaulted, err := sd.DACL()
	if err != nil || dacl == nil {
		return fmt.Errorf("refusing object with NULL or unreadable DACL (defaulted=%v): %w", defaulted, err)
	}
	if err := checkDACLNoBroadAllow(dacl); err != nil {
		return err
	}
	return nil
}

type aceHeader struct {
	AceType  uint8
	AceFlags uint8
	AceSize  uint16
}

type accessAllowedACE struct {
	Header   aceHeader
	Mask     uint32
	SidStart uint32
}

const (
	aceTypeAccessAllowed = 0x00
)

func checkDACLNoBroadAllow(dacl *windows.ACL) error {
	everyone, _ := windows.CreateWellKnownSid(windows.WinWorldSid)
	users, _ := windows.CreateWellKnownSid(windows.WinBuiltinUsersSid)
	authUsers, _ := windows.CreateWellKnownSid(windows.WinAuthenticatedUserSid)

	// Walk ACEs safely using AceCount from the ACL header (8-byte ACL header).
	type aclHeader struct {
		AclRevision uint8
		Sbz1        uint8
		AclSize     uint16
		AceCount    uint16
		Sbz2        uint16
	}
	hdr := (*aclHeader)(unsafe.Pointer(dacl))
	offset := uintptr(8)
	end := uintptr(hdr.AclSize)
	for i := uint16(0); i < hdr.AceCount; i++ {
		if offset+uintptr(unsafe.Sizeof(aceHeader{})) > end {
			return fmt.Errorf("malformed DACL: ACE extends past AclSize")
		}
		ah := (*aceHeader)(unsafe.Add(unsafe.Pointer(dacl), offset))
		if ah.AceSize < 8 || offset+uintptr(ah.AceSize) > end {
			return fmt.Errorf("malformed DACL: invalid ACE size %d", ah.AceSize)
		}
		if ah.AceType == aceTypeAccessAllowed && ah.AceSize >= 12 {
			ace := (*accessAllowedACE)(unsafe.Add(unsafe.Pointer(dacl), offset))
			sid := (*windows.SID)(unsafe.Pointer(&ace.SidStart))
			if sid.IsValid() {
				if (everyone != nil && sid.Equals(everyone)) ||
					(users != nil && sid.Equals(users)) ||
					(authUsers != nil && sid.Equals(authUsers)) {
					return fmt.Errorf("private state DACL grants access to broad principal %s", sid.String())
				}
			}
		}
		offset += uintptr(ah.AceSize)
	}
	return nil
}

func openNoFollowHandle(path string, access uint32, share uint32, disp uint32, flags uint32, sa *windows.SecurityAttributes) (windows.Handle, error) {
	p16, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return windows.InvalidHandle, err
	}
	h, err := windows.CreateFile(p16, access, share, sa, disp, flags|windows.FILE_FLAG_OPEN_REPARSE_POINT, 0)
	if err != nil {
		return windows.InvalidHandle, err
	}
	var fi windows.ByHandleFileInformation
	if err := windows.GetFileInformationByHandle(h, &fi); err != nil {
		_ = windows.CloseHandle(h)
		return windows.InvalidHandle, err
	}
	if fi.FileAttributes&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0 {
		_ = windows.CloseHandle(h)
		return windows.InvalidHandle, fmt.Errorf("refusing reparse point / symlink at %q", path)
	}
	return h, nil
}

// Atomic writes b privately to path on Windows using a non-reparse temp file
// with an owner-only protected DACL, fsync, and MoveFileEx write-through replace.
func Atomic(path string, b []byte) error {
	abs, err := filepath.Abs(path)
	if err != nil {
		return err
	}
	if err := verifyNoReparseAncestors(filepath.Dir(abs)); err != nil {
		return fmt.Errorf("validate output directory: %w", err)
	}
	if err := rejectReparsePoint(abs); err != nil && !errors.Is(err, windows.ERROR_FILE_NOT_FOUND) {
		return err
	}
	return atomicInDir(filepath.Dir(abs), filepath.Base(abs), b)
}

func atomicInDir(dirPath, base string, b []byte) error {
	if err := validBaseName(base); err != nil {
		return err
	}
	me, err := currentUserSID()
	if err != nil {
		return err
	}
	sd, err := ownerOnlySecurityDescriptor(me)
	if err != nil {
		return err
	}
	sa := &windows.SecurityAttributes{
		Length:             uint32(unsafe.Sizeof(windows.SecurityAttributes{})),
		SecurityDescriptor: sd,
	}
	var token [12]byte
	if _, err := rand.Read(token[:]); err != nil {
		return err
	}
	tmpPath := filepath.Join(dirPath, ".lasa-"+hex.EncodeToString(token[:])+".tmp")
	h, err := openNoFollowHandle(tmpPath, windows.GENERIC_WRITE, 0, windows.CREATE_NEW, windows.FILE_ATTRIBUTE_NORMAL, sa)
	if err != nil {
		return err
	}
	f := os.NewFile(uintptr(h), tmpPath)
	cleanup := true
	defer func() {
		if cleanup {
			_ = f.Close()
			_ = os.Remove(tmpPath)
		}
	}()
	if _, err := f.Write(b); err != nil {
		return err
	}
	if err := f.Sync(); err != nil {
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	dstPath := filepath.Join(dirPath, base)
	if err := rejectReparsePoint(dstPath); err != nil && !errors.Is(err, windows.ERROR_FILE_NOT_FOUND) {
		return err
	}
	src16, err := windows.UTF16PtrFromString(tmpPath)
	if err != nil {
		return err
	}
	dst16, err := windows.UTF16PtrFromString(dstPath)
	if err != nil {
		return err
	}
	if err := windows.MoveFileEx(src16, dst16, windows.MOVEFILE_REPLACE_EXISTING|windows.MOVEFILE_WRITE_THROUGH); err != nil {
		return err
	}
	cleanup = false
	return nil
}

// Read reads a bounded regular file on Windows without following reparse points.
func Read(path string, limit int64) ([]byte, error) {
	abs, err := filepath.Abs(path)
	if err != nil {
		return nil, err
	}
	if err := verifyNoReparseAncestors(abs); err != nil {
		return nil, err
	}
	h, err := openNoFollowHandle(abs, windows.GENERIC_READ, windows.FILE_SHARE_READ, windows.OPEN_EXISTING, windows.FILE_ATTRIBUTE_NORMAL, nil)
	if err != nil {
		return nil, err
	}
	f := os.NewFile(uintptr(h), abs)
	defer func() { _ = f.Close() }()
	info, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("input %q is not a regular file", abs)
	}
	if info.Size() > limit {
		return nil, fmt.Errorf("input exceeds %d bytes", limit)
	}
	b, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(b)) > limit {
		return nil, fmt.Errorf("input exceeds %d bytes", limit)
	}
	return b, nil
}

// State holds a validated private Windows state directory handle and optional lock handle.
type State struct {
	path     string
	dirH     windows.Handle
	lockFile *os.File
}

// OpenState creates (if absent) and validates a private Windows state directory
// with an owner-only protected DACL and no reparse points.
func OpenState(path string) (*State, error) {
	abs, err := filepath.Abs(path)
	if err != nil {
		return nil, err
	}
	if err := verifyNoReparseAncestors(abs); err != nil {
		return nil, err
	}
	me, err := currentUserSID()
	if err != nil {
		return nil, err
	}
	sd, err := ownerOnlySecurityDescriptor(me)
	if err != nil {
		return nil, err
	}
	if _, statErr := os.Stat(abs); errors.Is(statErr, os.ErrNotExist) {
		if err := os.MkdirAll(abs, 0o700); err != nil {
			return nil, err
		}
		dacl, _, derr := sd.DACL()
		if derr != nil {
			return nil, derr
		}
		if err := windows.SetNamedSecurityInfo(
			abs,
			windows.SE_FILE_OBJECT,
			windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION,
			me,
			nil,
			dacl,
			nil,
		); err != nil {
			return nil, fmt.Errorf("apply owner-only DACL to state dir: %w", err)
		}
	}
	return openValidatedWindowsState(abs)
}

// OpenExistingState opens an already-initialized private Windows state directory
// without creating missing directories.
func OpenExistingState(path string) (*State, error) {
	abs, err := filepath.Abs(path)
	if err != nil {
		return nil, err
	}
	if err := verifyNoReparseAncestors(abs); err != nil {
		return nil, err
	}
	return openValidatedWindowsState(abs)
}

func openValidatedWindowsState(abs string) (*State, error) {
	h, err := openNoFollowHandle(
		abs,
		windows.READ_CONTROL|windows.FILE_LIST_DIRECTORY,
		windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE,
		windows.OPEN_EXISTING,
		windows.FILE_FLAG_BACKUP_SEMANTICS,
		nil,
	)
	if err != nil {
		return nil, fmt.Errorf("open Windows state directory %q: %w", abs, err)
	}
	var fi windows.ByHandleFileInformation
	if err := windows.GetFileInformationByHandle(h, &fi); err != nil {
		_ = windows.CloseHandle(h)
		return nil, err
	}
	if fi.FileAttributes&windows.FILE_ATTRIBUTE_DIRECTORY == 0 {
		_ = windows.CloseHandle(h)
		return nil, fmt.Errorf("state path %q is not a directory", abs)
	}
	if err := verifyPrivateOwnerAndDACL(h, false); err != nil {
		_ = windows.CloseHandle(h)
		return nil, err
	}
	return &State{path: abs, dirH: h}, nil
}

func (s *State) Close() error {
	if s == nil {
		return nil
	}
	_ = s.Unlock()
	if s.dirH != 0 && s.dirH != windows.InvalidHandle {
		err := windows.CloseHandle(s.dirH)
		s.dirH = windows.InvalidHandle
		return err
	}
	return nil
}

func (s *State) WriteSnapshot(name string, data []byte) error {
	if !snapshotName.MatchString(name) {
		return fmt.Errorf("invalid snapshot name")
	}
	return atomicInDir(s.path, name, data)
}

func lockWindowsFile(lockPath string) (*os.File, error) {
	me, err := currentUserSID()
	if err != nil {
		return nil, err
	}
	sd, err := ownerOnlySecurityDescriptor(me)
	if err != nil {
		return nil, err
	}
	sa := &windows.SecurityAttributes{
		Length:             uint32(unsafe.Sizeof(windows.SecurityAttributes{})),
		SecurityDescriptor: sd,
	}
	h, err := openNoFollowHandle(lockPath, windows.GENERIC_READ|windows.GENERIC_WRITE|windows.READ_CONTROL, 0, windows.OPEN_ALWAYS, windows.FILE_ATTRIBUTE_NORMAL, sa)
	if err != nil {
		return nil, err
	}
	if err := verifyPrivateOwnerAndDACL(h, false); err != nil {
		_ = windows.CloseHandle(h)
		return nil, err
	}
	var ol windows.Overlapped
	if err := windows.LockFileEx(h, windows.LOCKFILE_EXCLUSIVE_LOCK|windows.LOCKFILE_FAIL_IMMEDIATELY, 0, 1, 0, &ol); err != nil {
		_ = windows.CloseHandle(h)
		return nil, fmt.Errorf("state directory is locked by another operation: %w", err)
	}
	return os.NewFile(uintptr(h), lockPath), nil
}

func (s *State) Lock() (*os.File, error) {
	if s == nil || s.dirH == windows.InvalidHandle {
		return nil, fmt.Errorf("state directory is closed")
	}
	return lockWindowsFile(filepath.Join(s.path, ".daemon.lock"))
}

func (s *State) LockExclusive() error {
	if s == nil || s.dirH == windows.InvalidHandle {
		return fmt.Errorf("state directory is closed")
	}
	f, err := lockWindowsFile(filepath.Join(s.path, ".state.lock"))
	if errors.Is(err, windows.ERROR_SHARING_VIOLATION) || errors.Is(err, windows.ERROR_LOCK_VIOLATION) {
		return fmt.Errorf("%w: %w", errStateBusy, err)
	}
	if err != nil {
		return err
	}
	s.lockFile = f
	return nil
}

func (s *State) Unlock() error {
	if s == nil || s.lockFile == nil {
		return nil
	}
	var ol windows.Overlapped
	_ = windows.UnlockFileEx(windows.Handle(s.lockFile.Fd()), 0, 1, 0, &ol)
	err := s.lockFile.Close()
	s.lockFile = nil
	return err
}

func (s *State) AtomicFile(base string, b []byte) error {
	if s == nil || s.dirH == windows.InvalidHandle {
		return fmt.Errorf("state directory is closed")
	}
	return atomicInDir(s.path, base, b)
}

func (s *State) ReadFile(base string, limit int64) ([]byte, error) {
	if s == nil || s.dirH == windows.InvalidHandle {
		return nil, fmt.Errorf("state directory is closed")
	}
	if err := validBaseName(base); err != nil {
		return nil, err
	}
	return Read(filepath.Join(s.path, base), limit)
}

func (s *State) ReadPrivateFile(base string, limit int64, pol PrivateFilePolicy) ([]byte, error) {
	if s == nil || s.dirH == windows.InvalidHandle {
		return nil, fmt.Errorf("state directory is closed")
	}
	if err := validBaseName(base); err != nil {
		return nil, err
	}
	full := filepath.Join(s.path, base)
	h, err := openNoFollowHandle(full, windows.GENERIC_READ|windows.READ_CONTROL, windows.FILE_SHARE_READ|windows.FILE_SHARE_DELETE, windows.OPEN_EXISTING, windows.FILE_ATTRIBUTE_NORMAL, nil)
	if err != nil {
		return nil, err
	}
	var infoLink windows.ByHandleFileInformation
	if err := windows.GetFileInformationByHandle(h, &infoLink); err != nil || infoLink.NumberOfLinks != 1 {
		_ = windows.CloseHandle(h)
		return nil, fmt.Errorf("private state requires a single file link")
	}
	if err := verifyPrivateOwnerAndDACL(h, !pol.RequireOwnerEUID); err != nil {
		_ = windows.CloseHandle(h)
		return nil, err
	}
	f := os.NewFile(uintptr(h), full)
	defer func() { _ = f.Close() }()
	info, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("state file %q is not a regular file", base)
	}
	if info.Size() > limit {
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
	if s == nil || s.dirH == windows.InvalidHandle {
		return fmt.Errorf("state directory is closed")
	}
	if err := validBaseName(base); err != nil {
		return err
	}
	if mode&0o177 != 0 {
		return fmt.Errorf("exclusive create mode must not grant group/other access")
	}
	me, err := currentUserSID()
	if err != nil {
		return err
	}
	sd, err := ownerOnlySecurityDescriptor(me)
	if err != nil {
		return err
	}
	sa := &windows.SecurityAttributes{
		Length:             uint32(unsafe.Sizeof(windows.SecurityAttributes{})),
		SecurityDescriptor: sd,
	}
	full := filepath.Join(s.path, base)
	h, err := openNoFollowHandle(full, windows.GENERIC_WRITE, 0, windows.CREATE_NEW, windows.FILE_ATTRIBUTE_NORMAL, sa)
	if err != nil {
		return err
	}
	f := os.NewFile(uintptr(h), full)
	if _, err := f.Write(b); err != nil {
		_ = f.Close()
		_ = os.Remove(full)
		return err
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		_ = os.Remove(full)
		return err
	}
	return f.Close()
}

func (s *State) UnlinkRegularFile(base string) error {
	if s == nil || s.dirH == windows.InvalidHandle {
		return fmt.Errorf("state directory is closed")
	}
	if err := validBaseName(base); err != nil {
		return err
	}
	full := filepath.Join(s.path, base)
	if err := rejectReparsePoint(full); err != nil {
		return err
	}
	info, err := os.Lstat(full)
	if err != nil {
		return err
	}
	if !info.Mode().IsRegular() {
		return fmt.Errorf("refusing to unlink non-regular state file %q", base)
	}
	return os.Remove(full)
}

func (s *State) FileExists(base string) (bool, error) {
	if s == nil || s.dirH == windows.InvalidHandle {
		return false, fmt.Errorf("state directory is closed")
	}
	if err := validBaseName(base); err != nil {
		return false, err
	}
	full := filepath.Join(s.path, base)
	if err := rejectReparsePoint(full); err != nil {
		if errors.Is(err, windows.ERROR_FILE_NOT_FOUND) || errors.Is(err, windows.ERROR_PATH_NOT_FOUND) {
			return false, nil
		}
		return false, err
	}
	info, err := os.Lstat(full)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return false, nil
		}
		return false, err
	}
	return info.Mode().IsRegular(), nil
}

func Prune(path string, keep int) ([]string, error) {
	st, err := OpenExistingState(path)
	if err != nil {
		return nil, err
	}
	defer func() { _ = st.Close() }()
	return st.Prune(keep)
}

func (s *State) managedSnapshots() ([]string, error) {
	entries, err := os.ReadDir(s.path)
	if err != nil {
		return nil, err
	}
	if len(entries) > 20000 {
		return nil, fmt.Errorf("state directory entry budget exceeded")
	}
	var managed []string
	for _, ent := range entries {
		if !snapshotName.MatchString(ent.Name()) {
			continue
		}
		full := filepath.Join(s.path, ent.Name())
		if err := rejectReparsePoint(full); err != nil {
			return nil, err
		}
		if ent.Type().IsRegular() {
			managed = append(managed, ent.Name())
		}
	}
	sort.Strings(managed)
	return managed, nil
}

func (s *State) Prune(keep int) ([]string, error) {
	if keep < 1 {
		return nil, fmt.Errorf("retention must be positive")
	}
	managed, err := s.managedSnapshots()
	if err != nil {
		return nil, err
	}
	var removed []string
	for len(managed) > keep {
		if err := s.UnlinkRegularFile(managed[0]); err != nil {
			return removed, err
		}
		removed = append(removed, managed[0])
		managed = managed[1:]
	}
	return removed, nil
}

func (s *State) Latest(limit int64) (string, []byte, error) {
	managed, err := s.managedSnapshots()
	if err != nil || len(managed) == 0 {
		return "", nil, err
	}
	name := managed[len(managed)-1]
	data, err := s.ReadFile(name, limit)
	return name, data, err
}
