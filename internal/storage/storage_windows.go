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

// verifyPrivateOwnerAndDACL validates via GetSecurityInfo on an open handle that
// the owner is the current user (or SYSTEM/Administrators when allowAdminOwner is true)
// and that no allow ACE grants access to a third-party principal.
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
	if err := checkPrivateDACL(dacl, me); err != nil {
		return err
	}
	return nil
}

// Existing private state may include Windows' built-in administrators and
// LocalSystem. Unknown allow forms and grants to any other SID fail closed.
func checkPrivateDACL(acl *windows.ACL, me *windows.SID) error {
	system, err := windows.CreateWellKnownSid(windows.WinLocalSystemSid)
	if err != nil {
		return err
	}
	admins, err := windows.CreateWellKnownSid(windows.WinBuiltinAdministratorsSid)
	if err != nil {
		return err
	}
	for i := uint32(0); i < uint32(acl.AceCount); i++ {
		var ace *windows.ACCESS_ALLOWED_ACE
		if err := windows.GetAce(acl, i, &ace); err != nil {
			return err
		}
		if ace == nil {
			return fmt.Errorf("missing access control entry")
		}
		switch ace.Header.AceType {
		case windows.ACCESS_DENIED_ACE_TYPE:
			continue
		case windows.ACCESS_ALLOWED_ACE_TYPE:
			if ace.Header.AceSize < 16 {
				return fmt.Errorf("invalid private ACL entry")
			}
			sid := (*windows.SID)(unsafe.Pointer(&ace.SidStart))
			if !sid.IsValid() || sid.Len()+8 > int(ace.Header.AceSize) || !sid.Equals(me) && !sid.Equals(system) && !sid.Equals(admins) {
				return fmt.Errorf("state permissions allow another principal")
			}
		default:
			return fmt.Errorf("private state has an unsupported access control entry")
		}
	}
	return nil
}

func Atomic(path string, b []byte) error {
	h, name, err := windowsParent(path)
	if err != nil {
		return err
	}
	defer func() { _ = windows.CloseHandle(h) }()
	return atomicInDir(h, name, b)
}

func atomicInDir(dir windows.Handle, base string, b []byte) error {
	if _, err := regularWindowsFile(dir, base); err != nil {
		return err
	}
	var token [12]byte
	if _, err := rand.Read(token[:]); err != nil {
		return err
	}
	tmp := ".lasa-" + hex.EncodeToString(token[:]) + ".tmp"
	return writeWindowsFile(dir, tmp, base, b)
}

func regularWindowsFile(dir windows.Handle, base string) (bool, error) {
	h, err := openRelative(dir, base, windows.FILE_READ_ATTRIBUTES, windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE, windows.FILE_OPEN, 0, nil)
	if errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	return true, windows.CloseHandle(h)
}

func writeWindowsFile(dir windows.Handle, name, dst string, b []byte) error {
	sd, err := privateSD()
	if err != nil {
		return err
	}
	h, err := openRelative(dir, name, windows.FILE_GENERIC_WRITE|windows.DELETE|windows.READ_CONTROL, 0, windows.FILE_CREATE, windows.FILE_WRITE_THROUGH, sd)
	if err != nil {
		return err
	}
	f := os.NewFile(uintptr(h), name)
	committed := false
	defer func() {
		if !committed {
			_ = removeWindowsHandle(h)
			_ = f.Close()
		}
	}()
	if err = verifyPrivateOwnerAndDACL(h, false); err != nil {
		return err
	}
	if _, err = f.Write(b); err != nil {
		return err
	}
	if err = f.Sync(); err != nil {
		return err
	}
	if dst != "" {
		if _, err = regularWindowsFile(dir, dst); err != nil {
			return err
		}
		if err = replaceWindowsFile(h, dir, dst); err != nil {
			return err
		}
	}
	committed = true
	return f.Close()
}

func Read(path string, limit int64) ([]byte, error) {
	h, name, err := windowsParent(path)
	if err != nil {
		return nil, err
	}
	defer func() { _ = windows.CloseHandle(h) }()
	return readWindowsFile(h, name, limit, nil)
}

func readWindowsFile(dir windows.Handle, name string, limit int64, policy *PrivateFilePolicy) ([]byte, error) {
	h, err := openRelative(dir, name, windows.FILE_GENERIC_READ, windows.FILE_SHARE_READ|windows.FILE_SHARE_DELETE, windows.FILE_OPEN, 0, nil)
	if err != nil {
		return nil, err
	}
	f := os.NewFile(uintptr(h), name)
	defer func() { _ = f.Close() }()
	if policy != nil {
		var links windows.ByHandleFileInformation
		if err := windows.GetFileInformationByHandle(h, &links); err != nil || links.NumberOfLinks != 1 {
			return nil, fmt.Errorf("private state requires a single file link")
		}
		if err := verifyPrivateOwnerAndDACL(h, !policy.RequireOwnerEUID); err != nil {
			return nil, err
		}
	}
	info, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("expected a regular input file")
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

type State struct {
	dirH     windows.Handle
	lockFile *os.File
}

func OpenState(path string) (*State, error)         { return openWindowsState(path, true) }
func OpenExistingState(path string) (*State, error) { return openWindowsState(path, false) }
func openWindowsState(path string, create bool) (*State, error) {
	abs, err := filepath.Abs(path)
	if err != nil {
		return nil, err
	}
	h, err := walkWindowsDir(abs, true, create)
	if err != nil {
		return nil, err
	}
	if err = verifyPrivateOwnerAndDACL(h, false); err != nil {
		_ = windows.CloseHandle(h)
		return nil, err
	}
	return &State{dirH: h}, nil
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
	return s.AtomicFile(name, data)
}

func (s *State) lockWindowsFile(name string) (*os.File, error) {
	sd, err := privateSD()
	if err != nil {
		return nil, err
	}
	h, err := openRelative(s.dirH, name, windows.FILE_GENERIC_READ|windows.FILE_GENERIC_WRITE, 0, windows.FILE_OPEN_IF, 0, sd)
	if err != nil {
		return nil, err
	}
	var info windows.ByHandleFileInformation
	if err := windows.GetFileInformationByHandle(h, &info); err != nil || info.NumberOfLinks != 1 {
		_ = windows.CloseHandle(h)
		return nil, fmt.Errorf("state lock requires a single link")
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
	return os.NewFile(uintptr(h), name), nil
}

func (s *State) Lock() (*os.File, error) {
	if s == nil || s.dirH == windows.InvalidHandle {
		return nil, fmt.Errorf("state directory is closed")
	}
	return s.lockWindowsFile(".daemon.lock")
}

func (s *State) LockExclusive() error {
	if s == nil || s.dirH == windows.InvalidHandle {
		return fmt.Errorf("state directory is closed")
	}
	f, err := s.lockWindowsFile(".state.lock")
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
	return atomicInDir(s.dirH, base, b)
}

func (s *State) ReadFile(base string, limit int64) ([]byte, error) {
	if s == nil {
		return nil, os.ErrClosed
	}
	return readWindowsFile(s.dirH, base, limit, nil)
}
func (s *State) ReadPrivateFile(base string, limit int64, pol PrivateFilePolicy) ([]byte, error) {
	if s == nil {
		return nil, os.ErrClosed
	}
	return readWindowsFile(s.dirH, base, limit, &pol)
}
func (s *State) CreateExclusiveFile(base string, b []byte, mode uint32) error {
	if s == nil {
		return os.ErrClosed
	}
	if mode&0177 != 0 {
		return fmt.Errorf("exclusive create requires owner-only permissions")
	}
	return writeWindowsFile(s.dirH, base, "", b)
}
func (s *State) UnlinkRegularFile(base string) error {
	if s == nil {
		return os.ErrClosed
	}
	h, err := openRelative(s.dirH, base, windows.DELETE|windows.READ_CONTROL, 0, windows.FILE_OPEN, 0, nil)
	if err != nil {
		return err
	}
	defer func() { _ = windows.CloseHandle(h) }()
	if err = verifyPrivateOwnerAndDACL(h, false); err != nil {
		return err
	}
	return removeWindowsHandle(h)
}
func (s *State) FileExists(base string) (bool, error) {
	if s == nil {
		return false, os.ErrClosed
	}
	return regularWindowsFile(s.dirH, base)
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
	var dup windows.Handle
	proc := windows.CurrentProcess()
	if err := windows.DuplicateHandle(proc, s.dirH, proc, &dup, 0, false, windows.DUPLICATE_SAME_ACCESS); err != nil {
		return nil, err
	}
	stream := os.NewFile(uintptr(dup), "private state")
	defer func() { _ = stream.Close() }()
	entries, err := stream.ReadDir(20001)
	if err != nil && !errors.Is(err, io.EOF) {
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
		exists, err := s.FileExists(ent.Name())
		if err != nil {
			return nil, err
		}
		if exists && ent.Type().IsRegular() {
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
