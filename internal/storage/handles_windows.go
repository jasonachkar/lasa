//go:build windows

package storage

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"unsafe"

	"golang.org/x/sys/windows"
)

// Only local, fully qualified DOS drive paths enter the handle walker. In
// particular, UNC, device namespaces, drive-relative paths and alternate data
// streams must never start a network lookup or select an unexpected object.
func validateLocalWindowsPath(abs string) error {
	volume := filepath.VolumeName(abs)
	if !filepath.IsAbs(abs) || len(volume) != 2 || volume[1] != ':' || strings.Contains(abs[2:], ":") {
		return fmt.Errorf("private storage requires a local drive path")
	}
	return nil
}

func validWindowsComponent(name string) error {
	if err := validBaseName(name); err != nil {
		return err
	}
	if !filepath.IsLocal(name) || strings.ContainsAny(name, ":*?\"<>|") || strings.TrimRight(name, " .") != name {
		return fmt.Errorf("unsupported Windows path component")
	}
	if reservedWindowsDeviceName(name) {
		return fmt.Errorf("unsupported Windows path component")
	}
	return nil
}

// reservedWindowsDeviceName reports CON, PRN, AUX, NUL, COM1-COM9 and
// LPT1-LPT9, including those names with an extension. Windows maps AUX.txt
// to the AUX device, so private state must refuse the name before open.
func reservedWindowsDeviceName(name string) bool {
	base := name
	if i := strings.IndexByte(name, '.'); i >= 0 {
		base = name[:i]
	}
	switch strings.ToUpper(base) {
	case "CON", "PRN", "AUX", "NUL":
		return true
	}
	if len(base) != 4 {
		return false
	}
	prefix := strings.ToUpper(base[:3])
	return (prefix == "COM" || prefix == "LPT") && base[3] >= '1' && base[3] <= '9'
}

func windowsStatus(err error) error {
	var code windows.NTStatus
	if errors.As(err, &code) {
		return code.Errno()
	}
	return err
}

// openRelative accepts one component only. FILE_OPEN_REPARSE_POINT applies to
// that component and RootDirectory pins its checked parent. Files and directories
// have separate type constraints, so a special file cannot stand in for state.
func openRelative(parent windows.Handle, name string, access, share, disposition, options uint32, sd *windows.SECURITY_DESCRIPTOR) (windows.Handle, error) {
	if parent == 0 || parent == windows.InvalidHandle {
		return windows.InvalidHandle, os.ErrClosed
	}
	if err := validWindowsComponent(name); err != nil {
		return windows.InvalidHandle, err
	}
	u, err := windows.NewNTUnicodeString(name)
	if err != nil {
		return windows.InvalidHandle, err
	}
	oa := windows.OBJECT_ATTRIBUTES{RootDirectory: parent, ObjectName: u, Attributes: windows.OBJ_CASE_INSENSITIVE, SecurityDescriptor: sd}
	oa.Length = uint32(unsafe.Sizeof(oa))
	var handle windows.Handle
	var status windows.IO_STATUS_BLOCK
	if options&windows.FILE_DIRECTORY_FILE == 0 {
		options |= windows.FILE_NON_DIRECTORY_FILE
	}
	options |= windows.FILE_SYNCHRONOUS_IO_NONALERT | windows.FILE_OPEN_REPARSE_POINT
	err = windows.NtCreateFile(&handle, access|windows.SYNCHRONIZE|windows.FILE_READ_ATTRIBUTES, &oa, &status, nil, windows.FILE_ATTRIBUTE_NORMAL, share, disposition, options, 0, 0)
	if err != nil {
		return windows.InvalidHandle, windowsStatus(err)
	}
	var info windows.ByHandleFileInformation
	if err = windows.GetFileInformationByHandle(handle, &info); err != nil {
		_ = windows.CloseHandle(handle)
		return windows.InvalidHandle, err
	}
	if info.FileAttributes&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0 || info.FileAttributes&windows.FILE_ATTRIBUTE_DEVICE != 0 {
		_ = windows.CloseHandle(handle)
		return windows.InvalidHandle, fmt.Errorf("refusing reparse point or special file")
	}
	return handle, nil
}

func privateSD() (*windows.SECURITY_DESCRIPTOR, error) {
	sid, err := currentUserSID()
	if err != nil {
		return nil, err
	}
	sd, err := ownerOnlySecurityDescriptor(sid)
	if err != nil {
		return nil, err
	}
	return sd.ToSelfRelative()
}

// walkWindowsDir opens each directory once, relative to its parent. Missing
// components are private at creation, with no interval of inherited access.
func walkWindowsDir(abs string, private, create bool) (windows.Handle, error) {
	if err := validateLocalWindowsPath(abs); err != nil {
		return windows.InvalidHandle, err
	}
	root, err := windows.UTF16PtrFromString(abs[:2] + `\`)
	if err != nil {
		return windows.InvalidHandle, err
	}
	switch windows.GetDriveType(root) {
	case windows.DRIVE_FIXED, windows.DRIVE_REMOVABLE, windows.DRIVE_RAMDISK:
	default:
		return windows.InvalidHandle, fmt.Errorf("local storage volume required")
	}
	var sd *windows.SECURITY_DESCRIPTOR
	if create {
		sd, err = privateSD()
		if err != nil {
			return windows.InvalidHandle, err
		}
	}
	const share = windows.FILE_SHARE_READ | windows.FILE_SHARE_WRITE
	h, err := windows.CreateFile(root, windows.FILE_READ_ATTRIBUTES|windows.FILE_TRAVERSE, share, nil, windows.OPEN_EXISTING, windows.FILE_FLAG_BACKUP_SEMANTICS|windows.FILE_FLAG_OPEN_REPARSE_POINT, 0)
	if err != nil {
		return windows.InvalidHandle, err
	}
	parts := strings.Split(strings.TrimLeft(abs[2:], `\/`), `\`)
	for i, part := range parts {
		if part == "" {
			continue
		}
		access := uint32(windows.FILE_TRAVERSE)
		if private && i == len(parts)-1 {
			access |= windows.FILE_LIST_DIRECTORY | windows.READ_CONTROL
		}
		child, openErr := openRelative(h, part, access, share, windows.FILE_OPEN, windows.FILE_DIRECTORY_FILE, nil)
		if create && errors.Is(openErr, os.ErrNotExist) {
			child, openErr = openRelative(h, part, access, share, windows.FILE_OPEN_IF, windows.FILE_DIRECTORY_FILE, sd)
		}
		_ = windows.CloseHandle(h)
		if openErr != nil {
			return windows.InvalidHandle, openErr
		}
		h = child
	}
	return h, nil
}

func windowsParent(path string) (windows.Handle, string, error) {
	abs, err := filepath.Abs(path)
	if err != nil {
		return windows.InvalidHandle, "", err
	}
	base := filepath.Base(abs)
	if err = validWindowsComponent(base); err != nil {
		return windows.InvalidHandle, "", err
	}
	h, err := walkWindowsDir(filepath.Dir(abs), false, false)
	return h, base, err
}

// FILE_RENAME_INFORMATION with a bounded UTF-16 component. Rename by handle
// keeps the source pinned through replacement, including in shared directories.
type fileRenameInfo struct {
	Replace   uint32
	Directory windows.Handle
	NameBytes uint32
	Name      [256]uint16
}

func replaceWindowsFile(h, dir windows.Handle, base string) error {
	dst, err := windows.NewNTUnicodeString(base)
	if err != nil {
		return err
	}
	var info fileRenameInfo
	if len(dst.Slice()) >= len(info.Name) {
		return fmt.Errorf("destination component too long")
	}
	info.Replace = 1
	info.Directory = dir
	info.NameBytes = uint32(dst.Length)
	copy(info.Name[:], dst.Slice())
	size := uint32(unsafe.Sizeof(info))
	return windowsStatus(windows.NtSetInformationFile(h, &windows.IO_STATUS_BLOCK{}, (*byte)(unsafe.Pointer(&info)), size, windows.FileRenameInformation))
}

func removeWindowsHandle(h windows.Handle) error {
	remove := byte(1)
	return windowsStatus(windows.NtSetInformationFile(h, &windows.IO_STATUS_BLOCK{}, &remove, 1, windows.FileDispositionInformation))
}
