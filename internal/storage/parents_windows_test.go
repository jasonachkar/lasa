package storage

import (
	"errors"
	"os"
	"path/filepath"
	"testing"

	"golang.org/x/sys/windows"
)

func TestWindowsReservedDeviceNamesAreRejected(t *testing.T) {
	for _, name := range []string{"CON", "prn", "AUX.txt", "nul.tar.gz", "COM1", "lpt9.log", "COM9"} {
		if err := validWindowsComponent(name); err == nil {
			t.Errorf("reserved Windows device name accepted %q", name)
		}
	}
	for _, name := range []string{"registry", "console", "COM0", "COM10", "auxiliary", "lpt"} {
		if err := validWindowsComponent(name); err != nil {
			t.Errorf("ordinary Windows filename rejected %q: %v", name, err)
		}
	}
}

func TestWindowsPrivateFilesAreHandleBound(t *testing.T) {
	p := filepath.Join(t.TempDir(), "first", "state")
	d, err := OpenState(p)
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	for _, base := range []string{"secret:alternate", "COM1", ".. ", "AUX.txt", "registry.", "registry "} {
		if err = d.AtomicFile(base, []byte("fixture")); err == nil {
			t.Errorf("invalid Windows filename accepted %q", base)
		}
	}
	if err = d.AtomicFile("registry", []byte("one")); err != nil {
		t.Fatal(err)
	}
	if err = os.Rename(filepath.Dir(p), filepath.Join(filepath.Dir(filepath.Dir(p)), "moved")); err == nil {
		if err = os.MkdirAll(p, 0700); err != nil {
			t.Fatal(err)
		}
	}
	if err = d.AtomicFile("registry", []byte("two")); err != nil {
		t.Fatal(err)
	}
	b, err := d.ReadPrivateFile("registry", 12, PrivateFilePolicy{RequireOwnerEUID: true})
	if err != nil || string(b) != "two" {
		t.Fatal("state escaped pinned parent", err)
	}
	if err = d.UnlinkRegularFile("registry"); err != nil {
		t.Fatal(err)
	}
	if _, err = d.ReadFile("registry", 16); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("unexpected missing file error %v", err)
	}
}

func TestWindowsPrivateDACLRejectsUnrelatedPrincipals(t *testing.T) {
	sid, err := currentUserSID()
	if err != nil {
		t.Fatal(err)
	}
	other, err := windows.StringToSid("S-1-5-21-999999-999999-999999-1001")
	if err != nil {
		t.Fatal(err)
	}
	acl, err := windows.ACLFromEntries([]windows.EXPLICIT_ACCESS{{
		AccessPermissions: windows.GENERIC_READ, AccessMode: windows.SET_ACCESS,
		Trustee: windows.TRUSTEE{TrusteeForm: windows.TRUSTEE_IS_SID, TrusteeType: windows.TRUSTEE_IS_USER, TrusteeValue: windows.TrusteeValueFromSID(other)}}}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := checkPrivateDACL(acl, sid); err == nil {
		t.Fatal("third-party access permitted on private state")
	}
}

func TestWindowsOnlyLocalVolumes(t *testing.T) {
	for _, name := range []string{`\\example.invalid\share\file`, `\\.\pipe\lasatest`, `\\?\C:\Windows\file`, "C:relative"} {
		if err := validateLocalWindowsPath(name); err == nil {
			t.Errorf("accepted device or remote path %q", name)
		}
	}
}
