//go:build windows

package winacl

import (
	"os"
	"path/filepath"
	"testing"
	"unsafe"

	"golang.org/x/sys/windows"
)

// TestWin32SecurityDescriptorOracle verifies that raw binary self-relative
// SECURITY_DESCRIPTOR bytes returned by Win32 GetNamedSecurityInfo on a real
// NTFS temp file parse cleanly via ParseBinarySD and agree with Win32's own
// SDDL serialization and current-token evaluation.
func TestWin32SecurityDescriptorOracle(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "oracle-probe.txt")
	if err := os.WriteFile(path, []byte("lasa-winacl-oracle"), 0o600); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}

	secInfo := windows.SECURITY_INFORMATION(
		windows.OWNER_SECURITY_INFORMATION |
			windows.GROUP_SECURITY_INFORMATION |
			windows.DACL_SECURITY_INFORMATION |
			windows.LABEL_SECURITY_INFORMATION,
	)
	winSD, err := windows.GetNamedSecurityInfo(path, windows.SE_FILE_OBJECT, secInfo)
	if err != nil {
		// Retry without LABEL_SECURITY_INFORMATION if restricted.
		secInfo &^= windows.LABEL_SECURITY_INFORMATION
		winSD, err = windows.GetNamedSecurityInfo(path, windows.SE_FILE_OBJECT, secInfo)
		if err != nil {
			t.Fatalf("GetNamedSecurityInfo: %v", err)
		}
	}
	if winSD == nil || !winSD.IsValid() {
		t.Fatalf("GetNamedSecurityInfo returned invalid security descriptor")
	}

	sdLen := winSD.Length()
	if sdLen < 20 || sdLen > MaxBinarySDBytes {
		t.Fatalf("unexpected SD length: %d", sdLen)
	}
	raw := make([]byte, sdLen)
	copy(raw, unsafe.Slice((*byte)(unsafe.Pointer(winSD)), sdLen))

	binParsed, err := ParseBinarySD(raw)
	if err != nil {
		t.Fatalf("ParseBinarySD(native NTFS SD) failed: %v", err)
	}
	if binParsed.OwnerSID == "" {
		t.Fatalf("expected non-empty OwnerSID from native NTFS SD")
	}
	if !binParsed.DACLPresent {
		t.Fatalf("expected DACLPresent=true on NTFS temp file")
	}

	// Cross-check against Windows' own SDDL rendering of the same descriptor.
	sddlStr := winSD.String()
	if sddlStr != "" {
		sddlParsed, err := ParseSDDL(sddlStr)
		if err != nil {
			t.Fatalf("ParseSDDL(%q) failed: %v", sddlStr, err)
		}
		if sddlParsed.OwnerSID != binParsed.OwnerSID {
			t.Errorf("OwnerSID mismatch: binary=%q sddl=%q", binParsed.OwnerSID, sddlParsed.OwnerSID)
		}
		if len(sddlParsed.DACL) != len(binParsed.DACL) {
			t.Errorf("DACL count mismatch: binary=%d sddl=%d", len(binParsed.DACL), len(sddlParsed.DACL))
		}
	}

	// Build token for the current process user and verify Evaluate grants read+write.
	tok := windows.GetCurrentProcessToken()
	userInfo, err := tok.GetTokenUser()
	if err != nil {
		t.Fatalf("GetTokenUser: %v", err)
	}
	modelTok := Token{
		UserSID:   userInfo.User.Sid.String(),
		OwnerSID:  userInfo.User.Sid.String(),
		Integrity: Medium,
		Groups: []GroupEntry{
			{SID: UsersSID, Enabled: true},
			{SID: AuthenticatedUsersSID, Enabled: true},
			{SID: WorldSID, Enabled: true},
		},
	}
	if tok.IsElevated() {
		modelTok.Elevated = true
		modelTok.Integrity = High
		modelTok.Groups = append(modelTok.Groups, GroupEntry{SID: AdministratorsSID, Enabled: true})
	}

	dec := Evaluate(modelTok, binParsed, ObjectFile, FileReadData|FileWriteData)
	if dec.Outcome != Allow {
		t.Errorf("Evaluate(current user, temp file, RW) = %+v, want Allow", dec)
	}
}
