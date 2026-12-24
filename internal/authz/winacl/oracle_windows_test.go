//go:build windows

package winacl

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"unsafe"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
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
		if !sameSDDLAccount(sddlParsed.OwnerSID, binParsed.OwnerSID) {
			t.Errorf("OwnerSID mismatch: binary=%q sddl=%q", binParsed.OwnerSID, sddlParsed.OwnerSID)
		}
		if len(sddlParsed.DACL) != len(binParsed.DACL) {
			t.Errorf("DACL count mismatch: binary=%d sddl=%d", len(binParsed.DACL), len(sddlParsed.DACL))
		}
	}

	dec := Evaluate(currentUserModelToken(t), binParsed, ObjectFile, FileReadData|FileWriteData)
	if dec.Outcome != Allow {
		t.Errorf("Evaluate(current user, temp file, RW) = %+v, want Allow", dec)
	}
}

// sameSDDLAccount compares an SDDL-parsed SID with the binary one. Windows
// renders the machine's built-in Administrator and Guest as "LA" and "LG",
// which ParseSDDL cannot resolve to a machine identifier and maps to the
// S-1-5-21-0-0-0-<rid> placeholder, so only the relative ID can be compared.
func sameSDDLAccount(fromSDDL, fromBinary string) bool {
	if fromSDDL == fromBinary {
		return true
	}
	rid, placeholder := strings.CutPrefix(fromSDDL, "S-1-5-21-0-0-0-")
	return placeholder && (rid == "500" || rid == "501") &&
		strings.HasPrefix(fromBinary, "S-1-5-21-") && strings.HasSuffix(fromBinary, "-"+rid)
}

// currentUserModelToken builds the Token this package's Evaluate expects
// from the real current process token's user SID and elevation state, so
// every oracle test in this file compares against the same real identity.
func currentUserModelToken(t *testing.T) Token {
	t.Helper()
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
	return modelTok
}

// getNamedSDOrSkip retrieves a real Win32 security descriptor for a named
// object and parses it, skipping (not failing) if the owning privilege
// level cannot read even the DACL -- that is itself a real, honest result,
// not a test infrastructure failure.
func getNamedSDOrSkip(t *testing.T, objectName string, objType windows.SE_OBJECT_TYPE) SecurityDescriptor {
	t.Helper()
	secInfo := windows.SECURITY_INFORMATION(
		windows.OWNER_SECURITY_INFORMATION |
			windows.GROUP_SECURITY_INFORMATION |
			windows.DACL_SECURITY_INFORMATION,
	)
	winSD, err := windows.GetNamedSecurityInfo(objectName, objType, secInfo)
	if err != nil {
		t.Skipf("GetNamedSecurityInfo(%q): %v (no DACL read access in this CI context)", objectName, err)
	}
	if winSD == nil || !winSD.IsValid() {
		t.Fatalf("GetNamedSecurityInfo(%q) returned invalid security descriptor", objectName)
	}
	sdLen := winSD.Length()
	if sdLen < 20 || sdLen > MaxBinarySDBytes {
		t.Fatalf("unexpected SD length for %q: %d", objectName, sdLen)
	}
	raw := make([]byte, sdLen)
	copy(raw, unsafe.Slice((*byte)(unsafe.Pointer(winSD)), sdLen))

	sd, err := ParseBinarySD(raw)
	if err != nil {
		t.Fatalf("ParseBinarySD(%q) failed: %v", objectName, err)
	}
	return sd
}

// TestWin32SecurityDescriptorOracleDirectory extends the file-object oracle
// to a real NTFS directory -- ObjectDirectory uses a different generic-
// rights mapping (FILE_ADD_FILE vs FILE_WRITE_DATA) than ObjectFile, so this
// is a genuinely different code path, not a duplicate of the file case.
func TestWin32SecurityDescriptorOracleDirectory(t *testing.T) {
	dir := t.TempDir()
	sub := filepath.Join(dir, "oracle-probe-dir")
	if err := os.Mkdir(sub, 0o755); err != nil {
		t.Fatalf("Mkdir: %v", err)
	}

	sd := getNamedSDOrSkip(t, sub, windows.SE_FILE_OBJECT)
	if sd.OwnerSID == "" || !sd.DACLPresent {
		t.Fatalf("expected owner and present DACL on real NTFS directory, got %+v", sd)
	}

	dec := Evaluate(currentUserModelToken(t), sd, ObjectDirectory, FileWriteData|FileAppendData)
	if dec.Outcome != Allow {
		t.Errorf("Evaluate(current user, own temp directory, write) = %+v, want Allow", dec)
	}
}

// TestWin32SecurityDescriptorOracleRegistryKey extends the oracle to a real
// disposable HKEY_CURRENT_USER registry key -- SE_REGISTRY_KEY uses its own
// generic-rights mapping (KEY_SET_VALUE/KEY_CREATE_SUB_KEY) distinct from
// files, and requires no elevation since it lives under the current user's
// hive. This closes the "registry keys" breadth gap recorded in
// docs/maintainer/windows-completion-ledger.md.
func TestWin32SecurityDescriptorOracleRegistryKey(t *testing.T) {
	subkey := `Software\LASA-Oracle-Test`
	key, _, err := registry.CreateKey(registry.CURRENT_USER, subkey, registry.ALL_ACCESS)
	if err != nil {
		t.Fatalf("registry.CreateKey: %v", err)
	}
	t.Cleanup(func() {
		key.Close()
		_ = registry.DeleteKey(registry.CURRENT_USER, subkey)
	})

	sd := getNamedSDOrSkip(t, `CURRENT_USER\`+subkey, windows.SE_REGISTRY_KEY)
	if sd.OwnerSID == "" || !sd.DACLPresent {
		t.Fatalf("expected owner and present DACL on a freshly created HKCU key, got %+v", sd)
	}

	dec := Evaluate(currentUserModelToken(t), sd, ObjectRegistryKey, KeySetValue|KeyCreateSubKey)
	if dec.Outcome != Allow {
		t.Errorf("Evaluate(current user, own HKCU key, write) = %+v, want Allow", dec)
	}
}
