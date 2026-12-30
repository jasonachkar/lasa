package darwin

import (
	"crypto/sha256"
	"debug/macho"
	"encoding/binary"
	"os"
	"path/filepath"
	"testing"
)

func buildSignedMachOForBundle(t *testing.T, infoPlist, codeResources []byte) []byte {
	t.Helper()
	// Build a minimal Mach-O64 slice with space for LC_CODE_SIGNATURE + CodeDirectory.
	base := buildSyntheticMachO64(macho.CpuArm64, MHFlagPIE, nil, []string{"/usr/lib/libSystem.B.dylib"}, nil, nil)
	codeLimit := uint32(len(base) + 16) // include the LC_CODE_SIGNATURE command header in codeLimit
	const (
		hashSize      = 32
		nSpecialSlots = 3 // -1 Info.plist, -2 Requirements, -3 CodeResources
		nCodeSlots    = 1
		cdHeaderLen   = 44
	)
	ident := []byte("com.example.nested\x00")
	hashOff := uint32(cdHeaderLen + len(ident) + nSpecialSlots*hashSize)
	cdLen := hashOff + nCodeSlots*hashSize

	sbHeaderLen := uint32(12 + 8)
	sbTotalLen := sbHeaderLen + cdLen
	placeholderSB := make([]byte, sbTotalLen)

	raw := buildSyntheticMachO64(macho.CpuArm64, MHFlagPIE, nil, []string{"/usr/lib/libSystem.B.dylib"}, nil, placeholderSB)
	sbOff := uint32(len(raw)) - sbTotalLen

	// Compute SHA-256 page hash over raw[:codeLimit].
	if int(codeLimit) > int(sbOff) {
		codeLimit = sbOff
	}
	pageSum := sha256.Sum256(raw[:codeLimit])

	cd := make([]byte, cdLen)
	binary.BigEndian.PutUint32(cd[0:4], CSMagicCodeDirectory)
	binary.BigEndian.PutUint32(cd[4:8], cdLen)
	binary.BigEndian.PutUint32(cd[8:12], 0x20100)
	binary.BigEndian.PutUint32(cd[12:16], CSFlagAdHoc)
	binary.BigEndian.PutUint32(cd[16:20], hashOff)
	binary.BigEndian.PutUint32(cd[20:24], cdHeaderLen)
	binary.BigEndian.PutUint32(cd[24:28], nSpecialSlots)
	binary.BigEndian.PutUint32(cd[28:32], nCodeSlots)
	binary.BigEndian.PutUint32(cd[32:36], codeLimit)
	cd[36] = hashSize
	cd[37] = CSHashTypeSHA256
	cd[39] = 12 // 4096-byte page size (codeLimit < 4096)
	copy(cd[cdHeaderLen:], ident)
	if len(infoPlist) > 0 {
		s := sha256.Sum256(infoPlist)
		copy(cd[int(hashOff)-int(CSSlotInfoSlot)*hashSize:], s[:])
	}
	if len(codeResources) > 0 {
		s := sha256.Sum256(codeResources)
		copy(cd[int(hashOff)-int(CSSlotResourceDir)*hashSize:], s[:])
	}
	copy(cd[hashOff:], pageSum[:])

	sb := raw[sbOff:]
	binary.BigEndian.PutUint32(sb[0:4], CSMagicEmbeddedSignature)
	binary.BigEndian.PutUint32(sb[4:8], sbTotalLen)
	binary.BigEndian.PutUint32(sb[8:12], 1)
	binary.BigEndian.PutUint32(sb[12:16], CSSlotCodeDirectory)
	binary.BigEndian.PutUint32(sb[16:20], sbHeaderLen)
	copy(sb[sbHeaderLen:], cd)
	return raw
}

func TestVerifyNestedBundleBinariesAndSeal(t *testing.T) {
	bundle := t.TempDir()
	fwDir := filepath.Join(bundle, "Contents", "Frameworks")
	xpcBin := filepath.Join(bundle, "Contents", "XPCServices", "Helper.xpc", "Contents", "MacOS")
	loginBin := filepath.Join(bundle, "Contents", "Library", "LoginItems", "Agent.app", "Contents", "MacOS")
	for _, d := range []string{fwDir, xpcBin, loginBin, filepath.Join(bundle, "Contents", "_CodeSignature")} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}

	// 1. Valid signed dylib inside Frameworks.
	signedDylib := buildSignedMachOForBundle(t, nil, nil)
	if err := os.WriteFile(filepath.Join(fwDir, "Good.dylib"), signedDylib, 0o700); err != nil {
		t.Fatal(err)
	}

	// 2. Intra-bundle .framework symlink (Versions/Current/Lib -> real binary).
	fwRealDir := filepath.Join(fwDir, "MyKit.framework", "Versions", "A")
	if err := os.MkdirAll(fwRealDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(fwRealDir, "MyKit"), signedDylib, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join("A"), filepath.Join(fwDir, "MyKit.framework", "Versions", "Current")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join("Versions", "Current", "MyKit"), filepath.Join(fwDir, "MyKit.framework", "MyKit")); err != nil {
		t.Fatal(err)
	}

	// 3. Unsigned XPC binary (must count as failed).
	unsigned := buildSyntheticMachO64(macho.CpuArm64, MHFlagPIE, nil, nil, nil, nil)
	if err := os.WriteFile(filepath.Join(xpcBin, "Helper"), unsigned, 0o700); err != nil {
		t.Fatal(err)
	}

	// 4. Symlink escaping bundleRoot to a valid signed binary outside the bundle (must count as failed!).
	outside := t.TempDir()
	outsideBin := filepath.Join(outside, "Outside.dylib")
	if err := os.WriteFile(outsideBin, signedDylib, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outsideBin, filepath.Join(fwDir, "Escape.dylib")); err != nil {
		t.Fatal(err)
	}

	// 5. Ignored dotfile and unknown extension.
	_ = os.WriteFile(filepath.Join(fwDir, ".hidden.dylib"), signedDylib, 0o700)
	_ = os.WriteFile(filepath.Join(fwDir, "notes.txt"), []byte("ignore"), 0o600)

	// 6. Malformed LoginItem (not a Mach-O -> skipped).
	if err := os.WriteFile(filepath.Join(loginBin, "Agent"), []byte("not-a-macho-at-all-01234567890"), 0o700); err != nil {
		t.Fatal(err)
	}

	nv := verifyNestedBundleBinaries(bundle)
	if nv.Total != 5 {
		t.Fatalf("nv.Total = %d, want 5 (%+v)", nv.Total, nv)
	}
	if nv.Failed != 2 {
		t.Fatalf("nv.Failed = %d, want 2 (unsigned XPC + escaping symlink) (%+v)", nv.Failed, nv)
	}
	if nv.Skipped != 1 {
		t.Fatalf("nv.Skipped = %d, want 1 (non-Mach-O LoginItem) (%+v)", nv.Skipped, nv)
	}
	if nv.Verified != 3 {
		t.Fatalf("nv.Verified = %d, want 3 (Good.dylib + MyKit.framework + unsigned XPC) (%+v)", nv.Verified, nv)
	}

	// Also verify Info.plist and CodeResources seal reading through bounded OpenRoot helper.
	infoPlist := []byte("<plist/>")
	codeRes := []byte("<plist><dict/></plist>")
	if err := os.WriteFile(filepath.Join(bundle, "Contents", "Info.plist"), infoPlist, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(bundle, "Contents", "_CodeSignature", "CodeResources"), codeRes, 0o600); err != nil {
		t.Fatal(err)
	}
	mainBin := filepath.Join(bundle, "Main")
	if err := os.WriteFile(mainBin, buildSignedMachOForBundle(t, infoPlist, codeRes), 0o700); err != nil {
		t.Fatal(err)
	}
	res, err := verifySingleMachOLight(mainBin, bundle)
	if err != nil {
		t.Fatalf("verifySingleMachOLight: %v", err)
	}
	if !res.SignaturePresent || !res.CodeHashesValid || !res.InfoPlistSealValid || !res.ResourceSealPresent || !res.ResourceSealValid {
		t.Fatalf("unexpected seal verification result: %+v", res)
	}

	// Symlinked Info.plist escaping bundleRoot must NOT validate.
	outsidePlist := filepath.Join(outside, "Info.plist")
	_ = os.WriteFile(outsidePlist, infoPlist, 0o600)
	_ = os.Remove(filepath.Join(bundle, "Contents", "Info.plist"))
	if err := os.Symlink(outsidePlist, filepath.Join(bundle, "Contents", "Info.plist")); err != nil {
		t.Fatal(err)
	}
	resEsc, err := verifySingleMachOLight(mainBin, bundle)
	if err != nil {
		t.Fatalf("verifySingleMachOLight(escaped Info.plist): %v", err)
	}
	if resEsc.InfoPlistSealValid {
		t.Fatal("symlinked Info.plist escaping bundleRoot must not validate")
	}
}
