package pesec

import (
	"bytes"
	"debug/pe"
	"encoding/binary"
	"os"
	"path/filepath"
	"testing"
)

// buildSyntheticPE constructs a minimal valid PE32 or PE32+ image in memory.
func buildSyntheticPE(pePlus bool, machine, fileChars, dllChars, subsystem uint16, secDirSize uint32) []byte {
	const peOffset = 0x40
	var optSize uint16
	if pePlus {
		optSize = 240 // standard PE32+ optional header with 16 data directories
	} else {
		optSize = 224 // standard PE32 optional header with 16 data directories
	}
	buf := make([]byte, peOffset+4+20+int(optSize))
	// DOS header: MZ + e_lfanew
	buf[0] = 'M'
	buf[1] = 'Z'
	binary.LittleEndian.PutUint32(buf[0x3c:], peOffset)
	// PE signature
	copy(buf[peOffset:], []byte{'P', 'E', 0, 0})
	// COFF header (20 bytes)
	coff := peOffset + 4
	binary.LittleEndian.PutUint16(buf[coff+0:], machine)
	binary.LittleEndian.PutUint16(buf[coff+2:], 0) // NumberOfSections
	binary.LittleEndian.PutUint16(buf[coff+16:], optSize)
	binary.LittleEndian.PutUint16(buf[coff+18:], fileChars)
	// Optional header
	opt := coff + 20
	if pePlus {
		binary.LittleEndian.PutUint16(buf[opt+0:], 0x20b) // PE32+
		binary.LittleEndian.PutUint16(buf[opt+68:], subsystem)
		binary.LittleEndian.PutUint16(buf[opt+70:], dllChars)
		binary.LittleEndian.PutUint32(buf[opt+108:], 16) // NumberOfRvaAndSizes
		// DataDirectory[4] (SECURITY) starts at opt+112+4*8 = opt+144
		binary.LittleEndian.PutUint32(buf[opt+144+4:], secDirSize)
	} else {
		binary.LittleEndian.PutUint16(buf[opt+0:], 0x10b) // PE32
		binary.LittleEndian.PutUint16(buf[opt+68:], subsystem)
		binary.LittleEndian.PutUint16(buf[opt+70:], dllChars)
		binary.LittleEndian.PutUint32(buf[opt+92:], 16) // NumberOfRvaAndSizes
		// DataDirectory[4] (SECURITY) starts at opt+96+4*8 = opt+128
		binary.LittleEndian.PutUint32(buf[opt+128+4:], secDirSize)
	}
	return buf
}

func TestInspectReaderPE64HardenedAndUnhardened(t *testing.T) {
	allFlags := dllCharHighEntropyVA | dllCharDynamicBase | dllCharForceIntegrity |
		dllCharNXCompat | dllCharNoSEH | dllCharAppContainer | dllCharGuardCF
	raw := buildSyntheticPE(true, pe.IMAGE_FILE_MACHINE_AMD64, 0, allFlags, 3, 2048)
	rep, err := InspectReader(bytes.NewReader(raw), int64(len(raw)))
	if err != nil {
		t.Fatalf("InspectReader hardened PE64 failed: %v", err)
	}
	if !rep.PEPlus || rep.IsDLL || rep.Machine != "amd64" || rep.Subsystem != 3 || !rep.HasAuthenticodeTable {
		t.Fatalf("unexpected header metadata: %+v", rep)
	}
	if rep.ASLR != StateEnabled || rep.HighEntropyVA != StateEnabled || rep.DEP != StateEnabled ||
		rep.CFG != StateEnabled || rep.ForceIntegrity != StateEnabled || rep.AppContainer != StateEnabled || rep.NoSEH != StateEnabled {
		t.Fatalf("expected all mitigations enabled, got %+v", rep)
	}

	rawWeak := buildSyntheticPE(true, pe.IMAGE_FILE_MACHINE_ARM64, fileDLL, 0, 2, 0)
	weak, err := InspectReader(bytes.NewReader(rawWeak), int64(len(rawWeak)))
	if err != nil {
		t.Fatalf("InspectReader weak PE64 failed: %v", err)
	}
	if !weak.IsDLL || weak.Machine != "arm64" || weak.HasAuthenticodeTable {
		t.Fatalf("unexpected weak DLL metadata: %+v", weak)
	}
	if weak.ASLR != StateDisabled || weak.HighEntropyVA != StateDisabled || weak.DEP != StateDisabled || weak.CFG != StateDisabled {
		t.Fatalf("expected disabled mitigations, got %+v", weak)
	}
}

func TestInspectReaderPE32AndMachineNames(t *testing.T) {
	raw := buildSyntheticPE(false, pe.IMAGE_FILE_MACHINE_I386, 0, dllCharDynamicBase|dllCharNXCompat, 3, 512)
	rep, err := InspectReader(bytes.NewReader(raw), int64(len(raw)))
	if err != nil {
		t.Fatalf("InspectReader PE32 failed: %v", err)
	}
	if rep.PEPlus || rep.Machine != "386" || rep.HighEntropyVA != StateNotApplicable || rep.ASLR != StateEnabled || rep.DEP != StateEnabled || !rep.HasAuthenticodeTable {
		t.Fatalf("unexpected PE32 report: %+v", rep)
	}
	if machineName(pe.IMAGE_FILE_MACHINE_ARMNT) != "arm" || machineName(0x9999) != "0x9999" {
		t.Fatalf("unexpected machineName output")
	}
}

func TestInspectFileAndErrors(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "sample.exe")
	raw := buildSyntheticPE(true, pe.IMAGE_FILE_MACHINE_AMD64, 0, dllCharDynamicBase|dllCharNXCompat|dllCharGuardCF, 3, 0)
	if err := os.WriteFile(p, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	rep, err := InspectFile(p)
	if err != nil || rep.Path != p || rep.CFG != StateEnabled {
		t.Fatalf("InspectFile failed: rep=%+v err=%v", rep, err)
	}

	if _, err := InspectFile(dir); err == nil {
		t.Fatal("expected error for directory input")
	}
	if _, err := InspectFile(filepath.Join(dir, "missing.exe")); err == nil {
		t.Fatal("expected error for missing file")
	}
	if _, err := InspectReader(nil, 10); err == nil {
		t.Fatal("expected error for nil reader")
	}
	if _, err := InspectReader(bytes.NewReader(raw), 0); err == nil {
		t.Fatal("expected error for empty size")
	}
	if _, err := InspectReader(bytes.NewReader(raw), MaxPEBytes+1); err == nil {
		t.Fatal("expected error for oversized input")
	}
	if _, err := InspectReader(bytes.NewReader([]byte("not-a-pe")), 8); err == nil {
		t.Fatal("expected error for corrupt PE")
	}
}

func FuzzInspectPE(f *testing.F) {
	f.Add(buildSyntheticPE(true, pe.IMAGE_FILE_MACHINE_AMD64, 0, dllCharDynamicBase|dllCharNXCompat, 3, 0))
	f.Add(buildSyntheticPE(false, pe.IMAGE_FILE_MACHINE_I386, fileDLL, 0, 2, 128))
	f.Add([]byte("MZ"))
	f.Fuzz(func(_ *testing.T, data []byte) {
		if len(data) > 1<<20 {
			return
		}
		_, _ = InspectReader(bytes.NewReader(data), int64(len(data)))
	})
}
