// Package pesec implements a strictly bounded, read-only, pure-Go Windows PE
// binary hardening analyzer built on Go's standard debug/pe package (zero CGo,
// zero subprocess execution).
//
// It inspects DllCharacteristics (ASLR/DYNAMIC_BASE, HIGH_ENTROPY_VA,
// DEP/NX_COMPAT, CFG/GUARD_CF, FORCE_INTEGRITY, APPCONTAINER, NO_SEH) and the
// presence of an Authenticode Security DataDirectory entry. Security table
// presence does NOT verify cryptographic signatures or trust chains; callers
// must pair it with WinVerifyTrust / Authenticode verification.
package pesec

import (
	"debug/pe"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
)

const (
	// MaxPEBytes caps single PE file reads to prevent unbounded memory/IO use.
	MaxPEBytes = 64 << 20 // 64 MiB

	// IMAGE_FILE_CHARACTERISTICS
	fileDLL uint16 = 0x2000

	// IMAGE_DLLCHARACTERISTICS_* flags
	dllCharHighEntropyVA  uint16 = 0x0020
	dllCharDynamicBase    uint16 = 0x0040
	dllCharForceIntegrity uint16 = 0x0080
	dllCharNXCompat       uint16 = 0x0100
	dllCharNoSEH          uint16 = 0x0400
	dllCharAppContainer   uint16 = 0x1000
	dllCharGuardCF        uint16 = 0x4000

	// IMAGE_DIRECTORY_ENTRY_SECURITY index
	dirEntrySecurity = 4
)

// FeatureState represents a conservative four-state mitigation check.
type FeatureState string

const (
	StateEnabled       FeatureState = "enabled"
	StateDisabled      FeatureState = "disabled"
	StateUnknown       FeatureState = "unknown"
	StateNotApplicable FeatureState = "not_applicable"
)

// Report captures extracted binary hardening metadata for a single PE file.
type Report struct {
	Path                 string       `json:"path,omitempty"`
	Machine              string       `json:"machine"`
	PEPlus               bool         `json:"pe_plus"`
	IsDLL                bool         `json:"is_dll"`
	Subsystem            uint16       `json:"subsystem"`
	ASLR                 FeatureState `json:"aslr"`
	HighEntropyVA        FeatureState `json:"high_entropy_va"`
	DEP                  FeatureState `json:"dep"`
	CFG                  FeatureState `json:"cfg"`
	ForceIntegrity       FeatureState `json:"force_integrity"`
	AppContainer         FeatureState `json:"app_container"`
	NoSEH                FeatureState `json:"no_seh"`
	HasAuthenticodeTable bool         `json:"has_authenticode_table"`
}

// InspectFile opens path read-only via a directory-scoped os.Root, enforces
// MaxPEBytes, and parses PE headers.
func InspectFile(path string) (Report, error) {
	clean := filepath.Clean(path)
	root, err := os.OpenRoot(filepath.Dir(clean))
	if err != nil {
		return Report{}, err
	}
	defer func() { _ = root.Close() }()
	f, err := root.Open(filepath.Base(clean))
	if err != nil {
		return Report{}, err
	}
	defer func() { _ = f.Close() }()
	info, err := f.Stat()
	if err != nil {
		return Report{}, err
	}
	if !info.Mode().IsRegular() {
		return Report{}, fmt.Errorf("pesec: %q is not a regular file", path)
	}
	rep, err := InspectReader(f, info.Size())
	if err != nil {
		return Report{}, err
	}
	rep.Path = path
	return rep, nil
}

// InspectReader parses PE binary hardening flags from r within MaxPEBytes.
func InspectReader(r io.ReaderAt, size int64) (Report, error) {
	if r == nil {
		return Report{}, errors.New("pesec: nil reader")
	}
	if size <= 0 {
		return Report{}, errors.New("pesec: empty input")
	}
	if size > MaxPEBytes {
		return Report{}, fmt.Errorf("pesec: file size %d exceeds %d-byte limit", size, MaxPEBytes)
	}

	pf, err := pe.NewFile(r)
	if err != nil {
		return Report{}, fmt.Errorf("pesec: invalid PE: %w", err)
	}
	defer func() { _ = pf.Close() }()

	rep := Report{
		Machine:        machineName(pf.Machine),
		IsDLL:          (pf.Characteristics & fileDLL) != 0,
		ASLR:           StateUnknown,
		HighEntropyVA:  StateUnknown,
		DEP:            StateUnknown,
		CFG:            StateUnknown,
		ForceIntegrity: StateUnknown,
		AppContainer:   StateUnknown,
		NoSEH:          StateUnknown,
	}

	switch oh := pf.OptionalHeader.(type) {
	case *pe.OptionalHeader64:
		rep.PEPlus = true
		rep.Subsystem = oh.Subsystem
		applyDLLCharacteristics(&rep, oh.DllCharacteristics, true)
		if int(oh.NumberOfRvaAndSizes) > dirEntrySecurity && len(oh.DataDirectory) > dirEntrySecurity {
			dd := oh.DataDirectory[dirEntrySecurity]
			rep.HasAuthenticodeTable = dd.Size > 0
		}
	case *pe.OptionalHeader32:
		rep.PEPlus = false
		rep.Subsystem = oh.Subsystem
		applyDLLCharacteristics(&rep, oh.DllCharacteristics, false)
		if int(oh.NumberOfRvaAndSizes) > dirEntrySecurity && len(oh.DataDirectory) > dirEntrySecurity {
			dd := oh.DataDirectory[dirEntrySecurity]
			rep.HasAuthenticodeTable = dd.Size > 0
		}
	}

	return rep, nil
}

func applyDLLCharacteristics(rep *Report, dc uint16, pePlus bool) {
	flag := func(mask uint16) FeatureState {
		if (dc & mask) != 0 {
			return StateEnabled
		}
		return StateDisabled
	}
	rep.ASLR = flag(dllCharDynamicBase)
	if pePlus {
		rep.HighEntropyVA = flag(dllCharHighEntropyVA)
	} else {
		rep.HighEntropyVA = StateNotApplicable
	}
	rep.DEP = flag(dllCharNXCompat)
	rep.CFG = flag(dllCharGuardCF)
	rep.ForceIntegrity = flag(dllCharForceIntegrity)
	rep.AppContainer = flag(dllCharAppContainer)
	rep.NoSEH = flag(dllCharNoSEH)
}

func machineName(m uint16) string {
	switch m {
	case pe.IMAGE_FILE_MACHINE_AMD64:
		return "amd64"
	case pe.IMAGE_FILE_MACHINE_I386:
		return "386"
	case pe.IMAGE_FILE_MACHINE_ARM64:
		return "arm64"
	case pe.IMAGE_FILE_MACHINE_ARMNT:
		return "arm"
	default:
		return fmt.Sprintf("0x%04x", m)
	}
}
