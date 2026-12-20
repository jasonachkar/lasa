package darwin

import (
	"bytes"
	"debug/macho"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math"
	"strings"
)

const (
	// MaxMachOSize caps the maximum Mach-O file size accepted by InspectMachO.
	MaxMachOSize = 512 << 20 // 512 MiB
	// MaxCodeSigBytes caps the embedded LC_CODE_SIGNATURE SuperBlob size read into memory.
	MaxCodeSigBytes = 8 << 20 // 8 MiB
	// MaxLoadCommands bounds load command iteration per slice.
	MaxLoadCommands = 4096
	// MaxFatArches bounds universal/fat architecture slices inspected.
	MaxFatArches = 16
	// MaxSuperBlobEntries bounds blob index entries in an embedded signature SuperBlob.
	MaxSuperBlobEntries = 64

	// Mach-O header flags (<mach-o/loader.h>).
	MHFlagPIE                 uint32 = 0x200000
	MHFlagAllowStackExecution uint32 = 0x20000
	MHFlagNoHeapExecution     uint32 = 0x1000000

	// Mach-O load command IDs.
	LoadCmdLoadDylib     uint32 = 0x0000000c
	LoadCmdCodeSignature uint32 = 0x0000001d
	LoadCmdLoadWeakDylib uint32 = 0x80000018
	LoadCmdRpath         uint32 = 0x8000001c

	// Apple Code Signing SuperBlob magic numbers (big-endian, <Security/CSCommon.h>).
	CSMagicEmbeddedSignature    uint32 = 0xfade0cc0
	CSMagicCodeDirectory        uint32 = 0xfade0c02
	CSMagicEmbeddedEntitlements uint32 = 0xfade7171

	// CodeDirectory flags.
	CSFlagAdHoc        uint32 = 0x00000002
	CSFlagHard         uint32 = 0x00000100
	CSFlagKill         uint32 = 0x00000200
	CSFlagRuntime      uint32 = 0x00010000
	CSFlagLinkerSigned uint32 = 0x00020000
)

// CodeSignatureInfo holds security metadata parsed from an embedded LC_CODE_SIGNATURE SuperBlob.
type CodeSignatureInfo struct {
	SigningID       string         `json:"signing_id,omitempty"`
	TeamID          string         `json:"team_id,omitempty"`
	Flags           uint32         `json:"flags,omitempty"`
	AdHoc           bool           `json:"ad_hoc,omitempty"`
	Hard            bool           `json:"hard,omitempty"`
	Kill            bool           `json:"kill,omitempty"`
	HardenedRuntime bool           `json:"hardened_runtime,omitempty"`
	LinkerSigned    bool           `json:"linker_signed,omitempty"`
	Entitlements    map[string]any `json:"entitlements,omitempty"`
}

// MachOSliceInfo summarizes security properties of a single Mach-O architecture slice.
type MachOSliceInfo struct {
	CPU                 string            `json:"cpu"`
	FileType            string            `json:"file_type"`
	Flags               uint32            `json:"flags"`
	PIE                 bool              `json:"pie"`
	AllowStackExecution bool              `json:"allow_stack_execution"`
	NoHeapExecution     bool              `json:"no_heap_execution"`
	RPaths              []string          `json:"rpaths,omitempty"`
	Dylibs              []string          `json:"dylibs,omitempty"`
	WeakDylibs          []string          `json:"weak_dylibs,omitempty"`
	InsecureDylibs      []string          `json:"insecure_dylibs,omitempty"`
	HasCodeSignature    bool              `json:"has_code_signature"`
	CodeSignature       CodeSignatureInfo `json:"code_signature,omitempty"`
}

// MachOSecurityInfo aggregates security-relevant Mach-O and code-signature properties
// across a single or universal (Fat) binary.
type MachOSecurityInfo struct {
	IsFat                         bool              `json:"is_fat"`
	Slices                        []MachOSliceInfo  `json:"slices"`
	PIE                           bool              `json:"pie"`
	AllowStackExecution           bool              `json:"allow_stack_execution"`
	NoHeapExecution               bool              `json:"no_heap_execution"`
	RPaths                        []string          `json:"rpaths,omitempty"`
	Dylibs                        []string          `json:"dylibs,omitempty"`
	WeakDylibs                    []string          `json:"weak_dylibs,omitempty"`
	InsecureDylibs                []string          `json:"insecure_dylibs,omitempty"`
	HasCodeSignature              bool              `json:"has_code_signature"`
	CodeSignature                 CodeSignatureInfo `json:"code_signature,omitempty"`
	Entitlements                  map[string]any    `json:"entitlements,omitempty"`
	AppSandbox                    bool              `json:"app_sandbox"`
	AllowJIT                      bool              `json:"allow_jit"`
	AllowUnsignedExecutableMemory bool              `json:"allow_unsigned_executable_memory"`
	DisableLibraryValidation      bool              `json:"disable_library_validation"`
	AllowDYLDEnvVars              bool              `json:"allow_dyld_env_vars"`
	GetTaskAllow                  bool              `json:"get_task_allow"`
}

// InspectMachO performs a bounded, read-only pure-Go security inspection of a
// single Mach-O or Fat/Universal binary.
func InspectMachO(r io.ReaderAt, size int64) (MachOSecurityInfo, error) {
	if r == nil {
		return MachOSecurityInfo{}, errors.New("nil reader")
	}
	if size < 28 {
		return MachOSecurityInfo{}, errors.New("input too small for Mach-O header")
	}
	if size > MaxMachOSize {
		return MachOSecurityInfo{}, fmt.Errorf("Mach-O size %d exceeds limit %d", size, MaxMachOSize)
	}

	var magicBuf [4]byte
	if _, err := r.ReadAt(magicBuf[:], 0); err != nil {
		return MachOSecurityInfo{}, fmt.Errorf("read Mach-O magic: %w", err)
	}
	magicBE := binary.BigEndian.Uint32(magicBuf[:])

	var info MachOSecurityInfo
	if magicBE == macho.MagicFat || magicBE == 0xcafebabf {
		ff, err := macho.NewFatFile(r)
		if err != nil {
			return MachOSecurityInfo{}, fmt.Errorf("parse fat Mach-O: %w", err)
		}
		if len(ff.Arches) == 0 {
			return MachOSecurityInfo{}, errors.New("fat Mach-O contains no architectures")
		}
		if len(ff.Arches) > MaxFatArches {
			return MachOSecurityInfo{}, fmt.Errorf("fat Mach-O architecture count %d exceeds limit %d", len(ff.Arches), MaxFatArches)
		}
		info.IsFat = true
		for _, arch := range ff.Arches {
			off := int64(arch.Offset)
			sz := int64(arch.Size)
			if off < 0 || sz <= 0 || off+sz > size {
				return MachOSecurityInfo{}, fmt.Errorf("fat Mach-O slice offset=%d size=%d out of bounds", off, sz)
			}
			sec := io.NewSectionReader(r, off, sz)
			sliceInfo, err := inspectMachOSlice(arch.File, sec, sz)
			if err != nil {
				return MachOSecurityInfo{}, err
			}
			info.Slices = append(info.Slices, sliceInfo)
		}
	} else {
		mf, err := macho.NewFile(r)
		if err != nil {
			return MachOSecurityInfo{}, fmt.Errorf("parse Mach-O: %w", err)
		}
		sliceInfo, err := inspectMachOSlice(mf, io.NewSectionReader(r, 0, size), size)
		if err != nil {
			return MachOSecurityInfo{}, err
		}
		info.Slices = append(info.Slices, sliceInfo)
	}

	aggregateMachOSlices(&info)
	return info, nil
}

func inspectMachOSlice(mf *macho.File, sliceReader io.ReaderAt, sliceSize int64) (MachOSliceInfo, error) {
	if len(mf.Loads) > MaxLoadCommands {
		return MachOSliceInfo{}, fmt.Errorf("Mach-O load command count %d exceeds limit %d", len(mf.Loads), MaxLoadCommands)
	}

	s := MachOSliceInfo{
		CPU:                 formatMachOCPU(mf.Cpu),
		FileType:            mf.Type.String(),
		Flags:               mf.Flags,
		PIE:                 (mf.Flags & MHFlagPIE) != 0,
		AllowStackExecution: (mf.Flags & MHFlagAllowStackExecution) != 0,
		NoHeapExecution:     (mf.Flags & MHFlagNoHeapExecution) != 0,
	}

	for _, load := range mf.Loads {
		switch l := load.(type) {
		case *macho.Rpath:
			if l.Path != "" {
				s.RPaths = append(s.RPaths, l.Path)
			}
		case *macho.Dylib:
			if l.Name != "" {
				s.Dylibs = append(s.Dylibs, l.Name)
			}
		case macho.LoadBytes:
			raw := []byte(l)
			if len(raw) < 8 {
				continue
			}
			cmd := mf.ByteOrder.Uint32(raw[0:4])
			switch cmd {
			case LoadCmdLoadWeakDylib:
				if name := parseDylibLoadName(raw, mf.ByteOrder); name != "" {
					s.WeakDylibs = append(s.WeakDylibs, name)
				}
			case LoadCmdCodeSignature:
				if len(raw) < 16 {
					continue
				}
				dataOff := int64(mf.ByteOrder.Uint32(raw[8:12]))
				dataSize := int64(mf.ByteOrder.Uint32(raw[12:16]))
				if dataSize <= 0 || dataSize > MaxCodeSigBytes || dataOff < 0 || dataOff+dataSize > sliceSize {
					continue
				}
				blob := make([]byte, dataSize)
				if _, err := sliceReader.ReadAt(blob, dataOff); err != nil {
					continue
				}
				if cs, ok := parseCodeSignatureSuperBlob(blob); ok {
					s.HasCodeSignature = true
					s.CodeSignature = cs
				}
			}
		}
	}

	hasInsecureRPath := false
	for _, rp := range s.RPaths {
		if isInsecureLibraryPath(rp) {
			hasInsecureRPath = true
			break
		}
	}

	seenInsecure := make(map[string]struct{})
	checkDylib := func(path string) {
		insecure := isInsecureLibraryPath(path) || (strings.HasPrefix(path, "@rpath/") && hasInsecureRPath)
		if insecure {
			if _, dup := seenInsecure[path]; !dup {
				seenInsecure[path] = struct{}{}
				s.InsecureDylibs = append(s.InsecureDylibs, path)
			}
		}
	}
	for _, d := range s.Dylibs {
		checkDylib(d)
	}
	for _, d := range s.WeakDylibs {
		checkDylib(d)
	}

	return s, nil
}

func aggregateMachOSlices(info *MachOSecurityInfo) {
	if len(info.Slices) == 0 {
		return
	}
	info.PIE = true
	info.NoHeapExecution = true
	info.HasCodeSignature = true

	rpathSeen := make(map[string]struct{})
	dylibSeen := make(map[string]struct{})
	weakSeen := make(map[string]struct{})
	insecureSeen := make(map[string]struct{})
	entitlements := make(map[string]any)
	primarySigSet := false

	for _, sl := range info.Slices {
		if !sl.PIE {
			info.PIE = false
		}
		if sl.AllowStackExecution {
			info.AllowStackExecution = true
		}
		if !sl.NoHeapExecution {
			info.NoHeapExecution = false
		}
		if !sl.HasCodeSignature {
			info.HasCodeSignature = false
		} else if !primarySigSet {
			info.CodeSignature = sl.CodeSignature
			primarySigSet = true
		}

		for _, rp := range sl.RPaths {
			if _, dup := rpathSeen[rp]; !dup {
				rpathSeen[rp] = struct{}{}
				info.RPaths = append(info.RPaths, rp)
			}
		}
		for _, d := range sl.Dylibs {
			if _, dup := dylibSeen[d]; !dup {
				dylibSeen[d] = struct{}{}
				info.Dylibs = append(info.Dylibs, d)
			}
		}
		for _, d := range sl.WeakDylibs {
			if _, dup := weakSeen[d]; !dup {
				weakSeen[d] = struct{}{}
				info.WeakDylibs = append(info.WeakDylibs, d)
			}
		}
		for _, d := range sl.InsecureDylibs {
			if _, dup := insecureSeen[d]; !dup {
				insecureSeen[d] = struct{}{}
				info.InsecureDylibs = append(info.InsecureDylibs, d)
			}
		}
		for k, v := range sl.CodeSignature.Entitlements {
			entitlements[k] = v
		}
	}

	if len(entitlements) > 0 {
		info.Entitlements = entitlements
		info.AppSandbox, _ = PlistBool(entitlements, "com.apple.security.app-sandbox")
		info.AllowJIT, _ = PlistBool(entitlements, "com.apple.security.cs.allow-jit")
		info.AllowUnsignedExecutableMemory, _ = PlistBool(entitlements, "com.apple.security.cs.allow-unsigned-executable-memory")
		info.DisableLibraryValidation, _ = PlistBool(entitlements, "com.apple.security.cs.disable-library-validation")
		info.AllowDYLDEnvVars, _ = PlistBool(entitlements, "com.apple.security.cs.allow-dyld-environment-variables")
		info.GetTaskAllow, _ = PlistBool(entitlements, "com.apple.security.get-task-allow")
	}
}

func formatMachOCPU(cpu macho.Cpu) string {
	switch cpu {
	case macho.CpuArm64:
		return "arm64"
	case macho.CpuAmd64:
		return "amd64"
	case macho.Cpu386:
		return "386"
	case macho.CpuArm:
		return "arm"
	default:
		return cpu.String()
	}
}

func parseDylibLoadName(raw []byte, bo binary.ByteOrder) string {
	if len(raw) < 24 {
		return ""
	}
	nameOff := int(bo.Uint32(raw[8:12]))
	if nameOff < 24 || nameOff >= len(raw) {
		return ""
	}
	return readCString(raw[nameOff:])
}

func readCString(b []byte) string {
	if idx := bytes.IndexByte(b, 0); idx >= 0 {
		return string(b[:idx])
	}
	return string(b)
}

func isInsecureLibraryPath(p string) bool {
	if p == "" {
		return false
	}
	if strings.HasPrefix(p, "/tmp/") ||
		strings.HasPrefix(p, "/var/tmp/") ||
		strings.HasPrefix(p, "/private/tmp/") ||
		strings.HasPrefix(p, "/Users/") ||
		p == "/tmp" || p == "/var/tmp" || p == "/private/tmp" || p == "/Users" {
		return true
	}
	if strings.HasPrefix(p, "./") || strings.HasPrefix(p, "../") || p == "." || p == ".." {
		return true
	}
	if !strings.HasPrefix(p, "/") && !strings.HasPrefix(p, "@") {
		return true
	}
	return false
}

// parseCodeSignatureSuperBlob decodes a big-endian CSMAGIC_EMBEDDED_SIGNATURE SuperBlob.
func parseCodeSignatureSuperBlob(blob []byte) (CodeSignatureInfo, bool) {
	if len(blob) < 12 || len(blob) > math.MaxUint32 {
		return CodeSignatureInfo{}, false
	}
	magic := binary.BigEndian.Uint32(blob[0:4])
	if magic != CSMagicEmbeddedSignature {
		return CodeSignatureInfo{}, false
	}
	totalLen := binary.BigEndian.Uint32(blob[4:8])
	count := binary.BigEndian.Uint32(blob[8:12])
	blobLen := uint32(len(blob))
	if totalLen < 12 || totalLen > blobLen {
		totalLen = blobLen
	}
	if count > MaxSuperBlobEntries {
		count = MaxSuperBlobEntries
	}
	if uint64(12)+uint64(count)*8 > uint64(totalLen) {
		return CodeSignatureInfo{}, false
	}

	var info CodeSignatureInfo
	foundAny := false
	foundPrimaryCD := false

	for i := uint32(0); i < count; i++ {
		idxOff := 12 + i*8
		slotType := binary.BigEndian.Uint32(blob[idxOff : idxOff+4])
		subOff := binary.BigEndian.Uint32(blob[idxOff+4 : idxOff+8])
		if uint64(subOff)+8 > uint64(totalLen) {
			continue
		}
		subMagic := binary.BigEndian.Uint32(blob[subOff : subOff+4])
		subLen := binary.BigEndian.Uint32(blob[subOff+4 : subOff+8])
		if subLen < 8 || uint64(subOff)+uint64(subLen) > uint64(totalLen) {
			continue
		}
		sub := blob[subOff : subOff+subLen]

		switch subMagic {
		case CSMagicCodeDirectory:
			cd, ok := parseCodeDirectory(sub)
			if !ok {
				continue
			}
			foundAny = true
			if slotType == 0 || !foundPrimaryCD {
				info.SigningID = cd.SigningID
				info.TeamID = cd.TeamID
				info.Flags = cd.Flags
				info.AdHoc = cd.AdHoc
				info.Hard = cd.Hard
				info.Kill = cd.Kill
				info.HardenedRuntime = cd.HardenedRuntime
				info.LinkerSigned = cd.LinkerSigned
				if slotType == 0 {
					foundPrimaryCD = true
				}
			}
		case CSMagicEmbeddedEntitlements:
			payload := sub[8:]
			if dict, err := ParsePlistDict(payload); err == nil {
				foundAny = true
				info.Entitlements = dict
			}
		}
	}

	return info, foundAny
}

func parseCodeDirectory(cd []byte) (CodeSignatureInfo, bool) {
	// Minimum CodeDirectory header is 44 bytes (version < 0x20100).
	if len(cd) < 44 {
		return CodeSignatureInfo{}, false
	}
	version := binary.BigEndian.Uint32(cd[8:12])
	flags := binary.BigEndian.Uint32(cd[12:16])
	identOff := binary.BigEndian.Uint32(cd[20:24])

	info := CodeSignatureInfo{
		Flags:           flags,
		AdHoc:           (flags & CSFlagAdHoc) != 0,
		Hard:            (flags & CSFlagHard) != 0,
		Kill:            (flags & CSFlagKill) != 0,
		HardenedRuntime: (flags & CSFlagRuntime) != 0,
		LinkerSigned:    (flags & CSFlagLinkerSigned) != 0,
	}
	if identOff > 0 && int(identOff) < len(cd) {
		info.SigningID = readCString(cd[identOff:])
	}
	// teamOffset was introduced in CodeDirectory version 0x20200 at byte offset 48.
	if version >= 0x20200 && len(cd) >= 52 {
		teamOff := binary.BigEndian.Uint32(cd[48:52])
		if teamOff > 0 && int(teamOff) < len(cd) {
			info.TeamID = readCString(cd[teamOff:])
		}
	}
	return info, true
}
