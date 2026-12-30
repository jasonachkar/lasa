// Package elfsec implements a strictly bounded, read-only, pure-Go ELF binary
// hardening analyzer built on Go's standard debug/elf package (zero CGo, zero
// subprocess execution).
//
// It inspects PIE, NX (PT_GNU_STACK), RELRO (PT_GNU_RELRO + BIND_NOW), stack
// canary symbols, FORTIFY_SOURCE symbols, CET/BTI/PAC GNU property notes,
// RPATH/RUNPATH trust, PT_INTERP, and GNU BuildID. When a binary is stripped
// or statically linked such that symbol-based mitigations cannot be verified,
// it explicitly reports "unknown" instead of assuming absence.
package elfsec

import (
	"bytes"
	"debug/elf"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
)

const (
	MaxELFBytes = 64 << 20 // 64 MiB hard cap per binary

	// GNU property note constants (Linux ELF ABI)
	ntGNUPropertyType0         = 5
	ntGNUBuildID               = 3
	gnuPropertyX86Feature1And  = 0xc0000002
	gnuPropertyAArch64Feature1 = 0xc0000000
	x86Feature1IBT             = 1 << 0
	x86Feature1SHSTK           = 1 << 1
	aarch64Feature1BTI         = 1 << 0
	aarch64Feature1PAC         = 1 << 1

	// Dynamic flag constants
	dfBindNow = 0x8
	df1Now    = 0x1
	df1PIE    = 0x08000000
)

// FeatureState represents a conservative three-state mitigation check.
type FeatureState string

const (
	StateEnabled  FeatureState = "enabled"
	StateDisabled FeatureState = "disabled"
	StateUnknown  FeatureState = "unknown"
)

// Report captures extracted binary hardening metadata for a single ELF file.
type Report struct {
	Path        string       `json:"path,omitempty"`
	Machine     string       `json:"machine"`
	ELFType     string       `json:"elf_type"` // ET_EXEC, ET_DYN, ...
	Static      bool         `json:"static"`
	Stripped    bool         `json:"stripped"`
	PIE         FeatureState `json:"pie"`
	NX          FeatureState `json:"nx"`
	RELRO       string       `json:"relro"` // full, partial, none, unknown
	Canary      FeatureState `json:"canary"`
	Fortify     FeatureState `json:"fortify"`
	IBT         FeatureState `json:"ibt,omitempty"`
	SHSTK       FeatureState `json:"shstk,omitempty"`
	BTI         FeatureState `json:"bti,omitempty"`
	PAC         FeatureState `json:"pac,omitempty"`
	Interpreter string       `json:"interpreter,omitempty"`
	BuildID     string       `json:"build_id,omitempty"`
	RPath       []string     `json:"rpath,omitempty"`
	RunPath     []string     `json:"runpath,omitempty"`
	UnsafeRPath []string     `json:"unsafe_rpath,omitempty"`
}

// AnalyzeFile opens path read-only (verifying regular file & size cap) and analyzes its ELF metadata.
func AnalyzeFile(path string) (Report, error) {
	clean := filepath.Clean(path)
	root, err := os.OpenRoot(filepath.Dir(clean))
	if err != nil {
		return Report{}, err
	}
	defer func() { _ = root.Close() }()
	base := filepath.Base(clean)
	fi, err := root.Lstat(base)
	if err != nil {
		return Report{}, err
	}
	if !fi.Mode().IsRegular() {
		return Report{}, errors.New("not a regular file")
	}
	if fi.Size() > MaxELFBytes {
		return Report{}, fmt.Errorf("ELF file exceeds %d byte cap", MaxELFBytes)
	}
	f, err := root.Open(base)
	if err != nil {
		return Report{}, err
	}
	defer func() { _ = f.Close() }()
	st, err := f.Stat()
	if err != nil {
		return Report{}, err
	}
	if !st.Mode().IsRegular() {
		return Report{}, errors.New("not a regular file")
	}
	if st.Size() > MaxELFBytes {
		return Report{}, fmt.Errorf("ELF file exceeds %d byte cap", MaxELFBytes)
	}
	rep, err := AnalyzeReaderAt(f, st.Size())
	rep.Path = path
	return rep, err
}

// AnalyzeBytes parses ELF hardening properties directly from an in-memory byte slice.
func AnalyzeBytes(data []byte) (Report, error) {
	if int64(len(data)) > MaxELFBytes {
		return Report{}, fmt.Errorf("ELF data exceeds %d byte cap", MaxELFBytes)
	}
	return AnalyzeReaderAt(bytes.NewReader(data), int64(len(data)))
}

// AnalyzeReaderAt parses ELF hardening properties from a bounded io.ReaderAt.
func AnalyzeReaderAt(r io.ReaderAt, size int64) (Report, error) {
	if size <= 0 || size > MaxELFBytes {
		return Report{}, errors.New("invalid ELF size")
	}
	ef, err := elf.NewFile(r)
	if err != nil {
		return Report{}, err
	}
	defer func() { _ = ef.Close() }()

	rep := Report{
		Machine: ef.Machine.String(),
		ELFType: ef.Type.String(),
		PIE:     StateUnknown,
		NX:      StateUnknown,
		RELRO:   "none",
		Canary:  StateUnknown,
		Fortify: StateUnknown,
	}

	hasRelro := false
	hasBindNow := false
	hasPIEFlag := false
	hasDynamic := false

	for _, p := range ef.Progs {
		switch p.Type {
		case elf.PT_INTERP:
			if p.Filesz > 0 && p.Filesz <= 4096 {
				buf := make([]byte, p.Filesz)
				if _, err := p.ReadAt(buf, 0); err == nil {
					rep.Interpreter = strings.TrimRight(string(buf), "\x00")
				}
			}
		case elf.PT_DYNAMIC:
			hasDynamic = true
		case elf.PT_GNU_STACK:
			if p.Flags&elf.PF_X != 0 {
				rep.NX = StateDisabled
			} else {
				rep.NX = StateEnabled
			}
		case elf.PT_GNU_RELRO:
			hasRelro = true
		}
	}
	rep.Static = !hasDynamic && rep.Interpreter == ""

	// Dynamic tags: BIND_NOW, FLAGS, FLAGS_1, RPATH, RUNPATH
	if hasDynamic {
		if vals, err := ef.DynValue(elf.DT_BIND_NOW); err == nil && len(vals) > 0 {
			hasBindNow = true
		}
		if vals, err := ef.DynValue(elf.DT_FLAGS); err == nil {
			for _, v := range vals {
				if v&dfBindNow != 0 {
					hasBindNow = true
				}
			}
		}
		if vals, err := ef.DynValue(elf.DT_FLAGS_1); err == nil {
			for _, v := range vals {
				if v&df1Now != 0 {
					hasBindNow = true
				}
				if v&df1PIE != 0 {
					hasPIEFlag = true
				}
			}
		}
		if rpaths, err := ef.DynString(elf.DT_RPATH); err == nil {
			for _, rp := range rpaths {
				for _, entry := range strings.Split(rp, ":") {
					rep.RPath = append(rep.RPath, entry)
					if isUnsafeSearchPath(entry) {
						rep.UnsafeRPath = append(rep.UnsafeRPath, "RPATH:"+entry)
					}
				}
			}
		}
		if runpaths, err := ef.DynString(elf.DT_RUNPATH); err == nil {
			for _, rp := range runpaths {
				for _, entry := range strings.Split(rp, ":") {
					rep.RunPath = append(rep.RunPath, entry)
					if isUnsafeSearchPath(entry) {
						rep.UnsafeRPath = append(rep.UnsafeRPath, "RUNPATH:"+entry)
					}
				}
			}
		}
	}

	// RELRO classification
	switch {
	case hasRelro && hasBindNow:
		rep.RELRO = "full"
	case hasRelro:
		rep.RELRO = "partial"
	case rep.Static:
		rep.RELRO = "unknown"
	default:
		rep.RELRO = "none"
	}

	// PIE classification
	switch ef.Type {
	case elf.ET_EXEC:
		rep.PIE = StateDisabled
	case elf.ET_DYN:
		if hasPIEFlag || rep.Interpreter != "" {
			rep.PIE = StateEnabled
		} else {
			// Shared library or static-PIE without PT_INTERP
			rep.PIE = StateEnabled
		}
	}

	// Symbols: stack canary & FORTIFY_SOURCE (explicitly stay Unknown if stripped/static!)
	syms, symErr := ef.Symbols()
	dynSyms, dynErr := ef.DynamicSymbols()
	rep.Stripped = symErr != nil || len(syms) == 0
	allSyms := make([]elf.Symbol, 0, len(syms)+len(dynSyms))
	allSyms = append(allSyms, syms...)
	allSyms = append(allSyms, dynSyms...)

	if len(allSyms) > 0 {
		hasCanary := false
		hasFortify := false
		for _, s := range allSyms {
			if s.Name == "__stack_chk_fail" || s.Name == "__stack_chk_guard" || s.Name == "__intel_security_cookie" {
				hasCanary = true
			}
			if strings.HasPrefix(s.Name, "__") && strings.HasSuffix(s.Name, "_chk") {
				hasFortify = true
			}
		}
		if hasCanary {
			rep.Canary = StateEnabled
		} else if !rep.Stripped || (dynErr == nil && len(dynSyms) > 0 && !rep.Static) {
			rep.Canary = StateDisabled
		}
		if hasFortify {
			rep.Fortify = StateEnabled
		}
		// Absence of *_chk symbols does NOT prove FORTIFY_SOURCE was disabled (e.g. Go binaries or programs without fortifiable libc calls) -> keep Unknown!
	}

	// Parse ELF notes for GNU BuildID and GNU Property (CET IBT/SHSTK, AArch64 BTI/PAC)
	for _, sec := range ef.Sections {
		if sec.Type != elf.SHT_NOTE || sec.Size == 0 || sec.Size > 1<<20 {
			continue
		}
		data, err := sec.Data()
		if err != nil {
			continue
		}
		parseELFNotes(data, ef.Class, ef.ByteOrder, ef.Machine, &rep)
	}

	return rep, nil
}

func parseELFNotes(data []byte, class elf.Class, order binary.ByteOrder, machine elf.Machine, rep *Report) {
	var off uint64
	total := uint64(len(data))
	for total-off >= 12 {
		namesz := uint64(order.Uint32(data[off : off+4]))
		descsz := uint64(order.Uint32(data[off+4 : off+8]))
		ntype := order.Uint32(data[off+8 : off+12])
		off += 12
		rem := total - off
		nameAligned := (namesz + 3) &^ 3
		descAligned := (descsz + 3) &^ 3
		if nameAligned > rem || descAligned > rem-nameAligned {
			break
		}
		name := strings.TrimRight(string(data[off:off+namesz]), "\x00")
		desc := data[off+nameAligned : off+nameAligned+descsz]
		off += nameAligned + descAligned

		if name != "GNU" {
			continue
		}
		switch ntype {
		case ntGNUBuildID:
			if len(desc) > 0 && len(desc) <= 64 {
				rep.BuildID = hex.EncodeToString(desc)
			}
		case ntGNUPropertyType0:
			parseGNUProperties(desc, class, order, machine, rep)
		}
	}
}

func parseGNUProperties(desc []byte, class elf.Class, order binary.ByteOrder, machine elf.Machine, rep *Report) {
	propAlign := uint64(8)
	if class == elf.ELFCLASS32 {
		propAlign = 4
	}
	var off uint64
	total := uint64(len(desc))
	for total-off >= 8 {
		ptype := order.Uint32(desc[off : off+4])
		datasz := uint64(order.Uint32(desc[off+4 : off+8]))
		off += 8
		rem := total - off
		if datasz > rem {
			break
		}
		if datasz >= 4 {
			val := order.Uint32(desc[off : off+4])
			switch ptype {
			case gnuPropertyX86Feature1And:
				if machine == elf.EM_X86_64 || machine == elf.EM_386 {
					rep.IBT = boolState(val&x86Feature1IBT != 0)
					rep.SHSTK = boolState(val&x86Feature1SHSTK != 0)
				}
			case gnuPropertyAArch64Feature1:
				if machine == elf.EM_AARCH64 {
					rep.BTI = boolState(val&aarch64Feature1BTI != 0)
					rep.PAC = boolState(val&aarch64Feature1PAC != 0)
				}
			}
		}
		step := (datasz + propAlign - 1) &^ (propAlign - 1)
		if step > rem {
			break
		}
		off += step
	}
}

func isUnsafeSearchPath(entry string) bool {
	e := strings.TrimSpace(entry)
	if e == "" || e == "." || strings.HasPrefix(e, "./") || slices.Contains(strings.Split(e, "/"), "..") {
		return true
	}
	isOrigin := e == "$ORIGIN" || strings.HasPrefix(e, "$ORIGIN/") ||
		e == "${ORIGIN}" || strings.HasPrefix(e, "${ORIGIN}/")
	if !strings.HasPrefix(e, "/") && !isOrigin {
		return true
	}
	for _, tmp := range []string{"/tmp", "/var/tmp", "/dev/shm", "/home"} {
		if e == tmp || strings.HasPrefix(e, tmp+"/") {
			return true
		}
	}
	return false
}

func boolState(v bool) FeatureState {
	if v {
		return StateEnabled
	}
	return StateDisabled
}
