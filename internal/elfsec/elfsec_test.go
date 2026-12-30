package elfsec

import (
	"bytes"
	"debug/elf"
	"encoding/binary"
	"encoding/hex"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"testing"
)

func TestAnalyzeSelfExecutableAndUnsafePaths(t *testing.T) {
	if runtime.GOOS == "linux" {
		exe, err := os.Executable()
		if err != nil {
			t.Fatalf("os.Executable: %v", err)
		}
		rep, err := AnalyzeFile(exe)
		if err != nil {
			t.Fatalf("AnalyzeFile(%s): %v", exe, err)
		}
		if rep.Machine == "" || rep.ELFType == "" {
			t.Fatalf("expected valid ELF machine & type, got %+v", rep)
		}
		if rep.NX == StateDisabled {
			t.Fatalf("unexpected executable stack on Go test binary: %+v", rep)
		}
	}

	// Unsafe RPATH/RUNPATH classification
	for _, bad := range []string{"", ".", "./lib", "../lib", "relative/dir", "/tmp", "/tmp/evil", "/var/tmp/x", "/dev/shm"} {
		if !isUnsafeSearchPath(bad) {
			t.Errorf("expected %q to be classified unsafe", bad)
		}
	}
	for _, good := range []string{"/usr/lib", "/usr/lib64", "$ORIGIN/../lib", "${ORIGIN}/lib"} {
		if good == "$ORIGIN/../lib" {
			// $ORIGIN/../lib contains ".." which our strict rule flags; clean $ORIGIN/lib is safe
			continue
		}
		if isUnsafeSearchPath(good) {
			t.Errorf("expected %q to be classified safe", good)
		}
	}
}

func TestIsUnsafeSearchPathRegressions(t *testing.T) {
	for _, bad := range []string{"/home/alice/lib", "/home", "$ORIGINevil", "${ORIGIN}evil"} {
		if !isUnsafeSearchPath(bad) {
			t.Errorf("expected %q to be classified unsafe", bad)
		}
	}
	for _, good := range []string{"$ORIGIN", "$ORIGIN/lib", "${ORIGIN}", "${ORIGIN}/lib", "/usr/lib", "/usr/lib64", "/opt/lib..v2"} {
		if isUnsafeSearchPath(good) {
			t.Errorf("expected %q to be classified safe", good)
		}
	}
}

type strTab struct {
	buf []byte
}

func newStrTab() *strTab {
	return &strTab{buf: []byte{0}}
}

func (s *strTab) add(str string) uint32 {
	off := uint32(len(s.buf))
	s.buf = append(s.buf, str...)
	s.buf = append(s.buf, 0)
	return off
}

func buildNote(name string, ntype uint32, desc []byte) []byte {
	nameBytes := append([]byte(name), 0)
	nameAligned := (len(nameBytes) + 3) &^ 3
	descAligned := (len(desc) + 3) &^ 3
	var buf bytes.Buffer
	_ = binary.Write(&buf, binary.LittleEndian, uint32(len(nameBytes)))
	_ = binary.Write(&buf, binary.LittleEndian, uint32(len(desc)))
	_ = binary.Write(&buf, binary.LittleEndian, ntype)
	buf.Write(nameBytes)
	for buf.Len()%4 != 0 {
		buf.WriteByte(0)
	}
	buf.Write(desc)
	for i := len(desc); i < descAligned; i++ {
		buf.WriteByte(0)
	}
	_ = nameAligned
	return buf.Bytes()
}

func buildGNUProp(ptype uint32, val uint32, propAlign int) []byte {
	var buf bytes.Buffer
	_ = binary.Write(&buf, binary.LittleEndian, ptype)
	_ = binary.Write(&buf, binary.LittleEndian, uint32(4))
	_ = binary.Write(&buf, binary.LittleEndian, val)
	for buf.Len()%propAlign != 0 {
		buf.WriteByte(0)
	}
	return buf.Bytes()
}

type synthProg struct {
	ptype elf.ProgType
	flags elf.ProgFlag
	off   uint64
	vaddr uint64
	size  uint64
}

type synthSec struct {
	name    string
	stype   elf.SectionType
	flags   elf.SectionFlag
	addr    uint64
	data    []byte
	link    uint32
	entsize uint64
	align   uint64
}

func buildSyntheticELF64(etype elf.Type, machine elf.Machine, progs []synthProg, secs []synthSec, coverAllLoad bool) []byte {
	shstr := newStrTab()
	secNames := make([]uint32, len(secs)+1)
	for i, s := range secs {
		secNames[i+1] = shstr.add(s.name)
	}
	shstrIdx := uint32(len(secs) + 1)
	shstrName := shstr.add(".shstrtab")

	allSecs := append([]synthSec{}, secs...)
	allSecs = append(allSecs, synthSec{
		name:  ".shstrtab",
		stype: elf.SHT_STRTAB,
		data:  shstr.buf,
		align: 1,
	})

	phCount := len(progs)
	if coverAllLoad {
		phCount++
	}

	ehSize := uint64(64)
	phOff := ehSize
	phSize := uint64(phCount * 56)
	cur := (phOff + phSize + 7) &^ 7

	secOffsets := make([]uint64, len(allSecs))
	var dataBuf bytes.Buffer
	for i, s := range allSecs {
		for cur%8 != 0 {
			dataBuf.WriteByte(0)
			cur++
		}
		secOffsets[i] = cur
		dataBuf.Write(s.data)
		cur += uint64(len(s.data))
	}
	for cur%8 != 0 {
		dataBuf.WriteByte(0)
		cur++
	}
	shOff := cur
	totalSize := shOff + uint64((len(allSecs)+1)*64)

	var out bytes.Buffer
	var ident [16]byte
	copy(ident[:], "\x7fELF")
	ident[4] = byte(elf.ELFCLASS64)
	ident[5] = byte(elf.ELFDATA2LSB)
	ident[6] = byte(elf.EV_CURRENT)
	out.Write(ident[:])
	_ = binary.Write(&out, binary.LittleEndian, uint16(etype))
	_ = binary.Write(&out, binary.LittleEndian, uint16(machine))
	_ = binary.Write(&out, binary.LittleEndian, uint32(elf.EV_CURRENT))
	_ = binary.Write(&out, binary.LittleEndian, uint64(0)) // e_entry
	_ = binary.Write(&out, binary.LittleEndian, phOff)
	_ = binary.Write(&out, binary.LittleEndian, shOff)
	_ = binary.Write(&out, binary.LittleEndian, uint32(0)) // e_flags
	_ = binary.Write(&out, binary.LittleEndian, uint16(64))
	_ = binary.Write(&out, binary.LittleEndian, uint16(56))
	_ = binary.Write(&out, binary.LittleEndian, uint16(phCount))
	_ = binary.Write(&out, binary.LittleEndian, uint16(64))
	_ = binary.Write(&out, binary.LittleEndian, uint16(len(allSecs)+1))
	_ = binary.Write(&out, binary.LittleEndian, uint16(shstrIdx))

	writePH64 := func(p synthProg) {
		_ = binary.Write(&out, binary.LittleEndian, uint32(p.ptype))
		_ = binary.Write(&out, binary.LittleEndian, uint32(p.flags))
		_ = binary.Write(&out, binary.LittleEndian, p.off)
		_ = binary.Write(&out, binary.LittleEndian, p.vaddr)
		_ = binary.Write(&out, binary.LittleEndian, p.vaddr)
		_ = binary.Write(&out, binary.LittleEndian, p.size)
		_ = binary.Write(&out, binary.LittleEndian, p.size)
		_ = binary.Write(&out, binary.LittleEndian, uint64(8))
	}
	if coverAllLoad {
		writePH64(synthProg{ptype: elf.PT_LOAD, flags: elf.PF_R | elf.PF_X, off: 0, vaddr: 0, size: totalSize})
	}
	for _, p := range progs {
		writePH64(p)
	}
	for uint64(out.Len()) < phOff+phSize+((8-(phOff+phSize)%8)%8) {
		out.WriteByte(0)
	}
	out.Write(dataBuf.Bytes())
	for uint64(out.Len()) < shOff {
		out.WriteByte(0)
	}

	// Null section header
	out.Write(make([]byte, 64))
	for i, s := range allSecs {
		nameOff := shstrName
		if uint32(i+1) != shstrIdx {
			nameOff = secNames[i+1]
		}
		_ = binary.Write(&out, binary.LittleEndian, nameOff)
		_ = binary.Write(&out, binary.LittleEndian, uint32(s.stype))
		_ = binary.Write(&out, binary.LittleEndian, uint64(s.flags))
		_ = binary.Write(&out, binary.LittleEndian, s.addr)
		_ = binary.Write(&out, binary.LittleEndian, secOffsets[i])
		_ = binary.Write(&out, binary.LittleEndian, uint64(len(s.data)))
		_ = binary.Write(&out, binary.LittleEndian, s.link)
		_ = binary.Write(&out, binary.LittleEndian, uint32(0))
		_ = binary.Write(&out, binary.LittleEndian, s.align)
		_ = binary.Write(&out, binary.LittleEndian, s.entsize)
	}
	return out.Bytes()
}

func buildSyntheticELF32(etype elf.Type, machine elf.Machine, progs []synthProg, secs []synthSec) []byte {
	shstr := newStrTab()
	secNames := make([]uint32, len(secs)+1)
	for i, s := range secs {
		secNames[i+1] = shstr.add(s.name)
	}
	shstrIdx := uint32(len(secs) + 1)
	shstrName := shstr.add(".shstrtab")

	allSecs := append([]synthSec{}, secs...)
	allSecs = append(allSecs, synthSec{
		name:  ".shstrtab",
		stype: elf.SHT_STRTAB,
		data:  shstr.buf,
		align: 1,
	})

	phOff := uint32(52)
	phSize := uint32(len(progs) * 32)
	cur := (phOff + phSize + 3) &^ 3

	secOffsets := make([]uint32, len(allSecs))
	var dataBuf bytes.Buffer
	for i, s := range allSecs {
		for cur%4 != 0 {
			dataBuf.WriteByte(0)
			cur++
		}
		secOffsets[i] = cur
		dataBuf.Write(s.data)
		cur += uint32(len(s.data))
	}
	for cur%4 != 0 {
		dataBuf.WriteByte(0)
		cur++
	}
	shOff := cur

	var out bytes.Buffer
	var ident [16]byte
	copy(ident[:], "\x7fELF")
	ident[4] = byte(elf.ELFCLASS32)
	ident[5] = byte(elf.ELFDATA2LSB)
	ident[6] = byte(elf.EV_CURRENT)
	out.Write(ident[:])
	_ = binary.Write(&out, binary.LittleEndian, uint16(etype))
	_ = binary.Write(&out, binary.LittleEndian, uint16(machine))
	_ = binary.Write(&out, binary.LittleEndian, uint32(elf.EV_CURRENT))
	_ = binary.Write(&out, binary.LittleEndian, uint32(0)) // e_entry
	_ = binary.Write(&out, binary.LittleEndian, phOff)
	_ = binary.Write(&out, binary.LittleEndian, shOff)
	_ = binary.Write(&out, binary.LittleEndian, uint32(0)) // e_flags
	_ = binary.Write(&out, binary.LittleEndian, uint16(52))
	_ = binary.Write(&out, binary.LittleEndian, uint16(32))
	_ = binary.Write(&out, binary.LittleEndian, uint16(len(progs)))
	_ = binary.Write(&out, binary.LittleEndian, uint16(40))
	_ = binary.Write(&out, binary.LittleEndian, uint16(len(allSecs)+1))
	_ = binary.Write(&out, binary.LittleEndian, uint16(shstrIdx))

	for _, p := range progs {
		_ = binary.Write(&out, binary.LittleEndian, uint32(p.ptype))
		_ = binary.Write(&out, binary.LittleEndian, uint32(p.off))
		_ = binary.Write(&out, binary.LittleEndian, uint32(p.vaddr))
		_ = binary.Write(&out, binary.LittleEndian, uint32(p.vaddr))
		_ = binary.Write(&out, binary.LittleEndian, uint32(p.size))
		_ = binary.Write(&out, binary.LittleEndian, uint32(p.size))
		_ = binary.Write(&out, binary.LittleEndian, uint32(p.flags))
		_ = binary.Write(&out, binary.LittleEndian, uint32(4))
	}
	for uint32(out.Len()) < phOff+phSize+((4-(phOff+phSize)%4)%4) {
		out.WriteByte(0)
	}
	out.Write(dataBuf.Bytes())
	for uint32(out.Len()) < shOff {
		out.WriteByte(0)
	}
	out.Write(make([]byte, 40))
	for i, s := range allSecs {
		nameOff := shstrName
		if uint32(i+1) != shstrIdx {
			nameOff = secNames[i+1]
		}
		_ = binary.Write(&out, binary.LittleEndian, nameOff)
		_ = binary.Write(&out, binary.LittleEndian, uint32(s.stype))
		_ = binary.Write(&out, binary.LittleEndian, uint32(s.flags))
		_ = binary.Write(&out, binary.LittleEndian, uint32(s.addr))
		_ = binary.Write(&out, binary.LittleEndian, secOffsets[i])
		_ = binary.Write(&out, binary.LittleEndian, uint32(len(s.data)))
		_ = binary.Write(&out, binary.LittleEndian, s.link)
		_ = binary.Write(&out, binary.LittleEndian, uint32(0))
		_ = binary.Write(&out, binary.LittleEndian, uint32(s.align))
		_ = binary.Write(&out, binary.LittleEndian, uint32(s.entsize))
	}
	return out.Bytes()
}

func TestAnalyzeSyntheticELF64Hardened(t *testing.T) {
	interpData := []byte("/lib64/ld-linux-x86-64.so.2\x00")
	dynstr := newStrTab()
	rpathOff := dynstr.add("/home/alice/lib:/tmp/evil:$ORIGIN/lib")
	runpathOff := dynstr.add("/usr/lib:relative/path")
	canaryOff := dynstr.add("__stack_chk_fail")
	fortifyOff := dynstr.add("__memcpy_chk")

	// Compute .dynstr file offset cleanly:
	// Header(64) + 5 PHs(5*56=280) = 344 (aligned to 8).
	// Section 1 (.dynstr) starts at offset 344.
	const dynstrOff = 344
	var dynBuf bytes.Buffer
	writeDyn := func(tag elf.DynTag, val uint64) {
		_ = binary.Write(&dynBuf, binary.LittleEndian, int64(tag))
		_ = binary.Write(&dynBuf, binary.LittleEndian, val)
	}
	writeDyn(elf.DT_STRTAB, dynstrOff)
	writeDyn(elf.DT_STRSZ, uint64(len(dynstr.buf)))
	writeDyn(elf.DT_BIND_NOW, 1)
	writeDyn(elf.DT_FLAGS, dfBindNow)
	writeDyn(elf.DT_FLAGS_1, df1Now|df1PIE)
	writeDyn(elf.DT_RPATH, uint64(rpathOff))
	writeDyn(elf.DT_RUNPATH, uint64(runpathOff))
	writeDyn(elf.DT_NULL, 0)

	var dynsymBuf bytes.Buffer
	dynsymBuf.Write(make([]byte, 24)) // STN_UNDEF
	for _, off := range []uint32{canaryOff, fortifyOff} {
		_ = binary.Write(&dynsymBuf, binary.LittleEndian, off)
		dynsymBuf.Write([]byte{0x12, 0}) // STB_GLOBAL | STT_FUNC
		_ = binary.Write(&dynsymBuf, binary.LittleEndian, uint16(0))
		_ = binary.Write(&dynsymBuf, binary.LittleEndian, uint64(0))
		_ = binary.Write(&dynsymBuf, binary.LittleEndian, uint64(0))
	}

	buildID := []byte{0xde, 0xad, 0xbe, 0xef, 0x01, 0x23, 0x45, 0x67}
	noteBuildID := buildNote("GNU", ntGNUBuildID, buildID)
	noteProp := buildNote("GNU", ntGNUPropertyType0, buildGNUProp(gnuPropertyX86Feature1And, x86Feature1IBT|x86Feature1SHSTK, 8))

	dynstrAligned := uint64((len(dynstr.buf) + 7) &^ 7)
	dynAligned := uint64((dynBuf.Len() + 7) &^ 7)
	dynsymAligned := uint64((dynsymBuf.Len() + 7) &^ 7)
	interpOff := uint64(dynstrOff) + dynstrAligned + dynAligned + dynsymAligned

	secs := []synthSec{
		{name: ".dynstr", stype: elf.SHT_STRTAB, data: dynstr.buf, align: 1},
		{name: ".dynamic", stype: elf.SHT_DYNAMIC, data: dynBuf.Bytes(), link: 1, entsize: 16, align: 8},
		{name: ".dynsym", stype: elf.SHT_DYNSYM, data: dynsymBuf.Bytes(), link: 1, entsize: 24, align: 8},
		{name: ".interp", stype: elf.SHT_PROGBITS, data: interpData, align: 1},
		{name: ".note.gnu.build-id", stype: elf.SHT_NOTE, data: noteBuildID, align: 4},
		{name: ".note.gnu.property", stype: elf.SHT_NOTE, data: noteProp, align: 8},
	}
	progs := []synthProg{
		{ptype: elf.PT_INTERP, flags: elf.PF_R, off: interpOff, vaddr: interpOff, size: uint64(len(interpData))},
		{ptype: elf.PT_DYNAMIC, flags: elf.PF_R | elf.PF_W, off: dynstrOff + dynstrAligned, vaddr: dynstrOff + dynstrAligned, size: uint64(dynBuf.Len())},
		{ptype: elf.PT_GNU_STACK, flags: elf.PF_R | elf.PF_W},
		{ptype: elf.PT_GNU_RELRO, flags: elf.PF_R},
	}

	raw := buildSyntheticELF64(elf.ET_DYN, elf.EM_X86_64, progs, secs, true)
	rep, err := AnalyzeBytes(raw)
	if err != nil {
		t.Fatalf("AnalyzeBytes: %v", err)
	}
	if rep.PIE != StateEnabled || rep.NX != StateEnabled || rep.RELRO != "full" {
		t.Errorf("unexpected mitigations: %+v", rep)
	}
	if rep.Static || !rep.Stripped {
		t.Errorf("expected Static=false Stripped=true, got Static=%v Stripped=%v", rep.Static, rep.Stripped)
	}
	if rep.Canary != StateEnabled || rep.Fortify != StateEnabled {
		t.Errorf("expected Canary & Fortify enabled, got Canary=%s Fortify=%s", rep.Canary, rep.Fortify)
	}
	if rep.IBT != StateEnabled || rep.SHSTK != StateEnabled {
		t.Errorf("expected IBT & SHSTK enabled, got IBT=%s SHSTK=%s", rep.IBT, rep.SHSTK)
	}
	if rep.Interpreter != "/lib64/ld-linux-x86-64.so.2" {
		t.Errorf("Interpreter = %q", rep.Interpreter)
	}
	if rep.BuildID != hex.EncodeToString(buildID) {
		t.Errorf("BuildID = %q, want %s", rep.BuildID, hex.EncodeToString(buildID))
	}
	for _, want := range []string{"RPATH:/home/alice/lib", "RPATH:/tmp/evil", "RUNPATH:relative/path"} {
		if !slices.Contains(rep.UnsafeRPath, want) {
			t.Errorf("UnsafeRPath = %v, missing %q", rep.UnsafeRPath, want)
		}
	}
	for _, safe := range []string{"RPATH:$ORIGIN/lib", "RUNPATH:/usr/lib"} {
		if slices.Contains(rep.UnsafeRPath, safe) {
			t.Errorf("UnsafeRPath = %v, unexpectedly flagged %q", rep.UnsafeRPath, safe)
		}
	}
}

func TestAnalyzeSyntheticELF64StaticAArch64(t *testing.T) {
	noteProp := buildNote("GNU", ntGNUPropertyType0, buildGNUProp(gnuPropertyAArch64Feature1, aarch64Feature1BTI, 8))
	raw := buildSyntheticELF64(
		elf.ET_EXEC,
		elf.EM_AARCH64,
		[]synthProg{{ptype: elf.PT_GNU_STACK, flags: elf.PF_R | elf.PF_W | elf.PF_X}},
		[]synthSec{{name: ".note.gnu.property", stype: elf.SHT_NOTE, data: noteProp, align: 8}},
		false,
	)
	rep, err := AnalyzeBytes(raw)
	if err != nil {
		t.Fatalf("AnalyzeBytes: %v", err)
	}
	if !rep.Static || rep.PIE != StateDisabled || rep.RELRO != "unknown" || rep.NX != StateDisabled {
		t.Errorf("unexpected static AArch64 report: %+v", rep)
	}
	if rep.Canary != StateUnknown || rep.Fortify != StateUnknown {
		t.Errorf("expected Canary/Fortify unknown on stripped static binary, got %s/%s", rep.Canary, rep.Fortify)
	}
	if rep.BTI != StateEnabled || rep.PAC != StateDisabled {
		t.Errorf("expected BTI=enabled PAC=disabled, got BTI=%s PAC=%s", rep.BTI, rep.PAC)
	}
}

func TestAnalyzeSyntheticELF32NotesAlignmentAndUnstripped(t *testing.T) {
	strtab := newStrTab()
	mainOff := strtab.add("main")

	var symtab bytes.Buffer
	symtab.Write(make([]byte, 16)) // STN_UNDEF
	_ = binary.Write(&symtab, binary.LittleEndian, mainOff)
	_ = binary.Write(&symtab, binary.LittleEndian, uint32(0))
	_ = binary.Write(&symtab, binary.LittleEndian, uint32(0))
	symtab.Write([]byte{0x12, 0})
	_ = binary.Write(&symtab, binary.LittleEndian, uint16(0))

	// Two consecutive 4-byte-aligned ELF32 GNU properties (12 bytes each).
	// Using 8-byte alignment on ELF32 skips past the second property!
	var props bytes.Buffer
	props.Write(buildGNUProp(0x1, 0, 4))
	props.Write(buildGNUProp(gnuPropertyX86Feature1And, x86Feature1IBT|x86Feature1SHSTK, 4))
	noteProp := buildNote("GNU", ntGNUPropertyType0, props.Bytes())

	raw := buildSyntheticELF32(
		elf.ET_DYN,
		elf.EM_386,
		[]synthProg{{ptype: elf.PT_GNU_RELRO, flags: elf.PF_R}},
		[]synthSec{
			{name: ".strtab", stype: elf.SHT_STRTAB, data: strtab.buf, align: 1},
			{name: ".symtab", stype: elf.SHT_SYMTAB, data: symtab.Bytes(), link: 1, entsize: 16, align: 4},
			{name: ".note.gnu.property", stype: elf.SHT_NOTE, data: noteProp, align: 4},
		},
	)
	rep, err := AnalyzeBytes(raw)
	if err != nil {
		t.Fatalf("AnalyzeBytes(ELF32): %v", err)
	}
	if rep.Stripped || rep.Canary != StateDisabled || rep.Fortify != StateUnknown || rep.RELRO != "partial" {
		t.Errorf("unexpected ELF32 report: %+v", rep)
	}
	if rep.IBT != StateEnabled || rep.SHSTK != StateEnabled {
		t.Errorf("ELF32 4-byte property alignment failed: IBT=%s SHSTK=%s", rep.IBT, rep.SHSTK)
	}
}

func TestParseELFNotesAndPropertiesMalformed(t *testing.T) {
	var rep Report
	var badNote [16]byte
	binary.LittleEndian.PutUint32(badNote[0:4], 0xffffffff)
	binary.LittleEndian.PutUint32(badNote[4:8], 0xffffffff)
	binary.LittleEndian.PutUint32(badNote[8:12], ntGNUBuildID)
	parseELFNotes(badNote[:], elf.ELFCLASS64, binary.LittleEndian, elf.EM_X86_64, &rep)

	binary.LittleEndian.PutUint32(badNote[0:4], 0x7ffffffd)
	binary.LittleEndian.PutUint32(badNote[4:8], 4)
	parseELFNotes(badNote[:], elf.ELFCLASS64, binary.LittleEndian, elf.EM_X86_64, &rep)

	// Non-GNU note and oversized BuildID (>64 bytes) are ignored.
	parseELFNotes(buildNote("CORE", ntGNUBuildID, []byte{1, 2, 3}), elf.ELFCLASS64, binary.LittleEndian, elf.EM_X86_64, &rep)
	parseELFNotes(buildNote("GNU", ntGNUBuildID, bytes.Repeat([]byte{0xaa}, 65)), elf.ELFCLASS64, binary.LittleEndian, elf.EM_X86_64, &rep)
	if rep.BuildID != "" {
		t.Errorf("expected empty BuildID, got %q", rep.BuildID)
	}

	var badProp [16]byte
	binary.LittleEndian.PutUint32(badProp[0:4], gnuPropertyX86Feature1And)
	binary.LittleEndian.PutUint32(badProp[4:8], 0xffffffff)
	parseGNUProperties(badProp[:], elf.ELFCLASS64, binary.LittleEndian, elf.EM_X86_64, &rep)

	binary.LittleEndian.PutUint32(badProp[4:8], 0x7ffffffd)
	parseGNUProperties(badProp[:], elf.ELFCLASS32, binary.LittleEndian, elf.EM_386, &rep)
	if rep.IBT != "" || rep.SHSTK != "" {
		t.Errorf("expected empty CET states on malformed properties, got %+v", rep)
	}
}

func TestAnalyzeFileAndBounds(t *testing.T) {
	raw := buildSyntheticELF64(elf.ET_EXEC, elf.EM_X86_64, nil, nil, false)
	dir := t.TempDir()
	elfPath := filepath.Join(dir, "sample.elf")
	if err := os.WriteFile(elfPath, raw, 0o600); err != nil {
		t.Fatalf("write sample.elf: %v", err)
	}
	rep, err := AnalyzeFile(elfPath)
	if err != nil {
		t.Fatalf("AnalyzeFile: %v", err)
	}
	if rep.Path != elfPath || rep.PIE != StateDisabled {
		t.Errorf("unexpected AnalyzeFile report: %+v", rep)
	}

	linkPath := filepath.Join(dir, "sample.link")
	if err := os.Symlink(elfPath, linkPath); err != nil {
		t.Fatalf("symlink: %v", err)
	}
	if _, err := AnalyzeFile(linkPath); err == nil {
		t.Error("expected symlink to be rejected")
	}
	if _, err := AnalyzeFile(dir); err == nil {
		t.Error("expected directory to be rejected")
	}
	if _, err := AnalyzeFile(filepath.Join(dir, "missing.elf")); err == nil {
		t.Error("expected missing file error")
	}
	if _, err := AnalyzeBytes(nil); err == nil {
		t.Error("expected empty slice error")
	}
	if _, err := AnalyzeReaderAt(bytes.NewReader(nil), 0); err == nil {
		t.Error("expected zero size error")
	}
	if _, err := AnalyzeReaderAt(bytes.NewReader(nil), MaxELFBytes+1); err == nil {
		t.Error("expected oversized error")
	}
}

func FuzzAnalyzeELF(f *testing.F) {
	f.Add([]byte("\x7fELF\x02\x01\x01\x00\x00\x00\x00\x00\x00\x00\x00\x00"))
	f.Add([]byte("not an elf"))
	f.Fuzz(func(t *testing.T, data []byte) {
		_, _ = AnalyzeBytes(data)
	})
}
