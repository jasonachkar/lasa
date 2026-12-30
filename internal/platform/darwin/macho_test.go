package darwin

import (
	"bytes"
	"debug/macho"
	"encoding/binary"
	"os"
	"runtime"
	"testing"
)

func buildCodeSigSuperBlob(signingID, teamID string, flags uint32, entitlementsXML string) []byte {
	// Build CodeDirectory blob (version 0x20400, header 52 bytes + strings)
	var cd bytes.Buffer
	identOff := uint32(52)
	teamOff := uint32(0)
	var stringsBuf bytes.Buffer
	stringsBuf.WriteString(signingID)
	stringsBuf.WriteByte(0)
	if teamID != "" {
		teamOff = identOff + uint32(stringsBuf.Len())
		stringsBuf.WriteString(teamID)
		stringsBuf.WriteByte(0)
	}
	cdLen := uint32(52 + stringsBuf.Len())
	_ = binary.Write(&cd, binary.BigEndian, CSMagicCodeDirectory)
	_ = binary.Write(&cd, binary.BigEndian, cdLen)
	_ = binary.Write(&cd, binary.BigEndian, uint32(0x20400)) // version
	_ = binary.Write(&cd, binary.BigEndian, flags)
	_ = binary.Write(&cd, binary.BigEndian, uint32(0)) // hashOffset
	_ = binary.Write(&cd, binary.BigEndian, identOff)
	_ = binary.Write(&cd, binary.BigEndian, uint32(0)) // nSpecialSlots
	_ = binary.Write(&cd, binary.BigEndian, uint32(0)) // nCodeSlots
	_ = binary.Write(&cd, binary.BigEndian, uint32(0)) // codeLimit
	cd.Write([]byte{32, 2, 0, 12})                     // hashSize, hashType, platform, pageSize
	_ = binary.Write(&cd, binary.BigEndian, uint32(0)) // spare2
	_ = binary.Write(&cd, binary.BigEndian, uint32(0)) // scatterOffset
	_ = binary.Write(&cd, binary.BigEndian, teamOff)
	cd.Write(stringsBuf.Bytes())

	blobs := []struct {
		slot uint32
		data []byte
	}{
		{slot: 0, data: cd.Bytes()},
	}

	if entitlementsXML != "" {
		var ent bytes.Buffer
		entLen := uint32(8 + len(entitlementsXML))
		_ = binary.Write(&ent, binary.BigEndian, CSMagicEmbeddedEntitlements)
		_ = binary.Write(&ent, binary.BigEndian, entLen)
		ent.WriteString(entitlementsXML)
		blobs = append(blobs, struct {
			slot uint32
			data []byte
		}{slot: 5, data: ent.Bytes()})
	}

	headerLen := uint32(12 + len(blobs)*8)
	totalLen := headerLen
	for _, b := range blobs {
		totalLen += uint32(len(b.data))
	}

	var sb bytes.Buffer
	_ = binary.Write(&sb, binary.BigEndian, CSMagicEmbeddedSignature)
	_ = binary.Write(&sb, binary.BigEndian, totalLen)
	_ = binary.Write(&sb, binary.BigEndian, uint32(len(blobs)))
	curOff := headerLen
	for _, b := range blobs {
		_ = binary.Write(&sb, binary.BigEndian, b.slot)
		_ = binary.Write(&sb, binary.BigEndian, curOff)
		curOff += uint32(len(b.data))
	}
	for _, b := range blobs {
		sb.Write(b.data)
	}
	return sb.Bytes()
}

func pad8(n int) int {
	if rem := n % 8; rem != 0 {
		return n + (8 - rem)
	}
	return n
}

func makeDylibCmd(cmd uint32, name string) []byte {
	total := pad8(24 + len(name) + 1)
	buf := make([]byte, total)
	binary.LittleEndian.PutUint32(buf[0:4], cmd)
	binary.LittleEndian.PutUint32(buf[4:8], uint32(total))
	binary.LittleEndian.PutUint32(buf[8:12], 24) // name offset
	copy(buf[24:], name)
	return buf
}

func makeRpathCmd(path string) []byte {
	total := pad8(12 + len(path) + 1)
	buf := make([]byte, total)
	binary.LittleEndian.PutUint32(buf[0:4], LoadCmdRpath)
	binary.LittleEndian.PutUint32(buf[4:8], uint32(total))
	binary.LittleEndian.PutUint32(buf[8:12], 12)
	copy(buf[12:], path)
	return buf
}

func buildSyntheticMachO64(cpu macho.Cpu, flags uint32, rpaths, dylibs, weakDylibs []string, codeSig []byte) []byte {
	var cmds [][]byte
	for _, rp := range rpaths {
		cmds = append(cmds, makeRpathCmd(rp))
	}
	for _, d := range dylibs {
		cmds = append(cmds, makeDylibCmd(LoadCmdLoadDylib, d))
	}
	for _, wd := range weakDylibs {
		cmds = append(cmds, makeDylibCmd(LoadCmdLoadWeakDylib, wd))
	}

	var sigCmdIdx = -1
	if len(codeSig) > 0 {
		sigCmdIdx = len(cmds)
		cmds = append(cmds, make([]byte, 16))
	}

	sizeofCmds := 0
	for _, c := range cmds {
		sizeofCmds += len(c)
	}
	dataOff := uint32(32 + sizeofCmds)
	if sigCmdIdx >= 0 {
		c := cmds[sigCmdIdx]
		binary.LittleEndian.PutUint32(c[0:4], LoadCmdCodeSignature)
		binary.LittleEndian.PutUint32(c[4:8], 16)
		binary.LittleEndian.PutUint32(c[8:12], dataOff)
		binary.LittleEndian.PutUint32(c[12:16], uint32(len(codeSig)))
	}

	var buf bytes.Buffer
	_ = binary.Write(&buf, binary.LittleEndian, macho.Magic64)
	_ = binary.Write(&buf, binary.LittleEndian, uint32(cpu))
	_ = binary.Write(&buf, binary.LittleEndian, uint32(0)) // subcpu
	_ = binary.Write(&buf, binary.LittleEndian, uint32(macho.TypeExec))
	_ = binary.Write(&buf, binary.LittleEndian, uint32(len(cmds)))
	_ = binary.Write(&buf, binary.LittleEndian, uint32(sizeofCmds))
	_ = binary.Write(&buf, binary.LittleEndian, flags)
	_ = binary.Write(&buf, binary.LittleEndian, uint32(0)) // reserved
	for _, c := range cmds {
		buf.Write(c)
	}
	buf.Write(codeSig)
	return buf.Bytes()
}

func buildSyntheticFatMachO(slices ...struct {
	cpu  macho.Cpu
	data []byte
}) []byte {
	headerSize := 8 + len(slices)*20
	// Align slices to 16 bytes
	offset := pad8(headerSize)
	if offset%16 != 0 {
		offset += 8
	}
	var buf bytes.Buffer
	_ = binary.Write(&buf, binary.BigEndian, macho.MagicFat)
	_ = binary.Write(&buf, binary.BigEndian, uint32(len(slices)))

	cur := offset
	offsets := make([]int, len(slices))
	for i, s := range slices {
		offsets[i] = cur
		_ = binary.Write(&buf, binary.BigEndian, uint32(s.cpu))
		_ = binary.Write(&buf, binary.BigEndian, uint32(0))
		_ = binary.Write(&buf, binary.BigEndian, uint32(cur))
		_ = binary.Write(&buf, binary.BigEndian, uint32(len(s.data)))
		_ = binary.Write(&buf, binary.BigEndian, uint32(4)) // align 2^4 = 16
		cur += pad8(len(s.data))
		if cur%16 != 0 {
			cur += 8
		}
	}
	for i, s := range slices {
		for buf.Len() < offsets[i] {
			buf.WriteByte(0)
		}
		buf.Write(s.data)
	}
	return buf.Bytes()
}

func TestInspectMachOSingleAndEntitlements(t *testing.T) {
	entXML := `<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0">
<dict>
	<key>com.apple.security.app-sandbox</key><true/>
	<key>com.apple.security.cs.allow-jit</key><true/>
	<key>com.apple.security.cs.allow-unsigned-executable-memory</key><true/>
	<key>com.apple.security.cs.disable-library-validation</key><true/>
	<key>com.apple.security.cs.allow-dyld-environment-variables</key><true/>
	<key>com.apple.security.get-task-allow</key><true/>
</dict>
</plist>`

	sig := buildCodeSigSuperBlob(
		"com.example.tool",
		"ABCDE12345",
		CSFlagRuntime|CSFlagHard|CSFlagKill,
		entXML,
	)
	raw := buildSyntheticMachO64(
		macho.CpuArm64,
		MHFlagPIE|MHFlagNoHeapExecution,
		[]string{"@executable_path/../Frameworks", "/tmp/evil"},
		[]string{"/usr/lib/libSystem.B.dylib", "@rpath/libfoo.dylib", "relative.dylib"},
		[]string{"/Users/alice/weak.dylib"},
		sig,
	)

	info, err := InspectMachO(bytes.NewReader(raw), int64(len(raw)))
	if err != nil {
		t.Fatalf("InspectMachO failed: %v", err)
	}
	if info.IsFat || len(info.Slices) != 1 {
		t.Fatalf("unexpected fat/slices: isFat=%v len=%d", info.IsFat, len(info.Slices))
	}
	if info.Slices[0].CPU != "arm64" {
		t.Errorf("CPU=%q want arm64", info.Slices[0].CPU)
	}
	if !info.PIE || info.AllowStackExecution || !info.NoHeapExecution {
		t.Errorf("unexpected flags: PIE=%v stack=%v noHeap=%v", info.PIE, info.AllowStackExecution, info.NoHeapExecution)
	}
	if !info.HasCodeSignature {
		t.Fatal("expected HasCodeSignature=true")
	}
	cs := info.CodeSignature
	if cs.SigningID != "com.example.tool" || cs.TeamID != "ABCDE12345" {
		t.Errorf("unexpected sig IDs: %+v", cs)
	}
	if !cs.HardenedRuntime || !cs.Hard || !cs.Kill || cs.AdHoc || cs.LinkerSigned {
		t.Errorf("unexpected CS flags: %+v", cs)
	}
	if !info.AppSandbox || !info.AllowJIT || !info.AllowUnsignedExecutableMemory ||
		!info.DisableLibraryValidation || !info.AllowDYLDEnvVars || !info.GetTaskAllow {
		t.Errorf("expected all 6 entitlements true, got %+v", info)
	}
	if len(info.WeakDylibs) != 1 || info.WeakDylibs[0] != "/Users/alice/weak.dylib" {
		t.Errorf("WeakDylibs=%v", info.WeakDylibs)
	}
	// @rpath/libfoo.dylib (due to /tmp/evil rpath), relative.dylib, and /Users/alice/weak.dylib should all be flagged
	if len(info.InsecureDylibs) != 3 {
		t.Errorf("expected 3 insecure dylibs, got %v", info.InsecureDylibs)
	}
}

func TestInspectMachOFatUniversal(t *testing.T) {
	sigArm := buildCodeSigSuperBlob("com.example.fat", "TEAM1", CSFlagAdHoc|CSFlagLinkerSigned, "")
	sigAmd := buildCodeSigSuperBlob("com.example.fat", "TEAM1", CSFlagRuntime, "")

	armSlice := buildSyntheticMachO64(macho.CpuArm64, MHFlagPIE, nil, []string{"/usr/lib/libSystem.B.dylib"}, nil, sigArm)
	amdSlice := buildSyntheticMachO64(macho.CpuAmd64, MHFlagAllowStackExecution, nil, []string{"/usr/lib/libSystem.B.dylib"}, nil, sigAmd)

	fat := buildSyntheticFatMachO(
		struct {
			cpu  macho.Cpu
			data []byte
		}{macho.CpuArm64, armSlice},
		struct {
			cpu  macho.Cpu
			data []byte
		}{macho.CpuAmd64, amdSlice},
	)

	info, err := InspectMachO(bytes.NewReader(fat), int64(len(fat)))
	if err != nil {
		t.Fatalf("InspectMachO(fat) failed: %v", err)
	}
	if !info.IsFat || len(info.Slices) != 2 {
		t.Fatalf("expected 2 fat slices, got isFat=%v len=%d", info.IsFat, len(info.Slices))
	}
	if info.PIE {
		t.Error("expected PIE=false because amd64 slice lacks MH_PIE")
	}
	if !info.AllowStackExecution {
		t.Error("expected AllowStackExecution=true because amd64 slice sets it")
	}
	if !info.HasCodeSignature || !info.CodeSignature.AdHoc || !info.CodeSignature.LinkerSigned {
		t.Errorf("unexpected fat code signature: %+v", info.CodeSignature)
	}
}

func TestInspectMachOErrors(t *testing.T) {
	if _, err := InspectMachO(nil, 100); err == nil {
		t.Fatal("expected error for nil reader")
	}
	if _, err := InspectMachO(bytes.NewReader([]byte("short")), 5); err == nil {
		t.Fatal("expected error for tiny input")
	}
	if _, err := InspectMachO(bytes.NewReader(make([]byte, 32)), MaxMachOSize+1); err == nil {
		t.Fatal("expected error for oversized Mach-O")
	}
	if _, err := InspectMachO(bytes.NewReader(make([]byte, 64)), 64); err == nil {
		t.Fatal("expected error for invalid magic")
	}
	// Helper coverage for CPU formatting, library path checks, and malformed code signatures
	if formatMachOCPU(macho.Cpu386) != "386" || formatMachOCPU(macho.CpuArm) != "arm" || formatMachOCPU(macho.Cpu(999)) == "" {
		t.Error("unexpected formatMachOCPU results")
	}
	if isInsecureLibraryPath("") || !isInsecureLibraryPath("./lib.dylib") || !isInsecureLibraryPath("/tmp/a.dylib") {
		t.Error("unexpected isInsecureLibraryPath results")
	}
	if readCString([]byte("abc")) != "abc" {
		t.Error("unexpected readCString without NUL")
	}
	if _, ok := parseCodeSignatureSuperBlob([]byte("short")); ok {
		t.Error("expected false on short superblob")
	}
	if _, ok := parseCodeSignatureSuperBlob(make([]byte, 16)); ok {
		t.Error("expected false on wrong superblob magic")
	}
	if _, ok := parseCodeDirectory(make([]byte, 10)); ok {
		t.Error("expected false on short CodeDirectory")
	}
	if parseDylibLoadName([]byte{1, 2, 3}, binary.LittleEndian) != "" {
		t.Error("expected empty dylib name on short buffer")
	}

	// Regression: high-bit uint32 offsets must not wrap negative or panic.
	badDylib := make([]byte, 32)
	binary.LittleEndian.PutUint32(badDylib[8:12], 0xffffffff)
	if got := parseDylibLoadName(badDylib, binary.LittleEndian); got != "" {
		t.Errorf("expected empty dylib name for 0xffffffff offset, got %q", got)
	}
	binary.LittleEndian.PutUint32(badDylib[8:12], 12)
	if got := parseDylibLoadName(badDylib, binary.LittleEndian); got != "" {
		t.Errorf("expected empty dylib name for offset < 24, got %q", got)
	}

	badCD := make([]byte, 52)
	binary.BigEndian.PutUint32(badCD[8:12], 0x20400)
	binary.BigEndian.PutUint32(badCD[20:24], 0xffffffff)
	binary.BigEndian.PutUint32(badCD[48:52], 0xffffffff)
	if info, ok := parseCodeDirectory(badCD); !ok || info.SigningID != "" || info.TeamID != "" {
		t.Errorf("expected ok with empty IDs for out-of-range offsets, got ok=%v info=%+v", ok, info)
	}
}

func TestInspectLiveMachOOnDarwin(t *testing.T) {
	if runtime.GOOS != "darwin" {
		t.Skip("darwin-only live binary check")
	}
	f, err := os.Open("/bin/ls")
	if err != nil {
		t.Fatalf("open /bin/ls: %v", err)
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		t.Fatalf("stat /bin/ls: %v", err)
	}
	info, err := InspectMachO(f, st.Size())
	if err != nil {
		t.Fatalf("InspectMachO(/bin/ls): %v", err)
	}
	if !info.PIE {
		t.Errorf("expected /bin/ls to be PIE, got %+v", info)
	}
	if !info.HasCodeSignature {
		t.Errorf("expected /bin/ls to be code signed")
	}
	if info.CodeSignature.SigningID != "com.apple.ls" {
		t.Errorf("expected /bin/ls SigningID=com.apple.ls, got %q", info.CodeSignature.SigningID)
	}
	if len(info.InsecureDylibs) != 0 {
		t.Errorf("expected /bin/ls to have 0 insecure dylibs, got %v", info.InsecureDylibs)
	}
}

func FuzzInspectMachO(f *testing.F) {
	sig := buildCodeSigSuperBlob("com.fuzz.bin", "TEAM", CSFlagRuntime, `<plist version="1.0"><dict><key>com.apple.security.app-sandbox</key><true/></dict></plist>`)
	single := buildSyntheticMachO64(macho.CpuArm64, MHFlagPIE, []string{"@loader_path"}, []string{"/usr/lib/libSystem.B.dylib"}, nil, sig)
	f.Add(single)
	f.Add([]byte("not-a-macho-binary-at-all-0123456789"))

	f.Fuzz(func(t *testing.T, data []byte) {
		_, _ = InspectMachO(bytes.NewReader(data), int64(len(data)))
	})
}
