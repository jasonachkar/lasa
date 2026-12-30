package windows

import (
	"context"
	"encoding/binary"
	"fmt"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/jasonachkar/lasa/internal/authz/winacl"
	"github.com/jasonachkar/lasa/internal/domain"
	winplat "github.com/jasonachkar/lasa/internal/platform/windows"
)

// ---- minimal self-relative binary security-descriptor encoder (test-only) ----
// winacl exposes only parsers (ParseSDDL, ParseBinarySD), never an encoder,
// so building a real binary SD fixture that evalPathNonAdminModify/
// evalKeyNonAdminModify will actually parse requires reproducing the layout
// ParseBinarySD expects: SECURITY_DESCRIPTOR_RELATIVE header, then owner SID,
// group SID, DACL (ACL header + ACEs). See internal/authz/winacl/sddl.go's
// ParseBinarySD/parseBinarySID/parseBinaryACLAt for the authoritative layout
// this mirrors.

func encodeSID(sid string) []byte {
	parts := strings.Split(sid, "-")
	if len(parts) < 3 || parts[0] != "S" {
		panic("bad test SID: " + sid)
	}
	authority, err := strconv.ParseUint(parts[2], 10, 64)
	if err != nil {
		panic(err)
	}
	subs := parts[3:]
	out := make([]byte, 8+4*len(subs))
	out[0] = 1 // revision
	out[1] = byte(len(subs))
	for i := 0; i < 6; i++ {
		out[2+i] = byte(authority >> (8 * (5 - i)))
	}
	for i, s := range subs {
		v, err := strconv.ParseUint(s, 10, 32)
		if err != nil {
			panic(err)
		}
		binary.LittleEndian.PutUint32(out[8+4*i:], uint32(v))
	}
	return out
}

const (
	testACEAllow uint8 = 0x00
	testACEDeny  uint8 = 0x01
)

func encodeACE(aceType uint8, mask uint32, sid string) []byte {
	sidBytes := encodeSID(sid)
	size := 8 + len(sidBytes)
	out := make([]byte, size)
	out[0] = aceType
	out[1] = 0 // flags
	binary.LittleEndian.PutUint16(out[2:4], uint16(size))
	binary.LittleEndian.PutUint32(out[4:8], mask)
	copy(out[8:], sidBytes)
	return out
}

func encodeACL(aces ...[]byte) []byte {
	total := 8
	for _, a := range aces {
		total += len(a)
	}
	out := make([]byte, total)
	out[0] = 2 // ACL revision
	binary.LittleEndian.PutUint16(out[2:4], uint16(total))
	binary.LittleEndian.PutUint16(out[4:6], uint16(len(aces)))
	cursor := 8
	for _, a := range aces {
		copy(out[cursor:], a)
		cursor += len(a)
	}
	return out
}

const (
	seDACLPresentFlag  uint16 = 0x0004
	seSelfRelativeFlag uint16 = 0x8000
)

// encodeSD builds a minimal self-relative binary SD: owner, group, and a
// present DACL (nil dacl means an empty, present DACL -- denies everyone).
func encodeSD(ownerSID, groupSID string, dacl []byte) []byte {
	owner := encodeSID(ownerSID)
	group := encodeSID(groupSID)
	if dacl == nil {
		dacl = encodeACL()
	}
	offsetOwner := uint32(20)
	offsetGroup := offsetOwner + uint32(len(owner))
	offsetDacl := offsetGroup + uint32(len(group))
	total := int(offsetDacl) + len(dacl)
	out := make([]byte, total)
	out[0] = 1 // revision
	out[1] = 0
	binary.LittleEndian.PutUint16(out[2:4], seDACLPresentFlag|seSelfRelativeFlag)
	binary.LittleEndian.PutUint32(out[4:8], offsetOwner)
	binary.LittleEndian.PutUint32(out[8:12], offsetGroup)
	binary.LittleEndian.PutUint32(out[12:16], 0) // no SACL
	binary.LittleEndian.PutUint32(out[16:20], offsetDacl)
	copy(out[offsetOwner:], owner)
	copy(out[offsetGroup:], group)
	copy(out[offsetDacl:], dacl)
	return out
}

// writableSD grants mask to Everyone -- always evaluates to Allow for any
// object type whose modifyMasksForObject includes that mask.
func writableSD(mask uint32) []byte {
	dacl := encodeACL(encodeACE(testACEAllow, mask, winacl.WorldSID))
	return encodeSD(winacl.LocalSystemSID, winacl.AdministratorsSID, dacl)
}

// lockedSD grants nothing to anyone but Administrators/SYSTEM -- evaluates
// to Deny for a standard user token.
func lockedSD(mask uint32) []byte {
	dacl := encodeACL(
		encodeACE(testACEDeny, mask, winacl.WorldSID),
		encodeACE(testACEAllow, mask, winacl.AdministratorsSID),
	)
	return encodeSD(winacl.LocalSystemSID, winacl.AdministratorsSID, dacl)
}

func newMemCollector() (*winplat.MemoryProvider, WritableResourceCollector) {
	mp := winplat.NewMemoryProvider()
	fixedNow := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	return mp, WritableResourceCollector{Provider: mp, HostID: "host-1", Now: func() time.Time { return fixedNow }}
}

func obsByKey(b domain.Batch) map[string]domain.Observation {
	out := make(map[string]domain.Observation, len(b.Observations))
	for _, o := range b.Observations {
		out[o.Key] = o
	}
	return out
}

func TestWritableResourceCollectorDescriptor(t *testing.T) {
	c := WritableResourceCollector{}
	d := c.Descriptor()
	if d.ID != "win-writable-resources" {
		t.Fatalf("Descriptor ID = %q", d.ID)
	}
}

func TestWritableResourceCollectorNilProviderInconclusive(t *testing.T) {
	c := WritableResourceCollector{}
	b := c.Collect(context.Background())
	if b.Coverage.Inconclusive == 0 {
		t.Fatal("expected Coverage.Inconclusive to be set for a nil provider")
	}
	if len(b.Observations) != 0 {
		t.Fatalf("expected zero observations for a nil provider, got %d", len(b.Observations))
	}
}

// TestWritableResourceCollectorNeverFabricatesWithoutEvidence is the single
// most important test here: with no services, no PATH value, and no
// scheduled tasks directory, every aggregate count must be Unknown, never a
// fabricated 0 -- the exact false-PASS-prevention property this whole
// collector exists to preserve.
func TestWritableResourceCollectorNeverFabricatesWithoutEvidence(t *testing.T) {
	mp, c := newMemCollector()
	b := c.Collect(context.Background())
	obs := obsByKey(b)

	allKeys := []string{
		"win.svc.writable_binaries_count", "win.svc.writable_binary_dirs_count",
		"win.svc.weak_dacls_count", "win.svc.unquoted_paths_count",
		"win.fs.writable_path_dirs_count", "win.fs.writable_system_program_dirs_count",
		"win.fs.weak_registry_services_lsa_acls_count", "win.fs.weak_registry_autorun_acls_count",
		"win.pers.writable_task_xml_count", "win.pers.system_tasks_writable_bins_count",
	}
	for _, key := range allKeys {
		o, ok := obs[key]
		if !ok {
			t.Errorf("missing observation for %s", key)
			continue
		}
		if o.State != domain.Unknown {
			t.Errorf("%s: want Unknown with no evidence, got state=%v value=%q", key, o.State, o.Value)
		}
	}
	_ = mp
}

func TestWritableResourceCollectorServiceWritableBinaryAndUnquotedPath(t *testing.T) {
	mp, c := newMemCollector()
	mp.Services = []winplat.ServiceInfo{
		{
			Name:       "Vulnsvc",
			BinaryPath: `C:\Program Files\Vuln App\service.exe`, // unquoted + contains a space
			RawSD:      lockedSD(winacl.ServiceChangeConfig),
		},
	}
	mp.AddFile(winplat.FileEntry{Path: `C:\Program Files\Vuln App\service.exe`, RawSD: writableSD(winacl.FileWriteData)})
	mp.AddFile(winplat.FileEntry{Path: `C:\Program Files\Vuln App`, IsDir: true, RawSD: lockedSD(winacl.FileWriteData)})
	mp.AddFile(winplat.FileEntry{Path: `C:\Program Files`, IsDir: true, RawSD: lockedSD(winacl.FileWriteData)})
	mp.AddFile(winplat.FileEntry{Path: `C:`, IsDir: true, RawSD: lockedSD(winacl.FileWriteData)})

	b := c.Collect(context.Background())
	obs := obsByKey(b)

	if o := obs["win.svc.writable_binaries_count"]; o.Value != "1" {
		t.Errorf("writable_binaries_count = %+v, want 1", o)
	}
	if o := obs["win.svc.unquoted_paths_count"]; o.Value != "1" {
		t.Errorf("unquoted_paths_count = %+v, want 1", o)
	}
	if o := obs["win.svc.weak_dacls_count"]; o.Value != "0" {
		t.Errorf("weak_dacls_count = %+v, want 0 (lockedSD)", o)
	}
}

func TestWritableResourceCollectorServiceWeakDACLAndLockedBinary(t *testing.T) {
	mp, c := newMemCollector()
	mp.Services = []winplat.ServiceInfo{
		{
			Name:       "Hardsvc",
			BinaryPath: `"C:\Windows\System32\hardsvc.exe"`, // quoted: never unquoted-path-vulnerable
			RawSD:      writableSD(winacl.ServiceChangeConfig),
		},
	}
	mp.AddFile(winplat.FileEntry{Path: `C:\Windows\System32\hardsvc.exe`, RawSD: lockedSD(winacl.FileWriteData)})
	mp.AddFile(winplat.FileEntry{Path: `C:\Windows\System32`, IsDir: true, RawSD: lockedSD(winacl.FileWriteData)})
	mp.AddFile(winplat.FileEntry{Path: `C:\Windows`, IsDir: true, RawSD: lockedSD(winacl.FileWriteData)})
	mp.AddFile(winplat.FileEntry{Path: `C:`, IsDir: true, RawSD: lockedSD(winacl.FileWriteData)})

	b := c.Collect(context.Background())
	obs := obsByKey(b)

	if o := obs["win.svc.weak_dacls_count"]; o.Value != "1" {
		t.Errorf("weak_dacls_count = %+v, want 1", o)
	}
	if o := obs["win.svc.writable_binaries_count"]; o.Value != "0" {
		t.Errorf("writable_binaries_count = %+v, want 0", o)
	}
	if o := obs["win.svc.unquoted_paths_count"]; o.Value != "0" {
		t.Errorf("unquoted_paths_count = %+v, want 0 (quoted path)", o)
	}
}

func TestWritableResourceCollectorPathDirWritable(t *testing.T) {
	mp, c := newMemCollector()
	mp.SetRegValue(winplat.HKLM, `SYSTEM\CurrentControlSet\Control\Session Manager\Environment`, "Path",
		winplat.RegValue{Type: winplat.RegExpandSZ, StringVal: `%SystemRoot%\System32;C:\VulnDir`})
	mp.AddFile(winplat.FileEntry{Path: `C:\Windows\System32`, IsDir: true, RawSD: lockedSD(winacl.FileWriteData)})
	mp.AddFile(winplat.FileEntry{Path: `C:\Windows`, IsDir: true, RawSD: lockedSD(winacl.FileWriteData)})
	mp.AddFile(winplat.FileEntry{Path: `C:`, IsDir: true, RawSD: lockedSD(winacl.FileWriteData)})
	mp.AddFile(winplat.FileEntry{Path: `C:\VulnDir`, IsDir: true, RawSD: writableSD(winacl.FileWriteData)})
	mp.AddFile(winplat.FileEntry{Path: `C:\Program Files`, IsDir: true, RawSD: lockedSD(winacl.FileWriteData)})
	mp.AddFile(winplat.FileEntry{Path: `C:\Program Files (x86)`, IsDir: true, RawSD: lockedSD(winacl.FileWriteData)})
	mp.AddFile(winplat.FileEntry{Path: `C:\Windows\SysWOW64`, IsDir: true, RawSD: lockedSD(winacl.FileWriteData)})

	b := c.Collect(context.Background())
	obs := obsByKey(b)

	if o := obs["win.fs.writable_path_dirs_count"]; o.Value != "1" {
		t.Errorf("writable_path_dirs_count = %+v, want 1 (C:\\VulnDir)", o)
	}
	if o := obs["win.fs.writable_system_program_dirs_count"]; o.Value != "0" {
		t.Errorf("writable_system_program_dirs_count = %+v, want 0", o)
	}
}

func TestWritableResourceCollectorRegistryKeysWeak(t *testing.T) {
	mp, c := newMemCollector()
	mp.SetRegKeySD(winplat.HKLM, `SYSTEM\CurrentControlSet\Services`, writableSD(winacl.KeySetValue))
	mp.SetRegKeySD(winplat.HKLM, `SYSTEM\CurrentControlSet\Control\Lsa`, lockedSD(winacl.KeySetValue))
	mp.SetRegKeySD(winplat.HKLM, `SOFTWARE\Microsoft\Windows\CurrentVersion\Run`, writableSD(winacl.KeySetValue))
	mp.SetRegKeySD(winplat.HKLM, `SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce`, lockedSD(winacl.KeySetValue))
	mp.SetRegKeySD(winplat.HKLM, `SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon`, lockedSD(winacl.KeySetValue))

	b := c.Collect(context.Background())
	obs := obsByKey(b)

	if o := obs["win.fs.weak_registry_services_lsa_acls_count"]; o.Value != "1" {
		t.Errorf("weak_registry_services_lsa_acls_count = %+v, want 1", o)
	}
	if o := obs["win.fs.weak_registry_autorun_acls_count"]; o.Value != "1" {
		t.Errorf("weak_registry_autorun_acls_count = %+v, want 1", o)
	}
}

func TestWritableResourceCollectorScheduledTaskWritableXMLAndPrivilegedBinary(t *testing.T) {
	mp, c := newMemCollector()

	taskXML := `<?xml version="1.0"?>
<Task xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
  <Principals>
    <Principal id="Author">
      <UserId>S-1-5-18</UserId>
      <RunLevel>HighestAvailable</RunLevel>
    </Principal>
  </Principals>
  <Actions Context="Author">
    <Exec>
      <Command>C:\VulnDir\payload.exe</Command>
    </Exec>
  </Actions>
</Task>`

	mp.AddFile(winplat.FileEntry{Path: `C:\Windows\System32\Tasks`, IsDir: true, RawSD: lockedSD(winacl.FileWriteData)})
	mp.AddFile(winplat.FileEntry{Path: `C:\Windows\System32\Tasks\MyTask`, RawSD: writableSD(winacl.FileWriteData)})
	mp.SetFileContent(`C:\Windows\System32\Tasks\MyTask`, []byte(taskXML))
	mp.AddFile(winplat.FileEntry{Path: `C:\Windows\System32`, IsDir: true, RawSD: lockedSD(winacl.FileWriteData)})
	mp.AddFile(winplat.FileEntry{Path: `C:\Windows`, IsDir: true, RawSD: lockedSD(winacl.FileWriteData)})
	mp.AddFile(winplat.FileEntry{Path: `C:`, IsDir: true, RawSD: lockedSD(winacl.FileWriteData)})
	mp.AddFile(winplat.FileEntry{Path: `C:\VulnDir\payload.exe`, RawSD: writableSD(winacl.FileWriteData)})
	mp.AddFile(winplat.FileEntry{Path: `C:\VulnDir`, IsDir: true, RawSD: lockedSD(winacl.FileWriteData)})

	b := c.Collect(context.Background())
	obs := obsByKey(b)

	if o := obs["win.pers.writable_task_xml_count"]; o.Value != "1" {
		t.Errorf("writable_task_xml_count = %+v, want 1", o)
	}
	if o := obs["win.pers.system_tasks_writable_bins_count"]; o.Value != "1" {
		t.Errorf("system_tasks_writable_bins_count = %+v, want 1 (SYSTEM task invokes a writable binary)", o)
	}
}

func TestWritableResourceCollectorScheduledTaskNonPrivilegedIgnored(t *testing.T) {
	mp, c := newMemCollector()

	taskXML := `<?xml version="1.0"?>
<Task xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
  <Principals>
    <Principal id="Author">
      <UserId>S-1-5-21-1-2-3-1001</UserId>
      <RunLevel>LeastPrivilege</RunLevel>
    </Principal>
  </Principals>
  <Actions Context="Author">
    <Exec>
      <Command>C:\VulnDir\payload.exe</Command>
    </Exec>
  </Actions>
</Task>`

	mp.AddFile(winplat.FileEntry{Path: `C:\Windows\System32\Tasks`, IsDir: true, RawSD: lockedSD(winacl.FileWriteData)})
	mp.AddFile(winplat.FileEntry{Path: `C:\Windows\System32\Tasks\UserTask`, RawSD: lockedSD(winacl.FileWriteData)})
	mp.SetFileContent(`C:\Windows\System32\Tasks\UserTask`, []byte(taskXML))
	mp.AddFile(winplat.FileEntry{Path: `C:\Windows\System32`, IsDir: true, RawSD: lockedSD(winacl.FileWriteData)})
	mp.AddFile(winplat.FileEntry{Path: `C:\Windows`, IsDir: true, RawSD: lockedSD(winacl.FileWriteData)})
	mp.AddFile(winplat.FileEntry{Path: `C:`, IsDir: true, RawSD: lockedSD(winacl.FileWriteData)})
	mp.AddFile(winplat.FileEntry{Path: `C:\VulnDir\payload.exe`, RawSD: writableSD(winacl.FileWriteData)})
	mp.AddFile(winplat.FileEntry{Path: `C:\VulnDir`, IsDir: true, RawSD: lockedSD(winacl.FileWriteData)})

	b := c.Collect(context.Background())
	obs := obsByKey(b)

	if o := obs["win.pers.writable_task_xml_count"]; o.Value != "0" {
		t.Errorf("writable_task_xml_count = %+v, want 0 (locked task file)", o)
	}
	if o := obs["win.pers.system_tasks_writable_bins_count"]; o.Value != "0" {
		t.Errorf("system_tasks_writable_bins_count = %+v, want 0 (not a privileged principal)", o)
	}
}

func TestWritableResourceCollectorContextCancelled(t *testing.T) {
	_, c := newMemCollector()
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	b := c.Collect(ctx)
	if b.Coverage.Skipped == 0 {
		t.Fatal("expected Coverage.Skipped to be set for a cancelled context")
	}
}

func TestTaskRunsPrivilegedRecognizesSystemAndAdministrators(t *testing.T) {
	cases := []struct {
		userID, groupID, runLevel string
		want                      bool
	}{
		{userID: "S-1-5-18", want: true},
		{userID: "NT AUTHORITY\\SYSTEM", want: true},
		{groupID: "BUILTIN\\Administrators", want: true},
		{groupID: "S-1-5-32-544", want: true},
		{groupID: "Administrators", want: true},
		{userID: "BUILTIN\\Administrators", want: true},
		{runLevel: "HighestAvailable", want: true},
		{userID: "S-1-5-21-1-2-3-1001", runLevel: "LeastPrivilege", want: false},
		// Lookalike SIDs/names must not be treated as SYSTEM or Administrators.
		{userID: "S-1-5-180", want: false},
		{userID: "S-1-5-32-5440", want: false},
		{groupID: "CONTOSO\\NonAdministrators", want: false},
		{userID: "FakeAdministrators", want: false},
		{want: false},
	}
	for i, tc := range cases {
		t.Run(fmt.Sprintf("case_%d", i), func(t *testing.T) {
			ta := taskAction{}
			ta.Principals.Principal = append(ta.Principals.Principal, struct {
				UserId   string `xml:"UserId"`
				GroupId  string `xml:"GroupId"`
				RunLevel string `xml:"RunLevel"`
			}{UserId: tc.userID, GroupId: tc.groupID, RunLevel: tc.runLevel})
			if got := taskRunsPrivileged(ta); got != tc.want {
				t.Errorf("taskRunsPrivileged(%+v) = %v, want %v", tc, got, tc.want)
			}
		})
	}
}

func TestWalkTaskFilesBoundedAndMissingRoot(t *testing.T) {
	mp := winplat.NewMemoryProvider()
	// MemoryProvider.ReadDir never distinguishes "missing" from "empty" --
	// it returns (nil, nil) for both, mirroring the mock's own documented
	// behavior. walkTaskFiles must not fabricate an error here.
	if files, err := walkTaskFiles(mp, `C:\Windows\System32\Tasks`, 10); err != nil || len(files) != 0 {
		t.Errorf("walkTaskFiles(missing root) = (%v, %v), want (empty, nil)", files, err)
	}

	mp.AddFile(winplat.FileEntry{Path: `C:\Windows\System32\Tasks`, IsDir: true})
	for i := 0; i < 5; i++ {
		mp.AddFile(winplat.FileEntry{Path: fmt.Sprintf(`C:\Windows\System32\Tasks\Task%d`, i)})
	}
	files, err := walkTaskFiles(mp, `C:\Windows\System32\Tasks`, 3)
	if err != nil {
		t.Fatalf("walkTaskFiles: %v", err)
	}
	if len(files) > 3 {
		t.Errorf("walkTaskFiles returned %d files, want <= 3 (bound)", len(files))
	}
}
