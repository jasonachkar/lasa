package windows

import (
	"context"
	"fmt"
	"testing"
	"time"

	"github.com/jasonachkar/lasa/internal/authz/winacl"
	winplat "github.com/jasonachkar/lasa/internal/platform/windows"
)

// BenchmarkWritableResourceCollectorRealisticHost measures
// WritableResourceCollector's full Collect() cost against a host-sized
// fixture (200 services, 20 PATH directories, 50 scheduled tasks) --
// LASA's never-measured-before real-world throughput bound for this
// collector's pure-Go logic (not real Win32 syscall latency, which only a
// real Windows host can measure; see docs/maintainer/windows-completion-ledger.md).
func BenchmarkWritableResourceCollectorRealisticHost(b *testing.B) {
	mp := winplat.NewMemoryProvider()
	fixedNow := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	c := WritableResourceCollector{Provider: mp, HostID: "host-1", Now: func() time.Time { return fixedNow }}

	for i := 0; i < 200; i++ {
		path := fmt.Sprintf(`C:\Program Files\Vendor%d\service%d.exe`, i, i)
		mp.Services = append(mp.Services, winplat.ServiceInfo{
			Name:       fmt.Sprintf("Svc%d", i),
			BinaryPath: `"` + path + `"`,
			RawSD:      lockedSD(winacl.ServiceChangeConfig),
		})
		mp.AddFile(winplat.FileEntry{Path: path, RawSD: lockedSD(winacl.FileWriteData)})
	}
	dirs := []string{`C:\Windows\System32`, `C:\Windows`, `C:`, `C:\Windows\SysWOW64`, `C:\Program Files`, `C:\Program Files (x86)`}
	for i := 0; i < 200; i++ {
		dirs = append(dirs, fmt.Sprintf(`C:\Program Files\Vendor%d`, i))
	}
	for _, d := range dirs {
		mp.AddFile(winplat.FileEntry{Path: d, IsDir: true, RawSD: lockedSD(winacl.FileWriteData)})
	}
	pathValue := ""
	for i := 0; i < 20; i++ {
		if i > 0 {
			pathValue += ";"
		}
		pathValue += fmt.Sprintf(`C:\Program Files\Vendor%d`, i)
	}
	mp.SetRegValue(winplat.HKLM, `SYSTEM\CurrentControlSet\Control\Session Manager\Environment`, "Path",
		winplat.RegValue{Type: winplat.RegSZ, StringVal: pathValue})
	mp.SetRegKeySD(winplat.HKLM, `SYSTEM\CurrentControlSet\Services`, lockedSD(winacl.KeySetValue))
	mp.SetRegKeySD(winplat.HKLM, `SYSTEM\CurrentControlSet\Control\Lsa`, lockedSD(winacl.KeySetValue))

	mp.AddFile(winplat.FileEntry{Path: `C:\Windows\System32\Tasks`, IsDir: true, RawSD: lockedSD(winacl.FileWriteData)})
	for i := 0; i < 50; i++ {
		taskPath := fmt.Sprintf(`C:\Windows\System32\Tasks\Task%d`, i)
		mp.AddFile(winplat.FileEntry{Path: taskPath, RawSD: lockedSD(winacl.FileWriteData)})
		mp.SetFileContent(taskPath, []byte(`<Task><Principals><Principal><UserId>S-1-5-21-1-2-3-1001</UserId></Principal></Principals></Task>`))
	}

	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		batch := c.Collect(context.Background())
		if len(batch.Observations) == 0 {
			b.Fatal("unexpected zero observations")
		}
	}
}
