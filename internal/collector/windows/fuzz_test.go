package windows

import (
	"encoding/xml"
	"testing"
)

// FuzzExpandWindowsEnv guards %SystemRoot%/%windir%/%ProgramFiles% token
// expansion against a registry-sourced PATH value -- untrusted-ish input a
// tampered or corrupted registry could carry. Crash-safety only: see
// asciiLower's comment for the real byte-length-mismatch crash this exact
// token-substitution pattern caused in ExtractServiceBinaryPath/
// IsUnquotedServicePath (internal/platform/windows) before asciiLower
// replaced strings.ToLower there.
func FuzzExpandWindowsEnv(f *testing.F) {
	seeds := []string{
		"",
		`%SystemRoot%\System32`,
		`%windir%\System32\WindowsPowerShell\v1.0\`,
		`%ProgramFiles%\App`,
		`%programdata%\Vendor`,
		`C:\plain\path`,
		"\x8c%systemroot%.eXe",
	}
	for _, s := range seeds {
		f.Add(s, "C:\\Windows")
	}
	f.Fuzz(func(t *testing.T, input, systemRoot string) {
		_ = expandWindowsEnv(input, systemRoot)
	})
}

// FuzzParseTaskActionXML guards the Task Scheduler XML parsing
// WritableResourceCollector.collectScheduledTasks runs against every real
// file under C:\Windows\System32\Tasks -- a directory a local attacker with
// write access could plant adversarial content into, making this genuinely
// untrusted input for a security scanner to parse, unlike most of this
// package's other registry/service-API-sourced data.
func FuzzParseTaskActionXML(f *testing.F) {
	seeds := []string{
		``,
		`<Task xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
  <Principals><Principal id="Author"><UserId>S-1-5-18</UserId><RunLevel>HighestAvailable</RunLevel></Principal></Principals>
  <Actions Context="Author"><Exec><Command>C:\VulnDir\payload.exe</Command></Exec></Actions>
</Task>`,
		`<Task><Principals><Principal><GroupId>BUILTIN\Administrators</GroupId></Principal></Principals></Task>`,
		`not xml at all`,
		`<Task><Actions><Exec><Exec><Exec></Task>`,
		"\x00\x01<Task>\xff</Task>",
	}
	for _, s := range seeds {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, input string) {
		var ta taskAction
		if xml.Unmarshal([]byte(input), &ta) != nil {
			return
		}
		_ = taskRunsPrivileged(ta)
	})
}
