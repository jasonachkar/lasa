package windows

import "testing"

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
