package windows

import "testing"

// BenchmarkCleanWinPath measures the one path-normalization helper nearly
// every Windows collector calls per resource (service binary, PATH entry,
// scheduled-task file, registry-derived path).
func BenchmarkCleanWinPath(b *testing.B) {
	const p = `c:/Program Files/Vendor App/../App/bin\.\service.exe`
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if CleanWinPath(p) == "" {
			b.Fatal("unexpected empty result")
		}
	}
}

// BenchmarkExtractServiceBinaryPath measures per-service ImagePath parsing
// cost, paid once per real SCM-reported service by
// WritableResourceCollector.
func BenchmarkExtractServiceBinaryPath(b *testing.B) {
	const cmdLine = `"C:\Program Files\Vendor App\service.exe" --run --config=C:\ProgramData\Vendor\config.ini`
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if ExtractServiceBinaryPath(cmdLine) == "" {
			b.Fatal("unexpected empty result")
		}
	}
}
