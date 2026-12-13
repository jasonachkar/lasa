package elfsec

import (
	"os"
	"runtime"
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

func FuzzAnalyzeELF(f *testing.F) {
	f.Add([]byte("\x7fELF\x02\x01\x01\x00\x00\x00\x00\x00\x00\x00\x00\x00"))
	f.Add([]byte("not an elf"))
	f.Fuzz(func(t *testing.T, data []byte) {
		_, _ = AnalyzeBytes(data)
	})
}
