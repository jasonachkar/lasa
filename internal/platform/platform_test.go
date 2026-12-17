package platform

import (
	"runtime"
	"testing"
)

func TestCurrentPlatformBoundary(t *testing.T) {
	d := Current()
	if !d.OfflineReportSupported {
		t.Fatal("offline report viewing/validation must remain portable across platforms")
	}
	if runtime.GOOS == "linux" && (runtime.GOARCH == "amd64" || runtime.GOARCH == "arm64") {
		if !d.NativeScanSupported {
			t.Fatalf("expected Linux %s to support native scanning", runtime.GOARCH)
		}
	} else {
		if d.NativeScanSupported {
			t.Fatalf("non-Linux platform %s/%s must NOT claim native scanning support", runtime.GOOS, runtime.GOARCH)
		}
		if d.UnsupportedReason == "" {
			t.Fatal("non-Linux platform must provide explicit UnsupportedReason")
		}
	}
}
