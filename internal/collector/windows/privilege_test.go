package windows

import (
	"context"
	"testing"

	winplat "github.com/jasonachkar/lasa/internal/platform/windows"
)

type elevatedProvider struct {
	winplat.SystemProvider
	elevated bool
}

func (p elevatedProvider) Elevated() bool { return p.elevated }

func (p elevatedProvider) GetOSInfo() (winplat.OSInfo, error) {
	return winplat.OSInfo{ProductName: "Windows 11 Pro", BuildNumber: 26100}, nil
}

func TestPlatformRecordsElevation(t *testing.T) {
	for _, elevated := range []bool{true, false} {
		b := PlatformBootCollector{Provider: elevatedProvider{SystemProvider: winplat.NewMemoryProvider(), elevated: elevated}, HostID: "h"}.Collect(context.Background())
		if b.Platform == nil || b.Platform.IsHostRoot != elevated {
			t.Fatalf("elevated %v: platform %+v", elevated, b.Platform)
		}
	}
}
