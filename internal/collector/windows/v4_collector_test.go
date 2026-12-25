package windows

import (
	"context"
	"testing"
	"time"

	"github.com/jasonachkar/lasa/internal/controlspec"
	"github.com/jasonachkar/lasa/internal/domain"
	winplat "github.com/jasonachkar/lasa/internal/platform/windows"
)

func TestV4CollectorWindowsFixtureAndBlocklist(t *testing.T) {
	mp := winplat.NewMemoryProvider()
	setDWORD(mp, "HKLM", `SOFTWARE\Policies\Microsoft\Windows Defender`, "PUAProtection", 1)
	setDWORD(mp, "HKLM", `SOFTWARE\Policies\Microsoft\WindowsFirewall\DomainProfile`, "DefaultOutboundAction", 1)

	c := V4Collector{
		Provider: mp,
		HostID:   "win-v4",
		Now:      func() time.Time { return time.Date(2026, 12, 25, 12, 0, 0, 0, time.UTC) },
	}
	b := c.Collect(context.Background())
	if len(b.Observations) != len(controlspec.WindowsV4) {
		t.Fatalf("expected %d observations, got %d", len(controlspec.WindowsV4), len(b.Observations))
	}
	byKey := map[string]domain.Observation{}
	for _, o := range b.Observations {
		byKey[o.Key] = o
	}
	checked := 0
	for _, it := range controlspec.WindowsV4 {
		if it.Target == "PUAProtection" || it.Target == "DefaultOutboundAction" {
			o := byKey[it.Key]
			if o.State == domain.Observed && o.Value == "1" {
				checked++
			}
		}
	}
	if checked == 0 {
		t.Fatal("expected populated Windows v4 registry policies to be Observed=1")
	}
}
