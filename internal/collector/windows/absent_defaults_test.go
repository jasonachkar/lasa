package windows

import (
	"context"
	"testing"

	"github.com/jasonachkar/lasa/internal/domain"
	winplat "github.com/jasonachkar/lasa/internal/platform/windows"
)

// Both values change behaviour only when present, so their absence under a
// readable parent key is evidence of the secure state.
func TestAbsentOptInValuesAreObserved(t *testing.T) {
	p := winplat.NewMemoryProvider()
	p.SetRegValue(winplat.HKLM, `SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System`, "present", winplat.RegValue{Type: winplat.RegDWORD, DWORD: 1})
	p.SetRegValue(winplat.HKLM, `SYSTEM\CurrentControlSet\Control\Lsa`, "present", winplat.RegValue{Type: winplat.RegDWORD, DWORD: 1})
	got := map[string]domain.Observation{}
	for _, b := range []domain.Batch{
		(HardeningStorageServicesCollector{Provider: p, HostID: "w"}).Collect(context.Background()),
		(ExtendedHardeningCollector{Provider: p, HostID: "w"}).Collect(context.Background()),
	} {
		for _, o := range b.Observations {
			got[o.Key] = o
		}
	}
	for _, key := range []string{"win.pkg.always_install_elevated_disabled", "win.auth.loopback_check_enabled"} {
		if o := got[key]; o.State != domain.Observed || o.Value != "true" {
			t.Errorf("%s = %q (%s)", key, o.Value, o.State)
		}
	}
}
