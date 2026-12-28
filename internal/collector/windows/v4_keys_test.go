package windows

import (
	"strings"
	"testing"

	"github.com/jasonachkar/lasa/internal/controlspec"
	"github.com/jasonachkar/lasa/internal/domain"
	winplat "github.com/jasonachkar/lasa/internal/platform/windows"
)

// Event channels are configured under WINEVT, not under a policy key.
func TestV4EventChannelsAreReadFromWINEVT(t *testing.T) {
	for _, it := range controlspec.WindowsV4 {
		if strings.Contains(it.Path, "/Operational") || strings.Contains(it.Path, "/Admin") || strings.Contains(it.Path, "/Firewall") {
			if !strings.HasPrefix(it.Path, `SOFTWARE\Microsoft\Windows\CurrentVersion\WINEVT\Channels\`) {
				t.Errorf("%s reads %s", it.ID, it.Path)
			}
		}
	}
}

func TestV4UnregisteredChannelIsNotApplicable(t *testing.T) {
	const sysmon = `SOFTWARE\Microsoft\Windows\CurrentVersion\WINEVT\Channels\Microsoft-Windows-Sysmon/Operational`
	p := winplat.NewMemoryProvider()
	if o := collectKey(t, p, keyOf(t, "EXT-0730")); o.State != domain.NotApplicable {
		t.Fatalf("Sysmon not installed = %+v", o)
	}
	p.SetRegValue("HKLM", sysmon, "Enabled", winplat.RegValue{Type: winplat.RegDWORD, DWORD: 1})
	if o := collectKey(t, p, keyOf(t, "EXT-0730")); o.State != domain.Observed || o.Value != "1" {
		t.Fatalf("Sysmon installed = %+v", o)
	}
}

func TestV4TextSettingsAreTypedAsStrings(t *testing.T) {
	for _, it := range controlspec.WindowsV4 {
		if it.SourceKind == controlspec.WinRegDWORD && it.Eval == controlspec.EvalEq && strings.Trim(it.Want, "0123456789") != "" {
			t.Errorf("%s wants %q from a DWORD", it.ID, it.Want)
		}
	}
}
