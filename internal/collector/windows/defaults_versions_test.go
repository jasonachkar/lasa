package windows

import (
	"testing"

	"github.com/jasonachkar/lasa/internal/controlspec"
	"github.com/jasonachkar/lasa/internal/domain"
	winplat "github.com/jasonachkar/lasa/internal/platform/windows"
)

const (
	currentVersion = `SOFTWARE\Microsoft\Windows NT\CurrentVersion`
	gpoLAPS        = `SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\LAPS`
	cspLAPS        = `SOFTWARE\Microsoft\Policies\LAPS`
)

// keyOf returns a control's observation key; long keys are shortened by hash.
func keyOf(t *testing.T, id string) string {
	t.Helper()
	for _, it := range controlspec.WindowsV4 {
		if it.ID == "LASA-WIN-V4-"+id {
			return it.Key
		}
	}
	t.Fatalf("no control %s", id)
	return ""
}

func build(n string) *winplat.MemoryProvider {
	p := winplat.NewMemoryProvider()
	p.SetRegValue("HKLM", currentVersion, "CurrentBuildNumber", winplat.RegValue{Type: winplat.RegSZ, StringVal: n})
	return p
}

func dword(p *winplat.MemoryProvider, path, name string, v uint32) {
	p.SetRegValue("HKLM", path, name, winplat.RegValue{Type: winplat.RegDWORD, DWORD: v})
}

func TestV4SchannelDefaultsFollowTheWindowsBuild(t *testing.T) {
	for _, tc := range []struct{ build, key, value string }{
		{"20348", "TLS-0173", "1"},
		{"20348", "TLS-0165", "1"},
		{"20348", "TLS-0157", "0"},
		{"9600", "TLS-0157", ""},  // older Windows enabled it
		{"27000", "TLS-0165", ""}, // undocumented newer build
		{"", "TLS-0173", ""},      // build unreadable
	} {
		p := winplat.NewMemoryProvider()
		if tc.build != "" {
			p = build(tc.build)
		}
		o := collectKey(t, p, keyOf(t, tc.key))
		if tc.value == "" && o.State != domain.Unknown || tc.value != "" && (o.State != domain.Observed || o.Value != tc.value || !o.Derived) {
			t.Errorf("build %q %s = %+v", tc.build, tc.key, o)
		}
	}
}

func TestV4LAPSUsesTheFirstRootThatHoldsASetting(t *testing.T) {
	p := build("20348")
	dword(p, gpoLAPS, "BackupDirectory", 2)
	dword(p, gpoLAPS, "PasswordLength", 8)
	if o := collectKey(t, p, keyOf(t, "POL-0571")); o.Value != "8" || o.Derived {
		t.Fatalf("Group Policy root = %+v", o)
	}
	if o := collectKey(t, p, keyOf(t, "POL-0572")); o.Value != "30" || !o.Derived {
		t.Fatalf("missing setting in the active root = %+v", o)
	}
	// The CSP root outranks Group Policy, and settings are never merged.
	dword(p, cspLAPS, "BackupDirectory", 1)
	if o := collectKey(t, p, keyOf(t, "POL-0571")); o.Value != "14" || !o.Derived {
		t.Fatalf("CSP root = %+v", o)
	}
}

func TestV4DisabledLAPSHasNoPasswordPolicy(t *testing.T) {
	p := build("20348")
	if o := collectKey(t, p, keyOf(t, "POL-0574")); o.State != domain.Observed || o.Value != "0" {
		t.Fatalf("unconfigured LAPS = %+v", o)
	}
	for _, name := range []string{"POL-0571", "POL-0572", "POL-0575"} {
		if o := collectKey(t, p, keyOf(t, name)); o.State != domain.NotApplicable {
			t.Errorf("%s with LAPS disabled = %+v", name, o)
		}
	}
}

func TestV4DefenderLocalPreferenceBeatsTheDefault(t *testing.T) {
	p := build("20348")
	key := keyOf(t, "DEF-0048")
	if o := collectKey(t, p, key); o.Value != "0" || !o.Derived {
		t.Fatalf("unconfigured = %+v", o)
	}
	dword(p, `SOFTWARE\Microsoft\Windows Defender\Windows Defender Exploit Guard\Network Protection`, "EnableNetworkProtection", 1)
	if o := collectKey(t, p, key); o.Value != "1" || o.Derived {
		t.Fatalf("local preference = %+v", o)
	}
}
