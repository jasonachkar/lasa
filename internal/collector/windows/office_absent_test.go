package windows

import (
	"testing"

	"github.com/jasonachkar/lasa/internal/domain"
	winplat "github.com/jasonachkar/lasa/internal/platform/windows"
)

const (
	wordMacroKey  = "win4.off.software_policies_microsoft_office_16_0_word_security_vbawarnings"
	excelMacroKey = "win4.off.software_policies_microsoft_office_16_0_excel_security_vbawarnings"
	officeDDEKey  = "win4.off.software_policies_microsoft_office_16_0_common_security_allowdde"
)

func TestV4OfficeAbsentIsNotApplicable(t *testing.T) {
	p := winplat.NewMemoryProvider()
	for _, key := range []string{wordMacroKey, officeDDEKey} {
		if o := collectKey(t, p, key); o.State != domain.NotApplicable {
			t.Fatalf("%s without Office = %+v", key, o)
		}
	}
}

func TestV4InstalledOfficeAppStaysApplicable(t *testing.T) {
	for name, set := range map[string]func(*winplat.MemoryProvider){
		"app path": func(p *winplat.MemoryProvider) {
			p.SetRegValue("HKLM", `SOFTWARE\Microsoft\Windows\CurrentVersion\App Paths\winword.exe`, "Path", winplat.RegValue{Type: winplat.RegSZ, StringVal: `C:\Office\`})
		},
		"app path default value": func(p *winplat.MemoryProvider) {
			p.SetRegValue("HKLM", `SOFTWARE\Microsoft\Windows\CurrentVersion\App Paths\winword.exe`, "", winplat.RegValue{Type: winplat.RegSZ, StringVal: `C:\Office\WINWORD.EXE`})
		},
		"32-bit install root": func(p *winplat.MemoryProvider) {
			p.SetRegValue32("HKLM", `SOFTWARE\Microsoft\Office\16.0\Word\InstallRoot`, "Path", winplat.RegValue{Type: winplat.RegSZ, StringVal: `C:\Office\`})
		},
	} {
		p := winplat.NewMemoryProvider()
		set(p)
		if o := collectKey(t, p, wordMacroKey); o.State == domain.NotApplicable {
			t.Errorf("%s: Word is installed but %+v", name, o)
		}
		if o := collectKey(t, p, officeDDEKey); o.State == domain.NotApplicable {
			t.Errorf("%s: an Office app is installed but %+v", name, o)
		}
		if o := collectKey(t, p, excelMacroKey); o.State != domain.NotApplicable {
			t.Errorf("%s: Excel is absent but %+v", name, o)
		}
	}
}
