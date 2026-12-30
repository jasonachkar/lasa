package windows

import (
	"errors"
	"strings"

	winplat "github.com/jasonachkar/lasa/internal/platform/windows"
)

// officeApps maps the policy key segment to the Office application's
// installation markers.
var officeApps = map[string]struct{ exe, key string }{
	"access":     {"msaccess.exe", "Access"},
	"excel":      {"excel.exe", "Excel"},
	"outlook":    {"outlook.exe", "Outlook"},
	"powerpoint": {"powerpnt.exe", "PowerPoint"},
	"publisher":  {"mspub.exe", "Publisher"},
	"visio":      {"visio.exe", "Visio"},
	"word":       {"winword.exe", "Word"},
}

// officeAbsent reports whether a per-application Office policy cannot apply
// because the application is positively not installed. A "common" policy
// applies when any application is installed. Read errors never count as absent.
func officeAbsent(r winplat.RegistryReader, policyPath string) bool {
	_, rest, found := strings.Cut(strings.ToLower(policyPath), `\office\16.0\`)
	if !found {
		return false
	}
	name, _, _ := strings.Cut(rest, `\`)
	if app, ok := officeApps[name]; ok {
		return officeAppAbsent(r, app.exe, app.key)
	}
	for _, app := range officeApps {
		if !officeAppAbsent(r, app.exe, app.key) {
			return false
		}
	}
	return true
}

func officeAppAbsent(r winplat.RegistryReader, exe, key string) bool {
	checks := []struct {
		subkey string
		values []string
	}{
		{`SOFTWARE\Microsoft\Windows\CurrentVersion\App Paths\` + exe, []string{"", "Path"}},
		{`SOFTWARE\Microsoft\Office\16.0\` + key + `\InstallRoot`, []string{"Path"}},
	}
	for _, c := range checks {
		for _, val := range c.values {
			for _, read := range []func(string, string, string) (winplat.RegValue, error){r.ReadValue, r.ReadValue32} {
				if _, err := read("HKLM", c.subkey, val); !errors.Is(err, winplat.ErrNotFound) {
					return false
				}
			}
		}
	}
	return true
}
