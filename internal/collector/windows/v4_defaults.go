package windows

import (
	"errors"
	"strconv"
	"strings"

	"github.com/jasonachkar/lasa/internal/controlspec"
	winplat "github.com/jasonachkar/lasa/internal/platform/windows"
)

// readBuild returns the Windows build number, or 0 when it cannot be read.
func readBuild(r winplat.RegistryReader) int {
	v, err := r.ReadValue("HKLM", `SOFTWARE\Microsoft\Windows NT\CurrentVersion`, "CurrentBuildNumber")
	if err != nil {
		return 0
	}
	n, err := strconv.Atoi(strings.TrimSpace(v.StringVal))
	if err != nil {
		return 0
	}
	return n
}

// coversBuild reports whether a documented default applies to this build.
func coversBuild(d controlspec.Default, build int) bool {
	if d.MinBuild == 0 && d.MaxBuild == 0 {
		return true
	}
	return build >= d.MinBuild && build != 0 && (d.MaxBuild == 0 || build <= d.MaxBuild)
}

const lapsGroupPolicy = `SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\LAPS`

// activeLAPSRoot follows Windows LAPS: the first root holding any setting is
// the whole policy.
func activeLAPSRoot(r winplat.RegistryReader) string {
	for _, root := range []string{
		`SOFTWARE\Microsoft\Policies\LAPS`,
		lapsGroupPolicy,
		`SOFTWARE\Microsoft\Windows\CurrentVersion\LAPS\Config`,
		`SOFTWARE\Policies\Microsoft Services\AdmPwd`,
	} {
		if values, err := r.EnumValues("HKLM", root); err == nil && len(values) > 0 {
			return root
		}
	}
	return lapsGroupPolicy
}

// lapsDisabled reports that no password backup is configured, so LAPS rotates
// nothing. Legacy LAPS has no BackupDirectory and is not counted as disabled.
func lapsDisabled(r winplat.RegistryReader, root string) bool {
	if strings.HasSuffix(root, `AdmPwd`) {
		return false
	}
	v, err := r.ReadValue("HKLM", root, "BackupDirectory")
	if err != nil {
		// Absent means the documented default, disabled. A read error does not.
		return errors.Is(err, winplat.ErrNotFound)
	}
	return v.DWORD == 0
}

// localPreference names where a setting lives when it was made outside policy.
var localPreference = map[string]string{
	"LASA-WIN-V4-DEF-0012": `SOFTWARE\Microsoft\Windows Defender\Real-Time Protection`,
	"LASA-WIN-V4-DEF-0013": `SOFTWARE\Microsoft\Windows Defender\Real-Time Protection`,
	"LASA-WIN-V4-DEF-0048": `SOFTWARE\Microsoft\Windows Defender\Windows Defender Exploit Guard\Network Protection`,
	"LASA-WIN-V4-DEF-0052": `SOFTWARE\Microsoft\Windows Defender\Windows Defender Exploit Guard\Controlled Folder Access`,
}

// unregisteredChannel reports that an event channel does not exist, as for a
// product that is not installed.
func unregisteredChannel(r winplat.RegistryReader, root, path string) bool {
	if !strings.Contains(path, `\WINEVT\Channels\`) {
		return false
	}
	values, err := r.EnumValues(root, path)
	return errors.Is(err, winplat.ErrNotFound) || err == nil && len(values) == 0
}
