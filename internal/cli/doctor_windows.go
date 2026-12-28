//go:build windows

package cli

import (
	"fmt"
	"runtime"

	"github.com/jasonachkar/lasa/internal/domain"
	"golang.org/x/sys/windows"
)

func collectPlatformDoctorChecks() ([]DoctorCheck, string) {
	checks := []DoctorCheck{
		{Name: "platform", Required: true, State: domain.Observed, Detail: runtime.GOOS + "/" + runtime.GOARCH},
	}
	var tok windows.Token
	if err := windows.OpenProcessToken(windows.CurrentProcess(), windows.TOKEN_QUERY, &tok); err != nil {
		checks = append(checks, DoctorCheck{Name: "token_visibility", Required: true, State: domain.Unknown, Detail: err.Error()})
	} else {
		defer func() { _ = tok.Close() }()
		elevated := tok.IsElevated()
		checks = append(checks, DoctorCheck{Name: "privilege", Required: false, State: domain.Observed, Detail: fmt.Sprintf("elevated=%t; no automatic UAC elevation", elevated)})
		checks = append(checks, DoctorCheck{Name: "token_visibility", Required: true, State: domain.Observed, Detail: "process token queryable via Win32 API"})
	}
	maj, min, build := windows.RtlGetNtVersionNumbers()
	checks = append(checks, DoctorCheck{Name: "os_version", Required: true, State: domain.Observed, Detail: fmt.Sprintf("Windows NT %d.%d (build %d)", maj, min, build)})
	for _, dll := range []struct{ name, check string }{
		{"wintrust.dll", "winverifytrust_offline_api"},
		{"wevtapi.dll", "evtquery_api"},
		{"netapi32.dll", "netlocalgroup_api"},
		{"ole32.dll", "wmi_com_api"},
	} {
		h := windows.NewLazySystemDLL(dll.name)
		if err := h.Load(); err != nil {
			checks = append(checks, DoctorCheck{Name: dll.check, Required: false, State: domain.Unknown, Detail: dll.name + " unavailable: " + err.Error()})
		} else {
			checks = append(checks, DoctorCheck{Name: dll.check, Required: false, State: domain.Observed, Detail: dll.name + " loaded (offline read-only inspection)"})
		}
	}
	return checks, "Unprivileged scans assess readable registry, filesystem, and service metadata. Elevated read-only privileges (SeSecurityPrivilege/Administrators) unlock BitLocker WMI, Security Event Log 1102/104, and restricted service DACLs; otherwise those controls remain explicitly unknown."
}
