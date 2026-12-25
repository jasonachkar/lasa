//go:build darwin

package cli

import (
	"fmt"
	"os"
	"runtime"

	"github.com/jasonachkar/lasa/internal/domain"
	"golang.org/x/sys/unix"
)

func collectPlatformDoctorChecks() ([]DoctorCheck, string) {
	checks := []DoctorCheck{
		{Name: "platform", Required: true, State: domain.Observed, Detail: runtime.GOOS + "/" + runtime.GOARCH},
		{Name: "privilege", Required: false, State: domain.Observed, Detail: fmt.Sprintf("effective UID %d; no automatic elevation", os.Geteuid())},
	}
	osVer, err := unix.Sysctl("kern.osproductversion")
	if err != nil {
		checks = append(checks, DoctorCheck{Name: "sysctl_visibility", Required: true, State: domain.Unknown, Detail: err.Error()})
	} else {
		buildVer, _ := unix.Sysctl("kern.osversion")
		checks = append(checks, DoctorCheck{Name: "sysctl_visibility", Required: true, State: domain.Observed, Detail: fmt.Sprintf("macOS %s (%s)", osVer, buildVer)})
	}
	// Probe TCC-protected boundary honestly without reading sensitive user data.
	tccDetail := "standard unprivileged user visibility; protected directories remain explicitly classified unknown unless authorized"
	if os.Geteuid() == 0 {
		tccDetail = "running as euid 0; TCC restrictions may still limit access to protected databases without Full Disk Access"
	}
	checks = append(checks, DoctorCheck{Name: "tcc_boundary", Required: false, State: domain.Observed, Detail: tccDetail})
	if f, err := os.Open("/etc/sudoers"); err != nil {
		checks = append(checks, DoctorCheck{Name: "sudoers_visibility", Required: false, State: domain.Unknown, Detail: "cannot read /etc/sudoers without elevated privileges (affects sudo hardening controls)"})
	} else {
		_ = f.Close()
		checks = append(checks, DoctorCheck{Name: "sudoers_visibility", Required: false, State: domain.Observed, Detail: "/etc/sudoers readable"})
	}
	checks = append(checks, DoctorCheck{Name: "codesign_offline_verifier", Required: false, State: domain.Observed, Detail: "pure-Go Mach-O CodeDirectory hash, CodeResources seal, and local stapled ticket inspection available (no online revocation check)"})
	return checks, "LASA never disables SIP, Gatekeeper, or TCC and never reads Keychain secrets or personal user data."
}
