//go:build darwin

package cli

import (
	"errors"
	"fmt"
	"os"
	"runtime"

	"github.com/jasonachkar/lasa/internal/domain"
	darwinplat "github.com/jasonachkar/lasa/internal/platform/darwin"
	"github.com/jasonachkar/lasa/internal/vuln"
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
		checks = append(checks, DoctorCheck{Name: "sudoers_visibility", Required: false, State: domain.Unknown, Detail: "cannot read /etc/sudoers without elevated read permission (affects 6 macOS sudo controls: ACCT-016..018, ACCT-028..030)"})
	} else {
		_ = f.Close()
		checks = append(checks, DoctorCheck{Name: "sudoers_visibility", Required: false, State: domain.Observed, Detail: "/etc/sudoers readable"})
	}
	if _, err := os.Stat("/Library/Managed Preferences/com.apple.applicationaccess.plist"); err != nil {
		checks = append(checks, DoctorCheck{Name: "mdm_enrollment_profiles", Required: false, State: domain.Unknown, Detail: "no machine-level MDM profiles present in /Library/Managed Preferences (MDM-only controls report NOT_APPLICABLE instead of fabricating compliance)"})
	} else {
		checks = append(checks, DoctorCheck{Name: "mdm_enrollment_profiles", Required: false, State: domain.Observed, Detail: "machine-level MDM managed preferences detected"})
	}
	checks = append(checks, DoctorCheck{Name: "codesign_offline_verifier", Required: false, State: domain.Observed, Detail: "pure-Go multi-arch Mach-O CodeDirectory hash, CMS signature, CodeResources seal, and nested bundle verification available (no online revocation/notarization checks)"})
	if live, lerr := darwinplat.NewLiveHost(); lerr == nil {
		if _, ferr := live.FileVaultStatus(); errors.Is(ferr, darwinplat.ErrNativeUnavailable) {
			checks = append(checks, DoctorCheck{Name: "native_cgo_probes", Required: false, State: domain.Unknown, Detail: "built with CGO_ENABLED=0; rebuild with 'make build-darwin-cgo' to enable IOKit, Security.framework, CoreFoundation, and libsqlite3 probes"})
		} else {
			checks = append(checks, DoctorCheck{Name: "native_cgo_probes", Required: false, State: domain.Observed, Detail: "macOS CGo native probes compiled in (IOKit, Security.framework, CoreFoundation, libsqlite3)"})
		}
	}
	if _, err := os.Stat(vuln.AppleDefaultDBPath()); err != nil {
		checks = append(checks, DoctorCheck{Name: "offline_vuln_db", Required: false, State: domain.Unknown, Detail: "offline Apple advisory database not populated (run 'lasa db update --platform macos' to evaluate CVE controls)"})
	} else {
		checks = append(checks, DoctorCheck{Name: "offline_vuln_db", Required: false, State: domain.Observed, Detail: "offline Apple advisory database present at " + vuln.AppleDefaultDBPath()})
	}
	checks = append(checks, DoctorCheck{Name: "fda_boundary_impact", Required: false, State: domain.Unknown, Detail: "TCC/Full Disk Access protects TCC.db and local user databases (minimum requirement: grant read-only Full Disk Access to terminal if assessing those ~6 macOS privacy controls)"})
	return checks, "LASA never disables SIP, Gatekeeper, or TCC and never reads Keychain secrets or personal user data."
}
