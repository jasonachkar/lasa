// Package platform defines narrow, cross-platform architectural contracts
// separating shared security intelligence infrastructure from native
// operating-system-specific collection engines.
//
// Currently ONLY Linux (amd64, arm64) native host scanning is implemented and
// supported. Windows and macOS native collectors are explicitly unimplemented;
// offline report consumption, validation, policy checking, and diffing are
// portable across operating systems.
package platform

import "runtime"

// OS identifies a target operating-system family.
type OS string

const (
	OSLinux   OS = "linux"
	OSWindows OS = "windows" // Planned; native scanning NOT yet implemented
	OSDarwin  OS = "darwin"  // Planned; native scanning NOT yet implemented
)

// Descriptor summarizes the local execution host's platform identity and
// explicitly separates native host scanning support from portable offline
// report analysis capabilities.
type Descriptor struct {
	OS                     OS       `json:"os"`
	Arch                   string   `json:"arch"`
	NativeScanSupported    bool     `json:"native_scan_supported"`
	OfflineReportSupported bool     `json:"offline_report_supported"`
	SupportedScanPlatforms []string `json:"supported_scan_platforms"`
	UnsupportedReason      string   `json:"unsupported_reason,omitempty"`
}

// Current returns the Descriptor for the current Go runtime environment.
func Current() Descriptor {
	d := Descriptor{
		OS:                     OS(runtime.GOOS),
		Arch:                   runtime.GOARCH,
		OfflineReportSupported: true,
		SupportedScanPlatforms: []string{"linux/amd64", "linux/arm64"},
	}
	if runtime.GOOS == "linux" && (runtime.GOARCH == "amd64" || runtime.GOARCH == "arm64") {
		d.NativeScanSupported = true
		return d
	}
	d.UnsupportedReason = "Native host scanning is currently supported on Linux (amd64, arm64) only; offline report viewing, validation, diffing, policy checks, and remediation simulation are available on this platform."
	return d
}
