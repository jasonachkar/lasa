//go:build !linux && !darwin && !windows

package cli

import (
	"runtime"

	"github.com/jasonachkar/lasa/internal/domain"
)

func collectPlatformDoctorChecks() ([]DoctorCheck, string) {
	return []DoctorCheck{
		{Name: "platform", Required: true, State: domain.NotApplicable, Detail: runtime.GOOS + "/" + runtime.GOARCH + " (offline report consumption only)"},
	}, "Native host scanning is supported on Linux, Windows, and macOS."
}
