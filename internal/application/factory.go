package application

import (
	"github.com/jasonachkar/lasa/internal/config"
	"github.com/jasonachkar/lasa/internal/domain"
	"github.com/jasonachkar/lasa/internal/rules"
)

// DefaultEngine returns the native read-only scanning Engine for the current
// operating system (Linux, Windows, or macOS).
func DefaultEngine(c config.Config, pack []rules.Rule) (Engine, error) {
	return platformEngine(c, pack)
}
func identityUnavailable() domain.Diagnostic {
	return domain.Diagnostic{Code: "HOST_IDENTITY_UNAVAILABLE", Component: "host", Operation: "read_identity", Target: "installation", Cause: "Stable local identity unavailable", Impact: "Only this scan can be identified. Reassessment is unavailable.", Remediation: "Check local platform identity access and collect a new full report.", Recoverable: true}
}
