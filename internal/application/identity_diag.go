//go:build darwin || windows

package application

import "github.com/jasonachkar/lasa/internal/domain"

func identityUnavailable() domain.Diagnostic {
	return domain.Diagnostic{Code: "HOST_IDENTITY_UNAVAILABLE", Component: "host", Operation: "read_identity", Target: "installation", Cause: "Stable local identity unavailable", Impact: "Only this scan can be identified. Reassessment is unavailable.", Remediation: "Check local platform identity access and collect a new full report.", Recoverable: true}
}
