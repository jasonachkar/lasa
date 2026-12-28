package assessment

import (
	"strings"

	"github.com/jasonachkar/lasa/internal/domain"
)

// UnknownCategory distinguishes why a control remained inconclusive.
// These labels are diagnostic only; they never convert UNKNOWN into PASS.
type UnknownCategory string

const (
	UnknownUnsupportedFeature UnknownCategory = "unsupported_platform_feature"
	UnknownMissingPermission  UnknownCategory = "missing_permissions"
	UnknownMissingApplication UnknownCategory = "missing_application"
	UnknownMissingIntegration UnknownCategory = "missing_integration"
	UnknownExpiredEvidence    UnknownCategory = "expired_evidence"
	UnknownCollectorDefect    UnknownCategory = "collector_defect"
	UnknownMalformedEvidence  UnknownCategory = "malformed_evidence"
	UnknownInsufficientVis    UnknownCategory = "insufficient_visibility"
	UnknownNotApplicable      UnknownCategory = "genuine_non_applicability"
)

// ClassifyUnknown maps a control result onto one diagnostic category.
func ClassifyUnknown(r domain.ControlResult) UnknownCategory {
	if r.Status == domain.ControlNotApplicable {
		return UnknownNotApplicable
	}
	switch r.ReasonCode {
	case domain.ReasonUnsupportedPlatform, domain.ReasonUnsupportedKernel, domain.ReasonAPIUnavailable:
		return UnknownUnsupportedFeature
	case domain.ReasonPermissionDenied, domain.ReasonProtectedResource:
		return UnknownMissingPermission
	case domain.ReasonStaleEvidence:
		return UnknownExpiredEvidence
	case domain.ReasonParseError, domain.ReasonIntegrityFailure, domain.ReasonConflictingEvidence:
		return UnknownMalformedEvidence
	case domain.ReasonNotApplicable:
		return UnknownNotApplicable
	}
	text := strings.ToLower(r.Reason + " " + strings.Join(r.Limitations, " "))
	switch {
	case strings.Contains(text, "integration") || strings.Contains(text, "enroll"):
		return UnknownMissingIntegration
	case strings.Contains(text, "not installed") || strings.Contains(text, "missing application") || strings.Contains(text, "binary not found"):
		return UnknownMissingApplication
	case strings.Contains(text, "collector") && strings.Contains(text, "defect"):
		return UnknownCollectorDefect
	}
	if r.ReasonCode == domain.ReasonMissingEvidence || r.ReasonCode == domain.ReasonPartialEvidence || r.ReasonCode == domain.ReasonIncomplete || r.ReasonCode == domain.ReasonBudgetExhausted {
		return UnknownInsufficientVis
	}
	if r.Status == domain.ControlUnknown || r.Status == domain.ControlError {
		return UnknownInsufficientVis
	}
	return UnknownInsufficientVis
}

// SummarizeUnknowns counts UNKNOWN, ERROR and NOT_APPLICABLE results by category.
func SummarizeUnknowns(results []domain.ControlResult) map[UnknownCategory]int {
	out := map[UnknownCategory]int{}
	for _, r := range results {
		switch r.Status {
		case domain.ControlUnknown, domain.ControlError, domain.ControlNotApplicable:
			out[ClassifyUnknown(r)]++
		}
	}
	return out
}
