package assessment

import (
	"testing"

	"github.com/jasonachkar/lasa/internal/domain"
)

func TestClassifyUnknownCategories(t *testing.T) {
	cases := []struct {
		name string
		in   domain.ControlResult
		want UnknownCategory
	}{
		{"permission", domain.ControlResult{Status: domain.ControlUnknown, ReasonCode: domain.ReasonPermissionDenied}, UnknownMissingPermission},
		{"protected", domain.ControlResult{Status: domain.ControlUnknown, ReasonCode: domain.ReasonProtectedResource}, UnknownMissingPermission},
		{"unsupported", domain.ControlResult{Status: domain.ControlUnknown, ReasonCode: domain.ReasonUnsupportedPlatform}, UnknownUnsupportedFeature},
		{"stale", domain.ControlResult{Status: domain.ControlUnknown, ReasonCode: domain.ReasonStaleEvidence}, UnknownExpiredEvidence},
		{"malformed", domain.ControlResult{Status: domain.ControlUnknown, ReasonCode: domain.ReasonParseError}, UnknownMalformedEvidence},
		{"partial", domain.ControlResult{Status: domain.ControlUnknown, ReasonCode: domain.ReasonPartialEvidence}, UnknownInsufficientVis},
		{"na", domain.ControlResult{Status: domain.ControlNotApplicable, ReasonCode: domain.ReasonNotApplicable}, UnknownNotApplicable},
		{"app", domain.ControlResult{Status: domain.ControlUnknown, Reason: "required application is not installed"}, UnknownMissingApplication},
		{"integration", domain.ControlResult{Status: domain.ControlUnknown, Reason: "missing authorized device integration"}, UnknownMissingIntegration},
	}
	for _, tc := range cases {
		if got := ClassifyUnknown(tc.in); got != tc.want {
			t.Errorf("%s: got %s want %s", tc.name, got, tc.want)
		}
	}
	sum := SummarizeUnknowns([]domain.ControlResult{
		{Status: domain.ControlUnknown, ReasonCode: domain.ReasonPermissionDenied},
		{Status: domain.ControlPass},
		{Status: domain.ControlNotApplicable, ReasonCode: domain.ReasonNotApplicable},
	})
	if sum[UnknownMissingPermission] != 1 || sum[UnknownNotApplicable] != 1 {
		t.Fatalf("unexpected summary: %+v", sum)
	}
}
