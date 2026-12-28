package netsec

import (
	"testing"
	"time"

	"github.com/jasonachkar/lasa/internal/domain"
)

func TestCoverageIncludesFailuresToAssessAndScopesEveryAggregate(t *testing.T) {
	now := time.Now().UTC()
	env := CombineOfflineReports([]domain.Snapshot{
		{Completed: now, Host: domain.Host{ID: "a", OS: "linux"}, ControlResults: []domain.ControlResult{{Status: domain.ControlPass, Severity: "high"}, {Status: domain.ControlError, Severity: "high"}, {Status: domain.ControlNotAssessed, Severity: "medium"}, {Status: domain.ControlNotApplicable, Severity: "medium"}}},
		{Completed: now, Host: domain.Host{ID: "b", OS: "windows"}, Assessment: &domain.BaselineAssessment{TotalControls: 2, NotAssessed: 1, Unknown: 1}},
	}, nil, now)
	env.SegmentationFindings = []SegmentationFinding{{RuleID: "LASA-XNET-SEG-0002", Severity: "critical", AssetIDs: []string{"host:b"}}}
	if got := SummarizePosture(env, PostureFilter{}); got.ConclusiveCoveragePct != 20 {
		t.Errorf("unresolved outcomes removed from denominator: %v", got.ConclusiveCoveragePct)
	}
	if got := SummarizePosture(env, PostureFilter{OSFamily: "linux", Severity: "high"}); got.TotalAssets != 1 || got.HostControlsPassed != 1 || got.HostControlsUnknown != 0 || got.ConclusiveCoveragePct != 50 || got.SegmentationCritical != 0 {
		t.Errorf("mixed filtered scope: %+v", got)
	}
}
func TestFilteredCrossAssetResultsDoNotInheritFullInventory(t *testing.T) {
	env := Environment{Assets: []Asset{{ID: "server", Class: AssetLinuxServer}, {ID: "router", Class: AssetRouter}}, CrossAssetResults: []CrossAssetResult{{ControlID: "LASA-XNET-TRUST-0001", Status: domain.ControlPass, AssetIDs: []string{"server"}}}}
	for _, r := range FilterEnvironment(env, PostureFilter{Class: AssetRouter}).CrossAssetResults {
		if r.Status == domain.ControlPass {
			t.Error("filtered view retained an out-of-scope assurance")
		}
	}
}

func TestControlFiltersLimitCrossAssetOutcomesAndRisk(t *testing.T) {
	env := CombineOfflineReports(nil, nil, time.Now().UTC())
	env.SegmentationFindings = []SegmentationFinding{{RuleID: "LASA-XNET-SEG-0001", Severity: "high"}}
	v := FilterEnvironment(env, PostureFilter{Outcome: "pass"})
	if len(v.CrossAssetResults) > 0 || len(v.SegmentationFindings) > 0 || SummarizePosture(v, PostureFilter{}).RiskPrioritizationIdx != 0 {
		t.Error("PASS view included unknown outcomes or segmentation risk")
	}
}
