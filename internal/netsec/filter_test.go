package netsec

import (
	"testing"
	"time"

	"github.com/jasonachkar/lasa/internal/domain"
)

func TestFilterEnvironmentKeepsStatisticsConsistent(t *testing.T) {
	now := time.Now().UTC()
	env := Environment{
		GeneratedAt: now,
		Assets: []Asset{
			{ID: "r1", Class: AssetRouter, Enrollment: EnrollmentEnrolled, Segments: []string{"mgmt"}},
			{ID: "p1", Class: AssetPrinter, Enrollment: EnrollmentUnverified, Segments: []string{"iot"}, Stale: true},
		},
		DeviceResults: []DeviceControlResult{
			{AssetID: "r1", ControlID: "LASA-NET-RTR-0001", Severity: "high", Status: domain.ControlFail},
			{AssetID: "p1", ControlID: "LASA-DEV-PRN-0001", Severity: "medium", Status: domain.ControlUnknown},
		},
		SegmentationFindings: []SegmentationFinding{
			{RuleID: "LASA-XNET-SEG-0001", Severity: "high", AssetIDs: []string{"p1"}},
			{RuleID: "LASA-XNET-SEG-0002", Severity: "critical", AssetIDs: []string{"r1"}},
		},
	}
	got := FilterEnvironment(env, PostureFilter{Class: AssetRouter, Enrollment: EnrollmentEnrolled})
	if len(got.Assets) != 1 || got.Assets[0].ID != "r1" {
		t.Fatalf("class/enrollment filter failed: %+v", got.Assets)
	}
	sum := SummarizePosture(got, PostureFilter{})
	if sum.TotalAssets != 1 || sum.DeviceControlsFailed != 1 || sum.SegmentationCritical != 1 || sum.SegmentationHigh != 0 {
		t.Fatalf("filtered posture mixed excluded assets: %+v", sum)
	}
}
