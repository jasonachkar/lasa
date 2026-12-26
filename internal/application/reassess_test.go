package application

import (
	"testing"
	"time"

	"github.com/jasonachkar/lasa/internal/domain"
)

func TestMergeTargetedReassessmentPreservesNonTargetsAndTracksDelta(t *testing.T) {
	now := time.Now().UTC()
	prev := domain.Snapshot{
		ScanID: "s-prev",
		Host:   domain.Host{ID: "h1", OS: "darwin"},
		ControlResults: []domain.ControlResult{
			{ID: "C-PASS", Status: domain.ControlPass, Domain: "d1"},
			{ID: "C-UNK", Status: domain.ControlUnknown, Domain: "d1", ReasonCode: domain.ReasonMissingEvidence},
			{ID: "C-KEEP-UNK", Status: domain.ControlUnknown, Domain: "d2", ReasonCode: domain.ReasonPermissionDenied},
		},
		Assessment: &domain.BaselineAssessment{Baseline: "macos-developer", TotalControls: 3, Passed: 1, Unknown: 2, Verdict: domain.VerdictInconclusive},
		Completed:  now.Add(-time.Hour),
	}
	fresh := domain.Snapshot{
		ScanID: "s-fresh",
		Host:   domain.Host{ID: "h1", OS: "darwin"},
		ControlResults: []domain.ControlResult{
			{ID: "C-PASS", Status: domain.ControlFail, Domain: "d1"}, // NOT targeted -> must remain PASS
			{ID: "C-UNK", Status: domain.ControlPass, Domain: "d1"},  // Targeted -> resolved!
			{ID: "C-KEEP-UNK", Status: domain.ControlPass, Domain: "d2"},
		},
		Completed: now,
	}
	res := MergeTargetedReassessment(prev, fresh, map[string]bool{"C-UNK": true}, "")
	if res.TargetedCount != 1 || res.ResolvedCount != 1 {
		t.Fatalf("unexpected delta: targeted=%d resolved=%d", res.TargetedCount, res.ResolvedCount)
	}
	byID := map[string]domain.ControlStatus{}
	for _, r := range res.Snapshot.ControlResults {
		byID[r.ID] = r.Status
	}
	if byID["C-PASS"] != domain.ControlPass || byID["C-UNK"] != domain.ControlPass || byID["C-KEEP-UNK"] != domain.ControlUnknown {
		t.Fatalf("unexpected merged statuses: %+v", byID)
	}
	if res.Snapshot.Assessment.Passed != 2 || res.Snapshot.Assessment.Unknown != 1 {
		t.Fatalf("unexpected recomputed summary: %+v", res.Snapshot.Assessment)
	}
}
