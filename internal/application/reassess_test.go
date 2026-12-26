package application

import (
	"testing"

	"github.com/jasonachkar/lasa/internal/domain"
)

func TestMergeTargetedReassessmentPreservesNonTargetsAndTracksDelta(t *testing.T) {
	prev, engine, _, _ := refreshFixture()
	initial := make(map[string]domain.ControlStatus)
	for i := range prev.ControlResults {
		c := &prev.ControlResults[i]
		if c.ID == "LASA-KRN-001" {
			c.Status = domain.ControlUnknown
			c.ReasonCode = domain.ReasonMissingEvidence
		}
		initial[c.ID] = c.Status
	}
	prev.Assessment.Failed--
	prev.Assessment.Unknown++
	r, err := refreshOne(prev, engine)
	if err != nil {
		t.Fatal(err)
	}
	if r.TargetedCount != 1 || r.ResolvedCount != 1 {
		t.Fatalf("unexpected delta: targeted=%d resolved=%d", r.TargetedCount, r.ResolvedCount)
	}
	for _, c := range r.Snapshot.ControlResults {
		if c.ID != "LASA-KRN-001" {
			if c.Status != initial[c.ID] || c.Reassessment != nil {
				t.Fatalf("changed non-target %s", c.ID)
			}
			continue
		}
		receipt := c.Reassessment
		if c.Status != domain.ControlPass || receipt == nil || receipt.PreviousStatus != domain.ControlUnknown || receipt.UpdatedStatus != domain.ControlPass || receipt.Profile != "standard" || receipt.BootID != "reboot" || !receipt.OriginalAt.Equal(prev.Completed) || !receipt.LatestAt.Equal(r.CompletedAt) || len(receipt.EvidenceIDs) != 1 || len(receipt.ResourceIDs) != 1 || receipt.ResourceIDs[0] != prev.Host.ID || len(receipt.Collectors) != 2 || receipt.Collectors[0].ID != "kernel" || receipt.Collectors[0].Version != "1" {
			t.Fatal("missing or incomplete control provenance")
		}
	}
	if r.Snapshot.Assessment.Passed != prev.Assessment.Passed+1 || r.Snapshot.Assessment.Unknown != prev.Assessment.Unknown-1 {
		t.Fatal("incorrect reassessment summary")
	}
}
