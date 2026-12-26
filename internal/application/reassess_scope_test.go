package application

import (
	"github.com/jasonachkar/lasa/internal/config"
	"github.com/jasonachkar/lasa/internal/domain"
	"github.com/jasonachkar/lasa/internal/rules"
	"testing"
	"time"
)

func TestRefreshChangedResourceCannotResolveOriginal(t *testing.T) {
	prev, eng, _, _ := refreshFixture()
	for i := range prev.ControlResults {
		c := &prev.ControlResults[i]
		if c.ID == "LASA-KRN-001" {
			c.ResourceOutcomes = []domain.ResourceOutcome{{ResourceID: "other-resource", ResourceType: "process", Status: domain.ControlUnknown}}
			c.Status = domain.ControlUnknown
		}
	}
	result, err := refreshOne(prev, eng)
	if err != nil {
		t.Fatalf("a disappeared resource should leave an explicit inconclusive result: %v", err)
	}
	for _, c := range result.Snapshot.ControlResults {
		if c.ID == "LASA-KRN-001" && (c.Status != domain.ControlUnknown || c.ReasonCode != "RESOURCE_DISAPPEARED" || c.Reassessment == nil || c.Reassessment.UpdatedStatus != domain.ControlUnknown || result.ResolvedCount != 0) {
			t.Fatalf("unrelated resource resolved original: %+v", c)
		}
	}
}

func TestReassessRejectsIncompatibleCollectorAndHistoricalWindow(t *testing.T) {
	for name, mutate := range map[string]func(*domain.Snapshot){
		"version":   func(s *domain.Snapshot) { s.Coverage[0].Version = "unsupported" },
		"window":    func(s *domain.Snapshot) { s.Observations[0].At = s.Completed.Add(-time.Hour) },
		"collector": func(s *domain.Snapshot) { s.Observations[0].Collector = "filesystem" },
	} {
		t.Run(name, func(t *testing.T) {
			prev, eng, _, _ := refreshFixture()
			mutate(&prev)
			if _, err := refreshOne(prev, eng); err == nil {
				t.Error("untrusted historical collector or time accepted")
			}
		})
	}
}

func TestReassessmentRejectsNarrowerRootsAndRules(t *testing.T) {
	_, eng, k, _ := refreshFixture()
	cfg := config.Default()
	s, err := eng.Scan(t.Context(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	k.calls.Store(0)
	cfg.Roots = []string{"/etc"}
	if _, err := ReassessControls(t.Context(), s, eng, cfg, ReassessOptions{ControlIDs: []string{"LASA-KRN-001"}}); err == nil || k.calls.Load() != 0 {
		t.Error("changed scope accepted")
	}
	eng.Rules = []rules.Rule{{ID: "changed"}}
	if _, err := refreshOne(s, eng); err == nil || k.calls.Load() != 0 {
		t.Error("changed rule pack accepted")
	}
}
