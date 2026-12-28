package application

import (
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/jasonachkar/lasa/internal/config"
	"github.com/jasonachkar/lasa/internal/domain"
	"github.com/jasonachkar/lasa/internal/rules"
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

func TestRepeatedRefreshRequiresOriginalResource(t *testing.T) {
	prev, eng, _, _ := refreshFixture()
	for i := range prev.ControlResults {
		c := &prev.ControlResults[i]
		if c.ID == "LASA-KRN-001" {
			c.ResourceOutcomes = []domain.ResourceOutcome{{ResourceID: "original", ResourceType: "process", Status: domain.ControlFail}}
		}
	}
	for range 3 {
		r, err := refreshOne(prev, eng)
		if err != nil {
			t.Fatal(err)
		}
		for _, c := range r.Snapshot.ControlResults {
			if c.ID == "LASA-KRN-001" && (c.Status != domain.ControlUnknown || c.ReasonCode != domain.ReasonResourceDisappeared || c.Reassessment == nil || !slices.Contains(c.Reassessment.ResourceIDs, "original") || r.ResolvedCount != 0) {
				t.Fatal("retry silently resolved an unrelated resource")
			}
		}
		prev = r.Snapshot
	}
}

func TestReassessRejectsIncompatibleCollectorAndHistoricalWindow(t *testing.T) {
	for name, mutate := range map[string]func(*domain.Snapshot){
		"version":           func(s *domain.Snapshot) { s.Coverage[0].Version = "unsupported" },
		"missing source":    func(s *domain.Snapshot) { s.Coverage = nil },
		"duplicate source":  func(s *domain.Snapshot) { s.Coverage = append(s.Coverage, s.Coverage[0]) },
		"source chronology": func(s *domain.Snapshot) { s.Coverage[0].Completed = s.Started },
		"wrong evidence OS": func(s *domain.Snapshot) { s.Observations[0].OSScope = "windows" },
		"window":            func(s *domain.Snapshot) { s.Observations[0].At = s.Completed.Add(-time.Hour) },
		"collector":         func(s *domain.Snapshot) { s.Observations[0].Collector = "filesystem" },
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

func TestRefreshSharedObservationKeepsOriginalClockAfterReversion(t *testing.T) {
	now := time.Now().UTC()
	a := domain.Fact("machine", "posture", "A", "fixture", "kernel", domain.Observed, now.Add(-3*time.Hour))
	b := domain.Fact("machine", "posture", "B", "fixture", "kernel", domain.Observed, now.Add(-time.Hour))
	reverted := a
	reverted.At = now
	prev := domain.Snapshot{Observations: []domain.Observation{b}, HistoricalObservations: []domain.Observation{a}}
	r := refreshEvidence{current: map[string]domain.Observation{a.ID: reverted}, selected: map[string]bool{a.ID: true}, untouched: map[string]bool{a.ID: true}}
	var after domain.Snapshot
	if err := r.mergeObservations(prev, &after); err != nil {
		t.Fatal(err)
	}
	if len(after.Observations) != 1 || len(after.HistoricalObservations) != 0 || after.Observations[0].ID != a.ID || !after.Observations[0].At.Equal(a.At) {
		t.Fatal("freshened original evidence still used by an unselected control")
	}
}

func TestRefreshBlocksDependencyAliasing(t *testing.T) {
	prev, eng, _, _ := refreshFixture()
	for i := range prev.ControlResults {
		if prev.ControlResults[i].ID == "LASA-KRN-001" {
			continue
		}
		if len(prev.ControlResults[i].Evidence) > 0 {
			prev.ControlResults[i].Evidence = []string{prev.Observations[1].ID}
		}
	}
	prev.Observations[1].Evidence = []string{prev.Observations[0].ID}
	if _, err := refreshOne(prev, eng); err == nil || !strings.Contains(err.Error(), "depends on superseded evidence") {
		t.Errorf("expected an explicit request for a full scan, got %v", err)
	}
}
