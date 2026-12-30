package assessment

import (
	"strings"
	"testing"
	"time"

	"github.com/jasonachkar/lasa/internal/domain"
)

func baseResolutionFixture() (*domain.Snapshot, time.Time, time.Time) {
	start := time.Date(2026, 4, 1, 10, 0, 0, 0, time.UTC)
	end := start.Add(10 * time.Second)
	obs := domain.Observation{
		ID:           "obs-1",
		Subject:      "host-1",
		Key:          "sysctl.kptr_restrict",
		Value:        "2",
		State:        domain.Observed,
		Collector:    "sysctl",
		At:           start.Add(5 * time.Second),
		Integrity:    "verified",
		Completeness: "complete",
		Freshness:    "fresh",
	}
	ctrl := domain.ControlResult{
		ID:        "LASA-001",
		Version:   "1",
		Status:    domain.ControlPass,
		Expected:  "kptr_restrict == 2",
		Evidence:  []string{"obs-1"},
		Assurance: domain.AssuranceRuntimeObserved,
	}
	snap := &domain.Snapshot{
		Host:                  domain.Host{ID: "host-1", OS: "linux", Architecture: "amd64"},
		Profile:               "standard",
		CollectionFingerprint: "fp-1",
		Started:               start,
		Completed:             end,
		Observations:          []domain.Observation{obs},
		ControlResults:        []domain.ControlResult{ctrl},
		Coverage: []domain.Coverage{
			{Collector: "sysctl", Version: "1.0", Started: start, Completed: end, Complete: true},
		},
		Assessment: &domain.BaselineAssessment{
			Baseline:                 "server",
			PolicyFingerprintVersion: "1",
			PolicyFingerprint:        "pf-1",
		},
	}
	return snap, start, end
}

func TestResolutionIndexValidAndConflicts(t *testing.T) {
	snap, _, end := baseResolutionFixture()
	idx := NewResolutionIndex(snap)

	c := idx.Control("LASA-001")
	if c == nil {
		t.Fatal("expected control LASA-001 in index")
	}
	if reason := idx.ControlProblem(*c); reason != "" {
		t.Fatalf("unexpected ControlProblem: %s", reason)
	}
	if reason := idx.EvaluationProblem([]string{"obs-1"}); reason != "" {
		t.Fatalf("unexpected EvaluationProblem: %s", reason)
	}
	if got := AssessmentTime(snap, c); !got.Equal(end) {
		t.Fatalf("AssessmentTime = %v, want %v", got, end)
	}

	// Scope matching.
	sameSnap, _, _ := baseResolutionFixture()
	if !idx.ScopeMatches(NewResolutionIndex(sameSnap)) {
		t.Fatal("identical snapshots should have matching scope")
	}
	diffSnap, _, _ := baseResolutionFixture()
	diffSnap.Assessment.Baseline = "workstation"
	if idx.ScopeMatches(NewResolutionIndex(diffSnap)) {
		t.Fatal("different baseline must not match scope")
	}

	// Conflicting observation on same (Subject, ResourceID, Key, Namespace).
	conflictSnap, _, _ := baseResolutionFixture()
	obs2 := conflictSnap.Observations[0]
	obs2.ID = "obs-2"
	obs2.Value = "0"
	conflictSnap.Observations = append(conflictSnap.Observations, obs2)
	cIdx := NewResolutionIndex(conflictSnap)
	if reason := cIdx.ControlProblem(conflictSnap.ControlResults[0]); !strings.Contains(reason, "missing or ambiguous") {
		t.Fatalf("expected ambiguous error on conflicting observation, got %q", reason)
	}
	if binding := cIdx.ControlBinding(conflictSnap.ControlResults[0]); binding != "" {
		t.Fatalf("expected empty ControlBinding on ambiguous observation, got %q", binding)
	}

	// Duplicate observation ID invalidates both entries.
	dupObsSnap, _, _ := baseResolutionFixture()
	dupObsSnap.Observations = append(dupObsSnap.Observations, dupObsSnap.Observations[0])
	if reason := NewResolutionIndex(dupObsSnap).ControlProblem(dupObsSnap.ControlResults[0]); !strings.Contains(reason, "missing or ambiguous") {
		t.Fatalf("expected ambiguous error on duplicate observation ID, got %q", reason)
	}

	// Duplicate control ID invalidates Control() lookup.
	dupCtrlSnap, _, _ := baseResolutionFixture()
	dupCtrlSnap.ControlResults = append(dupCtrlSnap.ControlResults, dupCtrlSnap.ControlResults[0])
	dcIdx := NewResolutionIndex(dupCtrlSnap)
	if dcIdx.Control("LASA-001") != nil {
		t.Fatal("expected nil Control on duplicate control ID")
	}
	if reason := dcIdx.ControlProblem(dupCtrlSnap.ControlResults[0]); !strings.Contains(reason, "missing or duplicate") {
		t.Fatalf("expected duplicate control error, got %q", reason)
	}

	// Duplicate collector coverage marks collector incomplete.
	dupCovSnap, _, _ := baseResolutionFixture()
	dupCovSnap.Coverage = append(dupCovSnap.Coverage, dupCovSnap.Coverage[0])
	if reason := NewResolutionIndex(dupCovSnap).ControlProblem(dupCovSnap.ControlResults[0]); !strings.Contains(reason, "incomplete") {
		t.Fatalf("expected incomplete collector error on duplicate coverage, got %q", reason)
	}
}

func TestResolutionIndexControlBinding(t *testing.T) {
	snap, _, end := baseResolutionFixture()
	base := NewResolutionIndex(snap).ControlBinding(snap.ControlResults[0])
	if base == "" {
		t.Fatal("expected non-empty binding")
	}
	if again := NewResolutionIndex(snap).ControlBinding(snap.ControlResults[0]); again != base {
		t.Fatal("binding must be deterministic")
	}

	// Changing Expected changes binding.
	s1, _, _ := baseResolutionFixture()
	s1.ControlResults[0].Expected = "kptr_restrict >= 1"
	if NewResolutionIndex(s1).ControlBinding(s1.ControlResults[0]) == base {
		t.Error("expected binding to change with Expected")
	}

	// Changing control Version changes binding.
	s2, _, _ := baseResolutionFixture()
	s2.ControlResults[0].Version = "2"
	if NewResolutionIndex(s2).ControlBinding(s2.ControlResults[0]) == base {
		t.Error("expected binding to change with control Version")
	}

	// Changing collector Version changes binding.
	s3, _, _ := baseResolutionFixture()
	s3.Coverage[0].Version = "2.0"
	if NewResolutionIndex(s3).ControlBinding(s3.ControlResults[0]) == base {
		t.Error("expected binding to change with collector Version")
	}

	// Adding ResourceOutcomes changes binding.
	s4, _, _ := baseResolutionFixture()
	s4.ControlResults[0].ResourceOutcomes = []domain.ResourceOutcome{
		{ResourceID: "res-1", ResourceType: "file", Status: domain.ControlPass, Evidence: []string{"obs-1"}},
	}
	if NewResolutionIndex(s4).ControlBinding(s4.ControlResults[0]) == base {
		t.Error("expected binding to change with ResourceOutcomes")
	}

	// Reassessment collector version overrides snapshot coverage version.
	s5, _, _ := baseResolutionFixture()
	s5.ControlResults[0].Reassessment = &domain.Reassessment{
		LatestAt:      end.Add(time.Minute),
		Profile:       "standard",
		UpdatedStatus: domain.ControlPass,
		Collectors:    []domain.CollectorReceipt{{ID: "sysctl", Version: "3.0", Complete: true, Completed: end.Add(time.Minute)}},
	}
	if NewResolutionIndex(s5).ControlBinding(s5.ControlResults[0]) == base {
		t.Error("expected binding to change with Reassessment collector version")
	}
}

func TestResolutionIndexControlProblemRejections(t *testing.T) {
	cases := []struct {
		name   string
		mutate func(*domain.Snapshot, time.Time, time.Time)
		want   string
	}{
		{"fail status", func(s *domain.Snapshot, _, _ time.Time) { s.ControlResults[0].Status = domain.ControlFail }, "current control result"},
		{"unknown status", func(s *domain.Snapshot, _, _ time.Time) { s.ControlResults[0].Status = domain.ControlUnknown }, "current control result"},
		{"insufficient assurance", func(s *domain.Snapshot, _, _ time.Time) {
			s.ControlResults[0].RequiredAssurance = domain.AssuranceKernelEnforced
			s.ControlResults[0].Assurance = domain.AssuranceDeclaredConfig
		}, "insufficient assurance"},
		{"truncated resource coverage", func(s *domain.Snapshot, _, _ time.Time) {
			s.ControlResults[0].ResourceCoverage = &domain.ResourceCoverage{Truncated: true}
		}, "resource coverage is incomplete"},
		{"omitted resource coverage", func(s *domain.Snapshot, _, _ time.Time) {
			s.ControlResults[0].ResourceCoverage = &domain.ResourceCoverage{Omitted: 1}
		}, "resource coverage is incomplete"},
		{"under-evaluated coverage", func(s *domain.Snapshot, _, _ time.Time) {
			s.ControlResults[0].ResourceCoverage = &domain.ResourceCoverage{Applicable: 2, Evaluated: 1}
		}, "resource coverage is incomplete"},
		{"empty evidence", func(s *domain.Snapshot, _, _ time.Time) {
			s.ControlResults[0].Evidence = nil
		}, "no attributable evidence"},
		{"empty resource id", func(s *domain.Snapshot, _, _ time.Time) {
			s.ControlResults[0].ResourceOutcomes = []domain.ResourceOutcome{{Status: domain.ControlPass, Evidence: []string{"obs-1"}}}
		}, "resource identity or outcome is incomplete"},
		{"duplicate resource id", func(s *domain.Snapshot, _, _ time.Time) {
			s.ControlResults[0].ResourceOutcomes = []domain.ResourceOutcome{
				{ResourceID: "host-1", Status: domain.ControlPass, Evidence: []string{"obs-1"}},
			}
		}, "resource identity or outcome is incomplete"},
		{"failing resource outcome", func(s *domain.Snapshot, _, _ time.Time) {
			s.ControlResults[0].ResourceOutcomes = []domain.ResourceOutcome{
				{ResourceID: "res-1", Status: domain.ControlFail, Evidence: []string{"obs-1"}},
			}
		}, "resource identity or outcome is incomplete"},
		{"resource outcome missing evidence", func(s *domain.Snapshot, _, _ time.Time) {
			s.ControlResults[0].ResourceOutcomes = []domain.ResourceOutcome{
				{ResourceID: "res-1", Status: domain.ControlPass},
			}
		}, "resource identity or outcome is incomplete"},
		{"reassessment wrong status", func(s *domain.Snapshot, _, end time.Time) {
			s.ControlResults[0].Reassessment = &domain.Reassessment{
				UpdatedStatus: domain.ControlFail, Profile: "standard", LatestAt: end.Add(time.Minute),
			}
		}, "refresh provenance"},
		{"reassessment wrong profile", func(s *domain.Snapshot, _, end time.Time) {
			s.ControlResults[0].Reassessment = &domain.Reassessment{
				UpdatedStatus: domain.ControlPass, Profile: "deep", LatestAt: end.Add(time.Minute),
			}
		}, "refresh provenance"},
		{"reassessment stale latestAt", func(s *domain.Snapshot, _, end time.Time) {
			s.ControlResults[0].Reassessment = &domain.Reassessment{
				UpdatedStatus: domain.ControlPass, Profile: "standard", LatestAt: end,
			}
		}, "refresh provenance"},
		{"reassessment future collector", func(s *domain.Snapshot, _, end time.Time) {
			s.ControlResults[0].Reassessment = &domain.Reassessment{
				UpdatedStatus: domain.ControlPass, Profile: "standard", LatestAt: end.Add(time.Minute),
				Collectors: []domain.CollectorReceipt{{ID: "sysctl", Version: "1", Complete: true, Completed: end.Add(2 * time.Minute)}},
			}
		}, "invalid refresh collector receipt"},
		{"reassessment duplicate collector", func(s *domain.Snapshot, _, end time.Time) {
			s.ControlResults[0].Reassessment = &domain.Reassessment{
				UpdatedStatus: domain.ControlPass, Profile: "standard", LatestAt: end.Add(time.Minute),
				Collectors: []domain.CollectorReceipt{
					{ID: "sysctl", Version: "1", Complete: true, Completed: end.Add(30 * time.Second)},
					{ID: "sysctl", Version: "1", Complete: true, Completed: end.Add(30 * time.Second)},
				},
			}
		}, "invalid refresh collector receipt"},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			snap, start, end := baseResolutionFixture()
			tc.mutate(snap, start, end)
			reason := NewResolutionIndex(snap).ControlProblem(snap.ControlResults[0])
			if !strings.Contains(reason, tc.want) {
				t.Fatalf("ControlProblem = %q, want substring %q", reason, tc.want)
			}
		})
	}

	// Valid reassessment passes and updates AssessmentTime.
	snap, _, end := baseResolutionFixture()
	later := end.Add(time.Minute)
	snap.ControlResults[0].Reassessment = &domain.Reassessment{
		UpdatedStatus: domain.ControlPass,
		Profile:       "standard",
		LatestAt:      later,
		Collectors:    []domain.CollectorReceipt{{ID: "sysctl", Version: "1", Complete: true, Completed: later}},
	}
	idx := NewResolutionIndex(snap)
	if reason := idx.ControlProblem(snap.ControlResults[0]); reason != "" {
		t.Fatalf("valid reassessment rejected: %s", reason)
	}
	if got := AssessmentTime(snap, &snap.ControlResults[0]); !got.Equal(later) {
		t.Fatalf("AssessmentTime(reassessed) = %v, want %v", got, later)
	}
}

func TestResolutionIndexVerifyAndEvaluationProblem(t *testing.T) {
	snap, _, _ := baseResolutionFixture()
	if reason := NewResolutionIndex(snap).EvaluationProblem(nil); !strings.Contains(reason, "no attributable evidence") {
		t.Fatalf("expected empty evidence error, got %q", reason)
	}

	// Wrong subject rejected at depth 0.
	wrongSubj, _, _ := baseResolutionFixture()
	wrongSubj.Observations[0].Subject = "other-host"
	if reason := NewResolutionIndex(wrongSubj).ControlProblem(wrongSubj.ControlResults[0]); !strings.Contains(reason, "different resource") {
		t.Fatalf("wrong subject = %q", reason)
	}

	// Derived evidence without sources rejected.
	derivedEmpty, _, _ := baseResolutionFixture()
	derivedEmpty.Observations[0].Derived = true
	if reason := NewResolutionIndex(derivedEmpty).ControlProblem(derivedEmpty.ControlResults[0]); !strings.Contains(reason, "missing source") {
		t.Fatalf("derived empty = %q", reason)
	}

	// Cyclic derived evidence rejected.
	cyclic, start, _ := baseResolutionFixture()
	cyclic.Observations = []domain.Observation{
		{ID: "a", Subject: "host-1", Key: "k1", Value: "1", State: domain.Observed, Derived: true, Evidence: []string{"b"}, At: start.Add(time.Second)},
		{ID: "b", Subject: "host-1", Key: "k2", Value: "1", State: domain.Observed, Derived: true, Evidence: []string{"a"}, At: start.Add(time.Second)},
	}
	cyclic.ControlResults[0].Evidence = []string{"a"}
	if reason := NewResolutionIndex(cyclic).ControlProblem(cyclic.ControlResults[0]); !strings.Contains(reason, "cyclic") {
		t.Fatalf("cyclic = %q", reason)
	}

	// Valid derived evidence referencing base observed evidence passes.
	derivedOK, start, _ := baseResolutionFixture()
	derivedOK.Observations = append(derivedOK.Observations, domain.Observation{
		ID: "obs-d", Subject: "host-1", Key: "derived.ok", Value: "true", State: domain.Observed,
		Derived: true, Evidence: []string{"obs-1"}, At: start.Add(6 * time.Second),
	})
	derivedOK.ControlResults[0].Evidence = []string{"obs-d"}
	if reason := NewResolutionIndex(derivedOK).ControlProblem(derivedOK.ControlResults[0]); reason != "" {
		t.Fatalf("valid derived evidence rejected: %s", reason)
	}

	// NotApplicable evidence allowed for ControlNotApplicable/EvaluationProblem, rejected for ControlPass.
	naSnap, _, _ := baseResolutionFixture()
	naSnap.Observations[0].State = domain.NotApplicable
	naSnap.Observations[0].ReasonCode = domain.ReasonNotApplicable
	if reason := NewResolutionIndex(naSnap).ControlProblem(naSnap.ControlResults[0]); !strings.Contains(reason, "inconclusive") {
		t.Fatalf("NA for Pass = %q, want inconclusive", reason)
	}
	naSnap.ControlResults[0].Status = domain.ControlNotApplicable
	if reason := NewResolutionIndex(naSnap).ControlProblem(naSnap.ControlResults[0]); reason != "" {
		t.Fatalf("NA for ControlNotApplicable rejected: %s", reason)
	}
	if reason := NewResolutionIndex(naSnap).EvaluationProblem([]string{"obs-1"}); reason != "" {
		t.Fatalf("NA for EvaluationProblem rejected: %s", reason)
	}

	// ErrorCode, wrong OSScope, bad freshness, and out-of-window timestamp rejected.
	cases := []struct {
		name   string
		mutate func(*domain.Snapshot, time.Time, time.Time)
		want   string
	}{
		{"error code", func(s *domain.Snapshot, _, _ time.Time) { s.Observations[0].ErrorCode = "EACCES" }, "inconclusive"},
		{"bad reason code", func(s *domain.Snapshot, _, _ time.Time) { s.Observations[0].ReasonCode = domain.ReasonPermissionDenied }, "inconclusive"},
		{"wrong os scope", func(s *domain.Snapshot, _, _ time.Time) { s.Observations[0].OSScope = "windows" }, "incompatible"},
		{"stale freshness", func(s *domain.Snapshot, _, _ time.Time) { s.Observations[0].Freshness = "stale" }, "incompatible"},
		{"partial completeness", func(s *domain.Snapshot, _, _ time.Time) { s.Observations[0].Completeness = "partial" }, "incompatible"},
		{"unverified integrity", func(s *domain.Snapshot, _, _ time.Time) { s.Observations[0].Integrity = "tampered" }, "incompatible"},
		{"before snapshot start", func(s *domain.Snapshot, start, _ time.Time) { s.Observations[0].At = start.Add(-time.Second) }, "outside the collection window"},
		{"after snapshot end", func(s *domain.Snapshot, _, end time.Time) { s.Observations[0].At = end.Add(time.Second) }, "outside the collection window"},
		{"outside collector window", func(s *domain.Snapshot, start, _ time.Time) {
			s.Coverage[0].Started = start.Add(6 * time.Second)
		}, "does not match its collector"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			s, start, end := baseResolutionFixture()
			tc.mutate(s, start, end)
			if reason := NewResolutionIndex(s).ControlProblem(s.ControlResults[0]); !strings.Contains(reason, tc.want) {
				t.Fatalf("ControlProblem = %q, want substring %q", reason, tc.want)
			}
		})
	}
}
