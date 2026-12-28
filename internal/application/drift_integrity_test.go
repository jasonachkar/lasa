package application

import (
	"testing"
	"time"

	"github.com/jasonachkar/lasa/internal/domain"
)

func TestControlResolutionNeedsComparableCurrentEvidence(t *testing.T) {
	for name, change := range map[string]func(*domain.Snapshot){
		"other source": func(n *domain.Snapshot) {
			n.Observations[0].Collector = "other"
			n.Coverage = append(n.Coverage, domain.Coverage{Collector: "other", Complete: true})
		},
		"changed collector version": func(n *domain.Snapshot) { n.Coverage[0].Version = "changed" },
		"changed observation key":   func(n *domain.Snapshot) { n.Observations[0].Key = "other" },
		"conflicting evidence": func(n *domain.Snapshot) {
			other := n.Observations[0]
			other.ID = "conflict"
			other.Value = "another value"
			n.Observations = append(n.Observations, other)
		},
		"version":          func(n *domain.Snapshot) { n.ControlResults[0].Version = "2" },
		"policy":           func(n *domain.Snapshot) { n.Assessment.PolicyFingerprint = "other" },
		"scope":            func(n *domain.Snapshot) { n.CollectionFingerprint = "narrower" },
		"operating system": func(n *domain.Snapshot) { n.Host.OS = "darwin" },
		"resource":         func(n *domain.Snapshot) { n.ControlResults[0].ResourceOutcomes[0].ResourceID = "different" },
		"partial resources": func(n *domain.Snapshot) {
			n.ControlResults[0].ResourceCoverage = &domain.ResourceCoverage{Truncated: true}
		},
		"old report":                       func(n *domain.Snapshot) { n.Completed = n.Completed.Add(-48 * time.Hour) },
		"global complete without evidence": func(n *domain.Snapshot) { n.ControlResults[0].Evidence = nil },
		"mixed refs": func(n *domain.Snapshot) {
			n.ControlResults[0].Evidence = append(n.ControlResults[0].Evidence, "missing")
		},
		"foreign": func(n *domain.Snapshot) { n.Observations[0].Subject = "other-host" },
		"expired": func(n *domain.Snapshot) { n.Observations[0].Freshness = "stale" },
		"unknown": func(n *domain.Snapshot) { n.Observations[0].State = domain.Unknown },
		"conflicting coverage": func(n *domain.Snapshot) {
			n.Coverage = append([]domain.Coverage{{Collector: "filesystem", Complete: false}}, n.Coverage...)
		},
		"cycle": func(n *domain.Snapshot) {
			n.Observations[0].Derived = true
			n.Observations[0].Evidence = []string{"o-cron"}
		},
		"duplicate control":     func(n *domain.Snapshot) { n.ControlResults = append(n.ControlResults, n.ControlResults[0]) },
		"duplicate observation": func(n *domain.Snapshot) { n.Observations = append(n.Observations, n.Observations[0]) },
		"changed expected":      func(n *domain.Snapshot) { n.ControlResults[0].Expected = "different policy" },
	} {
		t.Run(name, func(t *testing.T) {
			old, now := catalogFindingResolution(domain.ControlPass, true)
			old.Host.OS = "linux"
			now.Host.OS = "linux"
			old.CollectionFingerprint = "full"
			now.CollectionFingerprint = "full"
			old.Assessment = &domain.BaselineAssessment{PolicyFingerprint: "first", Baseline: "general"}
			now.Assessment = &domain.BaselineAssessment{PolicyFingerprint: "first", Baseline: "general"}
			old.Completed = time.Now().UTC().Add(-time.Hour)
			now.Started = old.Completed.Add(time.Minute)
			now.Completed = now.Started.Add(time.Minute)
			now.Observations[0].At = now.Started
			old.Observations = []domain.Observation{now.Observations[0]}
			old.Observations[0].At = old.Completed
			old.Coverage = []domain.Coverage{now.Coverage[0]}
			old.Findings[0].RuleVersion = "1"
			now.ControlResults[0].Version = "1"
			now.ControlResults[0].ResourceOutcomes = []domain.ResourceOutcome{{ResourceID: "cron", Status: domain.ControlPass, Evidence: []string{"o-cron"}}}
			old.ControlResults = []domain.ControlResult{{ID: old.Findings[0].RuleID, Version: "1", Status: domain.ControlFail, Evidence: []string{"o-cron"}, ResourceOutcomes: []domain.ResourceOutcome{{ResourceID: "cron", Status: domain.ControlFail}}}}
			now.Complete = true
			if d, err := Diff(old, now); err != nil || len(d.Resolved) != 1 {
				t.Fatalf("lost valid comparable resolution: %v %v", d.UnknownReasons, err)
			}
			change(&now)
			if d, err := Diff(old, now); err == nil && (len(d.Resolved) > 0 || len(d.Unknown) != 1 || d.ControlDrift != nil && len(d.ControlDrift.Improved) > 0) {
				t.Errorf("reported improvement or resolution without evidence (%v)", d.UnknownReasons)
			}
		})
	}
}

func TestIncompleteDerivedChainNeverResolvesOnOneHealthyInput(t *testing.T) {
	old, now := fileResolution(true, true, domain.NotObserved)
	now.Observations = append(now.Observations, domain.Observation{ID: "derived", Subject: "file-now", Key: "condition", State: domain.Observed, Derived: true, Evidence: []string{"o1", "missing"}})
	now.Evaluations[0].Evidence = []string{"derived"}
	d, err := Diff(old, now)
	if err != nil || len(d.Resolved) != 0 || len(d.Unknown) != 1 {
		t.Error("partially supported negative evidence resolved an issue")
	}
}

func TestCurrentRuleVersionAndCollectorCoverageRequired(t *testing.T) {
	old, now := fileResolution(true, true, domain.NotObserved)
	old.Observations = []domain.Observation{now.Observations[0]}
	old.Observations[0].At = old.Completed
	old.Coverage = []domain.Coverage{now.Coverage[0]}
	old.Findings[0].RuleVersion = "1"
	d, err := Diff(old, now)
	if err != nil || len(d.Resolved) != 0 || len(d.Unknown) != 1 {
		t.Error("unversioned evaluation cleared a versioned finding")
	}
	old.Sockets = []domain.Socket{{Protocol: "tcp", Address: "127.0.0.1", Port: 1433}}
	old.Packages = []domain.Package{{Name: "db", Version: "1", Manager: "apt"}}
	d, err = Diff(old, now)
	if err != nil || d.ResourceDrift == nil || len(d.ResourceDrift.RemovedListeners) > 0 || len(d.ResourceDrift.RemovedPackages) > 0 {
		t.Error("global completion hid missing network and package collectors")
	}
}

func TestDaemonPreservesControlProvenanceAcrossBaseline(t *testing.T) {
	old, now := catalogFindingResolution(domain.ControlPass, true)
	old.Assessment = &domain.BaselineAssessment{Baseline: "general", PolicyFingerprint: "policy1"}
	now.Assessment = old.Assessment
	now.CollectionFingerprint = "host-wide"
	old.CollectionFingerprint = now.CollectionFingerprint
	old.Findings[0].RuleVersion = "1"
	now.ControlResults[0].Version = "1"
	old.ControlResults = []domain.ControlResult{now.ControlResults[0]}
	old.ControlResults[0].Status = domain.ControlFail
	old.Observations = []domain.Observation{now.Observations[0]}
	old.Observations[0].Value = "local-private-value"
	old.Coverage = now.Coverage
	old.Completed = time.Now().UTC().Add(-time.Minute)
	now.Started = old.Completed.Add(time.Second)
	now.Completed = now.Started.Add(time.Second)
	now.Observations[0].At = now.Started
	baseline := newBaseline(old)
	d, err := Diff(baseline.snapshot, now)
	if err != nil || len(d.Resolved) != 1 {
		t.Fatalf("daemon lost control binding %v %v", err, d.UnknownReasons)
	}
	for _, o := range baseline.snapshot.Observations {
		if o.Value != "" {
			t.Fatal("compact baseline retained observation contents")
		}
	}
	now.Observations[0].At = time.Time{}
	if d, err := Diff(baseline.snapshot, now); err != nil || len(d.Resolved) != 0 {
		t.Fatal("undated observation resolved issue")
	}
}
