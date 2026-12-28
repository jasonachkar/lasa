package application

import (
	"context"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jasonachkar/lasa/internal/assessment"
	"github.com/jasonachkar/lasa/internal/collector"
	"github.com/jasonachkar/lasa/internal/config"
	"github.com/jasonachkar/lasa/internal/domain"
)

type refreshSource struct {
	name    string
	calls   atomic.Int32
	failure bool
	modify  func(*domain.Observation)
}

func (r *refreshSource) Descriptor() collector.Descriptor {
	return collector.Descriptor{ID: r.name, Version: "1"}
}
func (r *refreshSource) Collect(context.Context) (b domain.Batch) {
	r.calls.Add(1)
	b = collector.Begin(r.name, "fixture")
	defer collector.Finish(&b)
	b.Coverage.Attempted = 1
	if r.failure {
		b.Coverage.Inconclusive = 1
		return
	}
	switch r.name {
	case "platform":
		b.Platform = &domain.PlatformInfo{Environment: "native", Arch: "amd64"}
	case "kernel":
		o := domain.Fact("machine-a", "kernel.randomize_va_space", "2", "sys/kernel/randomize_va_space", "kernel", domain.Observed, time.Now().UTC())
		if r.modify != nil {
			r.modify(&o)
		}
		b.Observations = []domain.Observation{o, domain.Fact("machine-a", "kernel.kptr_restrict", "1", "sys/kernel/kptr_restrict", "kernel", domain.Observed, time.Now().UTC())}
	}
	b.Coverage.Successful = 1
	return
}

func refreshFixture() (domain.Snapshot, Engine, *refreshSource, *refreshSource) {
	now := time.Now().UTC().Add(-time.Hour)
	prev := domain.Snapshot{ScanID: "old-scan", Schema: domain.SchemaVersion, ScannerVersion: domain.Version, Started: now.Add(-time.Second), Completed: now, Complete: true, Profile: "standard",
		Host:     domain.Host{ID: "machine-a", OS: "linux", BootID: "previous-boot", Architecture: "amd64", Scope: "host"},
		Platform: &domain.PlatformInfo{Environment: "native", Arch: "amd64"},
		Observations: []domain.Observation{
			domain.Fact("machine-a", "kernel.randomize_va_space", "0", "sys/kernel/randomize_va_space", "kernel", domain.Observed, now),
			domain.Fact("machine-a", "kernel.kptr_restrict", "1", "sys/kernel/kptr_restrict", "kernel", domain.Observed, now),
		},
		Coverage:         []domain.Coverage{{Collector: "kernel", Version: "1", Complete: true, Started: now.Add(-time.Second), Completed: now, Scope: "fixture"}},
		EvidenceManifest: &domain.EvidenceManifest{EvidenceDigest: "previous"},
	}
	results, summary, findings := assessment.Evaluate(&prev, assessment.Options{Baseline: "server", EmitFindings: true})
	prev.ControlResults, prev.Assessment, prev.Findings = results, &summary, findings
	h := prev.Host
	h.BootID = "reboot"
	kernel, unrelated := &refreshSource{name: "kernel"}, &refreshSource{name: "packages"}
	eng := Engine{Host: h, AssessControls: true, Stages: []Stage{func(*domain.Snapshot) []collector.Collector {
		return []collector.Collector{kernel, unrelated, &refreshSource{name: "platform"}}
	}}}
	fp, err := eng.collectionFingerprint(config.Default())
	if err != nil {
		panic(err)
	}
	prev.CollectionFingerprint = fp
	return prev, eng, kernel, unrelated
}
func refreshOne(prev domain.Snapshot, eng Engine) (ReassessResult, error) {
	return ReassessControls(context.Background(), prev, eng, config.Default(), ReassessOptions{ControlIDs: []string{"LASA-KRN-001"}})
}
func TestReassessRejectsIncompatibleInputsBeforeCollecting(t *testing.T) {
	for _, tc := range []struct {
		name   string
		mutate func(*domain.Snapshot, *Engine, *ReassessOptions)
	}{
		{"different host", func(_ *domain.Snapshot, e *Engine, _ *ReassessOptions) { e.Host.ID = "machine-b" }},
		{"missing identity", func(s *domain.Snapshot, e *Engine, _ *ReassessOptions) { s.Host.ID = ""; e.Host.ID = "" }},
		{"different OS", func(_ *domain.Snapshot, e *Engine, _ *ReassessOptions) { e.Host.OS = "darwin" }},
		{"architecture", func(_ *domain.Snapshot, e *Engine, _ *ReassessOptions) { e.Host.Architecture = "arm64" }},
		{"scope", func(_ *domain.Snapshot, e *Engine, _ *ReassessOptions) { e.Host.Scope = "offline" }},
		{"profile", func(_ *domain.Snapshot, _ *Engine, o *ReassessOptions) { o.Profile = "container" }},
		{"baseline", func(_ *domain.Snapshot, _ *Engine, o *ReassessOptions) { o.Baseline = "hardened" }},
		{"unknown ID", func(_ *domain.Snapshot, _ *Engine, o *ReassessOptions) { o.ControlIDs = []string{"NO-SUCH-ID"} }},
		{"future report", func(s *domain.Snapshot, _ *Engine, _ *ReassessOptions) { s.Completed = time.Now().Add(time.Hour) }},
		{"wrong policy", func(s *domain.Snapshot, _ *Engine, _ *ReassessOptions) { s.Assessment.PolicyFingerprint = "other" }},
		{"duplicate", func(s *domain.Snapshot, _ *Engine, _ *ReassessOptions) {
			s.ControlResults = append(s.ControlResults, s.ControlResults[0])
		}},
		{"version", func(s *domain.Snapshot, _ *Engine, _ *ReassessOptions) {
			for i := range s.ControlResults {
				if s.ControlResults[i].ID == "LASA-KRN-001" {
					s.ControlResults[i].Version = "future"
				}
			}
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			prev, eng, k, _ := refreshFixture()
			opt := ReassessOptions{ControlIDs: []string{"LASA-KRN-001"}}
			tc.mutate(&prev, &eng, &opt)
			_, err := ReassessControls(t.Context(), prev, eng, config.Default(), opt)
			if err == nil || k.calls.Load() != 0 {
				t.Fatalf("err=%v, kernel calls=%d", err, k.calls.Load())
			}
			if tc.name == "unknown ID" && !strings.Contains(err.Error(), "NO-SUCH-ID") {
				t.Fatal(err)
			}
		})
	}
}
func TestReassessRebootMinimalScopeAndProvenance(t *testing.T) {
	prev, eng, k, unrelated := refreshFixture()
	r, err := refreshOne(prev, eng)
	if err != nil {
		t.Fatal(err)
	}
	if unrelated.calls.Load() != 0 || k.calls.Load() != 1 {
		t.Error("ran unrelated collectors or missed kernel")
	}
	s := r.Snapshot
	if s.EvidenceManifest != nil || !s.Completed.Equal(prev.Completed) || !r.CompletedAt.After(prev.Completed) {
		t.Error("stale manifest or global timestamp advanced")
	}
	if len(r.ChangedIDs) != 1 || r.ChangedIDs[0] != "LASA-KRN-001" || s.Assessment.Failed != prev.Assessment.Failed-1 || s.Assessment.PolicyFingerprint != prev.Assessment.PolicyFingerprint || len(s.Assessment.DomainSummary) == 0 {
		t.Error("missing transition or incomplete baseline summary")
	}
	for _, f := range s.Findings {
		if f.RuleID == "LASA-KRN-001" {
			t.Error("retained resolved finding")
		}
	}
	if len(s.Observations) != 2 {
		t.Errorf("expected selected replacement only, got %d observations", len(s.Observations))
	}
	for _, o := range s.Observations {
		if o.Key == "kernel.kptr_restrict" && !o.At.Equal(prev.Completed) {
			t.Error("non-target evidence misdated")
		}
	}
	if prev.EvidenceManifest == nil || prev.Observations[0].Value != "0" {
		t.Fatal("input mutated")
	}
}
func TestReassessRejectsStaleAndMismatchedEvidence(t *testing.T) {
	for name, change := range map[string]func(*domain.Observation){
		"collector": func(o *domain.Observation) { o.Collector = "unrelated" },
		"source":    func(o *domain.Observation) { o.Source = "wrong" },
		"stale":     func(o *domain.Observation) { o.At = o.At.Add(-24 * time.Hour) },
		"future":    func(o *domain.Observation) { o.At = o.At.Add(time.Hour) },
		"resource":  func(o *domain.Observation) { o.ResourceID = "unrelated-resource" },
	} {
		t.Run(name, func(t *testing.T) {
			prev, eng, k, _ := refreshFixture()
			k.modify = change
			if _, err := refreshOne(prev, eng); err == nil {
				t.Error("accepted incompatible evidence")
			}
		})
	}
}
func TestReassessCollectorFailureKeepsHistoricalEvidence(t *testing.T) {
	prev, eng, k, _ := refreshFixture()
	k.failure = true
	got, err := refreshOne(prev, eng)
	if err == nil {
		for _, o := range got.Snapshot.Observations {
			if o.ID == prev.Observations[0].ID && o.At.Equal(prev.Completed) {
				return
			}
		}
		t.Fatal("lost historical evidence")
	}
}
