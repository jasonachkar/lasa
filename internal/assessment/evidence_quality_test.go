package assessment

import (
	"slices"
	"testing"
	"time"

	"github.com/jasonachkar/lasa/internal/domain"
)

func resultFor(t *testing.T, s *domain.Snapshot, id string, options Options) domain.ControlResult {
	t.Helper()
	rows, _, _ := Evaluate(s, options)
	for _, r := range rows {
		if r.ID == id {
			return r
		}
	}
	t.Fatalf("missing control %s", id)
	return domain.ControlResult{}
}

func TestHostEvidenceQualityAndIdentity(t *testing.T) {
	now := time.Date(2026, 12, 25, 0, 0, 0, 0, time.UTC)
	good := domain.Fact("host", "kernel.randomize_va_space", "2", "/proc/sys/kernel/randomize_va_space", "kernel", domain.Observed, now)
	policy := Options{Policy: &PolicyFile{MaxFreshnessHours: 2}}
	for _, tc := range []struct {
		name   string
		edit   func(*domain.Observation)
		reason domain.ReasonCode
	}{
		{"unrelated resource", func(o *domain.Observation) { o.Subject = "file-id" }, "MISSING_EVIDENCE"},
		{"wrong scoped resource", func(o *domain.Observation) { o.ResourceID = "file-id" }, "MISSING_EVIDENCE"},
		{"different platform", func(o *domain.Observation) { o.OSScope = "windows" }, "UNSUPPORTED_PLATFORM"},
		{"denied despite value", func(o *domain.Observation) { o.ErrorCode = "EACCES" }, "PERMISSION_DENIED"},
		{"API unavailable", func(o *domain.Observation) { o.ErrorCode = "API_UNAVAILABLE" }, "API_UNAVAILABLE"},
		{"protected", func(o *domain.Observation) { o.ErrorCode = "PRIVACY_BLOCKED" }, "PROTECTED_RESOURCE"},
		{"future", func(o *domain.Observation) { o.At = now.Add(time.Minute) }, "STALE_EVIDENCE"},
		{"stale", func(o *domain.Observation) { o.At = now.Add(-2*time.Hour - time.Second) }, "STALE_EVIDENCE"},
		{"missing collection time", func(o *domain.Observation) { o.At = time.Time{} }, "STALE_EVIDENCE"},
		{"explicit stale", func(o *domain.Observation) { o.Freshness = "stale" }, "STALE_EVIDENCE"},
		{"bad integrity", func(o *domain.Observation) { o.Integrity = "mismatch" }, "INTEGRITY_FAILURE"},
		{"incomplete", func(o *domain.Observation) { o.Completeness = "partial" }, "INCOMPLETE"},
		{"budget", func(o *domain.Observation) { o.ReasonCode = domain.ReasonBudgetExhausted }, "BUDGET_EXHAUSTED"},
		{"unparseable", func(o *domain.Observation) { o.Value = "2oops" }, "PARSE_ERROR"},
		{"empty", func(o *domain.Observation) { o.Value = "  " }, "PARSE_ERROR"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			bad := good
			tc.edit(&bad)
			s := &domain.Snapshot{Host: domain.Host{ID: "host", OS: "linux"}, Completed: now, Observations: []domain.Observation{bad}}
			r := resultFor(t, s, "LASA-KRN-001", policy)
			if r.Status != domain.ControlUnknown || r.ReasonCode != tc.reason {
				t.Fatalf("got %s %s (%s)", r.Status, r.ReasonCode, r.Reason)
			}
			if s.Observations[0].State != domain.Observed || s.Observations[0].Value != bad.Value {
				t.Fatal("evaluation mutated evidence")
			}
		})
	}
	good.At = now.Add(-2 * time.Hour)
	s := &domain.Snapshot{Host: domain.Host{ID: "host", OS: "linux"}, Completed: now, Observations: []domain.Observation{good}}
	if r := resultFor(t, s, "LASA-KRN-001", policy); r.Status != domain.ControlPass {
		t.Errorf("inclusive freshness boundary %s", r.Status)
	}
	other := domain.Fact("host", good.Key, "0", good.Source, good.Collector, domain.Observed, now)
	for _, rows := range [][]domain.Observation{{good, other}, {other, good}} {
		s.Observations = rows
		r := resultFor(t, s, "LASA-KRN-001", policy)
		if r.Status != domain.ControlUnknown || r.ReasonCode != domain.ReasonConflictingEvidence || !slices.Contains(r.Evidence, good.ID) || !slices.Contains(r.Evidence, other.ID) {
			t.Errorf("conflict lacks complete provenance: %s %s %v", r.Status, r.ReasonCode, r.Evidence)
		}
	}
}

func TestEvidenceApplicabilityRequiresPositiveAbsence(t *testing.T) {
	now := time.Now().UTC()
	for _, tc := range []struct{ platform, id, presence string }{
		{"windows", "LASA-WIN-REM-013", "win.rem.openssh_present"},
		{"linux", "LASA-WKL-009", "workload.nginx.present"},
		{"linux", "LASA-SSH-009", "ssh.installed"},
		{"darwin", "LASA-MACOS-WKL-001", "macos.workloads.container.present"},
	} {
		t.Run(tc.id, func(t *testing.T) {
			s := &domain.Snapshot{Host: domain.Host{ID: "h", OS: tc.platform}, Completed: now, Platform: &domain.PlatformInfo{Environment: "native"}}
			for _, v := range []string{"", "malformed", "unknown", "false"} {
				o := domain.Fact("h", tc.presence, v, "fixture", "inventory", domain.Observed, now)
				if v == "unknown" {
					o.State = domain.Unknown
					o.ErrorCode = "PERMISSION_DENIED"
				}
				s.Observations = []domain.Observation{o}
				r := resultFor(t, s, tc.id, Options{})
				if v == "false" {
					if r.Status != domain.ControlNotApplicable || !slices.Contains(r.Evidence, o.ID) {
						t.Errorf("expected proven absence with reference, got %s %v", r.Status, r.Evidence)
					}
				} else if r.Status != domain.ControlUnknown {
					t.Errorf("%q not proven absent, got %s", v, r.Status)
				}
			}
		})
	}
}

func TestMalformedDataCannotSatisfyNegativePredicates(t *testing.T) {
	for _, tc := range []struct {
		value    string
		evaluate func(*EvalContext) evalOutcome
	}{
		{"broken", evalBoolIs("k", false)}, {"", evalBoolIs("k", false)}, {"-1", evalZero("k")}, {"n/a", evalIntMax("k", 2)}, {"abc", winEvalBool("k", false)}, {"n/a", macEvalZero("k")},
	} {
		ctx := &EvalContext{Obs: map[string]domain.Observation{"k": {Key: "k", ID: "test", State: domain.Observed, Value: tc.value}}}
		if r := tc.evaluate(ctx); r.Status != domain.ControlUnknown {
			t.Errorf("invalid %q yielded %s", tc.value, r.Status)
		}
	}
}
