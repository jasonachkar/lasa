package assessment

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/jasonachkar/lasa/internal/domain"
)

func TestNoEquivalentControlsAndLegacyPolicy(t *testing.T) {
	seen := map[string]string{}
	known := map[string]bool{}
	for _, c := range Catalog() {
		sig := c.PredicateID()
		if sig == "" {
			t.Fatalf("missing predicate for %s", c.ID)
		}
		if before, ok := seen[sig]; ok {
			t.Errorf("same predicate for %s and %s", before, c.ID)
		}
		seen[sig] = c.ID
		known[c.ID] = true
	}
	for old, targets := range map[string][]string{
		"LASA-SSH-017": {"LASA-SSH-009"}, "LASA-SSH-019": {"LASA-SSH-013"},
		"LASA-SVC-010": {"LASA-SVC-005"}, "LASA-SVC-011": {"LASA-SVC-006"},
		"LASA-MAC-007": {"LASA-MAC-005"}, "LASA-MAC-009": {"LASA-MAC-006"},
		"LASA-SVC-007": {"LASA-SVC-012", "LASA-SVC-013"},
		"LASA-SVC-008": {"LASA-SVC-015", "LASA-SVC-016"},
		"LASA-SVC-009": {"LASA-SVC-018", "LASA-PER-006"},
	} {
		if known[old] {
			t.Errorf("%s still counted", old)
		}
		p := loadPolicyText(t, "require: ["+old+"]\n", true)
		if len(p.Require) != len(targets) {
			t.Fatalf("missing migration for %s", old)
		}
		for i, expected := range targets {
			if !known[expected] || p.Require[i] != expected {
				t.Errorf("%s => %v", old, p.Require)
			}
		}
	}
}

func loadPolicyText(t *testing.T, text string, valid bool) *PolicyFile {
	t.Helper()
	path := filepath.Join(t.TempDir(), "baseline.yaml")
	if err := os.WriteFile(path, []byte("apiVersion: lasa.baseline/v1\n"+text), 0600); err != nil {
		t.Fatal(err)
	}
	p, err := LoadPolicyFile(path)
	if (err == nil) != valid {
		t.Fatalf("policy %q valid=%v, got %v", text, valid, err)
	}
	return p
}

func TestPolicyAliasesCannotMaskMandatoryEvidence(t *testing.T) {
	for _, s := range []string{
		"require: [LASA-SSH-009]\noptional: [LASA-SSH-017]", "require: [LASA-SSH-017]\nexclude: [{id: LASA-SSH-009, reason: conflict}]",
		"require: [LASA-NONEXISTENT-999]", "control_assurance: {LASA-NOPE-001: declared_config}",
		"require: [LASA-SVC-007]\noptional: [LASA-SVC-013]", "exclude: [{id: LASA-SVC-009, reason: ambiguous}]",
		"extends: unknown", "min_coverage_percent: 101", "max_freshness_hours: -1", "requre: [LASA-SSH-009]", "name: ok\n---\nname: second",
		"require_severity: urgent", "optional: [LASA-SSH-019, LASA-SSH-013]",
	} {
		loadPolicyText(t, s, false)
	}
	legacy := loadPolicyText(t, "require: [lasa-ssh-017]\ncontrol_assurance: {LASA-SSH-019: runtime_observed}", true)
	current := loadPolicyText(t, "require: [LASA-SSH-009]\ncontrol_assurance: {LASA-SSH-013: runtime_observed}", true)
	if legacy.RequiredAssuranceLevel("LASA-SSH-013") != domain.AssuranceRuntimeObserved {
		t.Fatal("lost assurance override")
	}
	host := &domain.Snapshot{Host: domain.Host{OS: "linux", ID: "fixture"}, Completed: time.Unix(5, 0)}
	rs, a, _ := Evaluate(host, Options{Policy: legacy})
	_, b, _ := Evaluate(host, Options{Policy: current})
	if a.PolicyFingerprint != b.PolicyFingerprint {
		t.Fatal("alias changed policy fingerprint")
	}
	required := false
	for _, r := range rs {
		if r.ID == "LASA-SSH-009" {
			required = r.Mandatory
		}
	}
	if !required {
		t.Fatal("legacy policy did not require agent forwarding check")
	}
}

func TestPolicyCoverageDenominator(t *testing.T) {
	p := loadPolicyText(t, "min_coverage_percent: 70\nrequire_severity: high", true)
	a := domain.BaselineAssessment{Verdict: domain.VerdictPass, TotalControls: 7, Passed: 1, Failed: 1, NotApplicable: 2, Unknown: 1, Errors: 1, NotAssessed: 1}
	if a.ConclusivePercent() != 40 {
		t.Fatalf("coverage %v", a.ConclusivePercent())
	}
	applyCoveragePolicy(&a, p)
	if a.Verdict != domain.VerdictInconclusive {
		t.Fatal("coverage requirement ignored")
	}
	a.Verdict = domain.VerdictFail
	applyCoveragePolicy(&a, p)
	if a.Verdict != domain.VerdictFail {
		t.Fatal("mandatory failure hidden")
	}
	if (domain.BaselineAssessment{}).ConclusivePercent() != 0 {
		t.Fatal("no evidence reported as conclusive")
	}
}
