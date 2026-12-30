package policy

import (
	"testing"
	"time"

	"github.com/jasonachkar/lasa/internal/domain"
)

func TestDeclarativePolicyEngine(t *testing.T) {
	yamlSpec := `
apiVersion: lasa.policy/v1
name: production-strict-gate
rules:
  - id: POL-001
    title: Root SSH login must pass
    severity: critical
    type: control_must_pass
    target: LASA-SSH-001
  - id: POL-002
    title: Firewall active at runtime
    severity: high
    type: observation_equals
    target: firewall.active
    expected: "true"
  - id: POL-003
    title: No critical findings
    severity: critical
    type: no_findings_at_or_above
    expected: critical
  - id: POL-004
    title: Assessment completeness >= 80%
    severity: medium
    type: min_completeness_percent
    min_percent: 80.0
  - id: POL-005
    title: Fresh offline VulnDB required
    severity: high
    type: require_fresh_vulndb
`
	doc, err := Parse([]byte(yamlSpec))
	if err != nil {
		t.Fatalf("Parse failed: %v", err)
	}

	now := time.Date(2026, 6, 1, 0, 0, 0, 0, time.UTC)
	passingSnap := &domain.Snapshot{
		ControlResults: []domain.ControlResult{
			{ID: "LASA-SSH-001", Status: domain.ControlPass, Actual: "no"},
		},
		Observations: []domain.Observation{
			domain.Fact("h", "firewall.active", "true", "kernel:nftables", "firewall", domain.Observed, now),
		},
		Assessment: &domain.BaselineAssessment{
			AssuranceMetrics: &domain.AssuranceMetrics{CompletenessPercent: 92.5},
		},
		VulnDB: &domain.VulnDBStatus{Available: true, DistroCovered: true, AdvisoryCount: 100},
	}
	res := Evaluate(doc, passingSnap)
	if !res.Passed || res.FailedCount != 0 || res.Inconclusive != 0 {
		t.Fatalf("expected policy PASS, got %+v", res)
	}

	// Missing observation -> INCONCLUSIVE -> Passed=false!
	incompleteSnap := &domain.Snapshot{
		ControlResults: passingSnap.ControlResults,
		Assessment:     passingSnap.Assessment,
		VulnDB:         passingSnap.VulnDB,
	}
	res2 := Evaluate(doc, incompleteSnap)
	if res2.Passed || res2.Inconclusive != 1 {
		t.Fatalf("expected INCONCLUSIVE on missing firewall.active, got %+v", res2)
	}

	// Nil policy document must fail closed without panicking.
	if nilRes := Evaluate(nil, passingSnap); nilRes.Passed {
		t.Fatalf("expected nil document to fail closed, got %+v", nilRes)
	}

	// Invalid severity threshold must return INCONCLUSIVE, never match informational findings.
	badSevDoc, err := Parse([]byte(`
apiVersion: lasa.policy/v1
name: bad-sev
rules:
  - id: POL-BAD
    title: Typo severity
    severity: high
    type: no_findings_at_or_above
    expected: critcal
`))
	if err != nil {
		t.Fatalf("Parse bad-sev failed: %v", err)
	}
	badRes := Evaluate(badSevDoc, &domain.Snapshot{
		Findings: []domain.Finding{{RuleID: "INFO-1", Severity: "informational"}},
	})
	if badRes.Passed || badRes.Inconclusive != 1 || badRes.FailedCount != 0 {
		t.Fatalf("expected INCONCLUSIVE for invalid severity threshold, got %+v", badRes)
	}

	// Trimmed-duplicate rule IDs must be rejected.
	dupDoc := []byte(`
apiVersion: lasa.policy/v1
name: dup-ids
rules:
  - id: "POL-1"
    type: require_fresh_vulndb
  - id: " POL-1 "
    type: require_fresh_vulndb
`)
	if _, err := Parse(dupDoc); err == nil {
		t.Fatal("expected trimmed-duplicate policy rule id to be rejected")
	}

	// Unknown/malformed finding severity must fail closed to INCONCLUSIVE, never silently PASS.
	noHighDoc, err := Parse([]byte(`
apiVersion: lasa.policy/v1
name: no-high
rules:
  - id: POL-HIGH
    title: No high or critical findings
    severity: high
    type: no_findings_at_or_above
    expected: high
`))
	if err != nil {
		t.Fatalf("Parse no-high failed: %v", err)
	}
	unkSevRes := Evaluate(noHighDoc, &domain.Snapshot{
		Findings: []domain.Finding{{RuleID: "CUSTOM-1", Severity: "hgih"}},
	})
	if unkSevRes.Passed || unkSevRes.Inconclusive != 1 || unkSevRes.FailedCount != 0 {
		t.Fatalf("expected INCONCLUSIVE for unknown finding severity, got %+v", unkSevRes)
	}
}
