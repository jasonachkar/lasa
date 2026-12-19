package policy

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/jasonachkar/lasa/internal/domain"
)

func TestSecurityPolicyLoadFileAndParseValidation(t *testing.T) {
	dir := t.TempDir()

	// Valid file load.
	validPath := filepath.Join(dir, "valid.yaml")
	validYAML := `name: minimal-policy
rules:
  - id: R-1
    title: Check firewall
    severity: high
    type: observation_equals
    target: firewall.active
    expected: "true"
`
	if err := os.WriteFile(validPath, []byte(validYAML), 0o600); err != nil {
		t.Fatal(err)
	}
	doc, err := LoadFile(validPath)
	if err != nil {
		t.Fatalf("LoadFile valid policy failed: %v", err)
	}
	if doc.Name != "minimal-policy" || len(doc.Rules) != 1 {
		t.Fatalf("unexpected loaded document: %+v", doc)
	}

	// Nonexistent path rejected.
	if _, err := LoadFile(filepath.Join(dir, "missing.yaml")); err == nil {
		t.Fatal("expected error for missing policy file")
	}

	// Directory (non-regular file) rejected.
	if _, err := LoadFile(dir); err == nil {
		t.Fatal("expected error for non-regular policy path")
	}

	// Oversized file rejected via LoadFile and Parse.
	oversized := make([]byte, MaxPolicyBytes+1)
	for i := range oversized {
		oversized[i] = ' '
	}
	oversizedPath := filepath.Join(dir, "oversized.yaml")
	if err := os.WriteFile(oversizedPath, oversized, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadFile(oversizedPath); err == nil {
		t.Fatal("expected error for oversized policy file")
	}
	if _, err := Parse(oversized); err == nil {
		t.Fatal("expected error for oversized raw policy buffer")
	}

	// Malformed YAML rejected.
	if _, err := Parse([]byte(":::invalid: [yaml")); err == nil {
		t.Fatal("expected error for malformed YAML")
	}

	// Unsupported apiVersion rejected.
	if _, err := Parse([]byte("apiVersion: lasa.policy/v2\nrules:\n  - id: R1\n    type: require_fresh_vulndb\n")); err == nil {
		t.Fatal("expected error for unsupported apiVersion")
	}

	// Zero rules rejected.
	if _, err := Parse([]byte("apiVersion: lasa.policy/v1\nname: empty\nrules: []\n")); err == nil {
		t.Fatal("expected error for zero rules")
	}

	// Exceeding MaxPolicyRules rejected.
	var sb strings.Builder
	sb.WriteString("apiVersion: lasa.policy/v1\nname: too-many\nrules:\n")
	for i := 0; i <= MaxPolicyRules; i++ {
		fmt.Fprintf(&sb, "  - id: R-%d\n    type: require_fresh_vulndb\n", i)
	}
	if _, err := Parse([]byte(sb.String())); err == nil {
		t.Fatal("expected error when rule count exceeds MaxPolicyRules")
	}

	// Empty rule id or type rejected.
	for _, spec := range []string{
		"apiVersion: lasa.policy/v1\nrules:\n  - id: \"   \"\n    type: require_fresh_vulndb\n",
		"apiVersion: lasa.policy/v1\nrules:\n  - id: R1\n    type: \"  \"\n",
	} {
		if _, err := Parse([]byte(spec)); err == nil {
			t.Fatalf("expected error for missing id/type: %s", spec)
		}
	}

	// Duplicate rule ID rejected.
	dupSpec := `apiVersion: lasa.policy/v1
rules:
  - id: DUP-1
    type: require_fresh_vulndb
  - id: DUP-1
    type: require_fresh_vulndb
`
	if _, err := Parse([]byte(dupSpec)); err == nil {
		t.Fatal("expected error for duplicate policy rule ID")
	}
}

func TestSecurityPolicyEvaluateAllRuleTypesAndFailClosed(t *testing.T) {
	now := time.Date(2026, 6, 15, 0, 0, 0, 0, time.UTC)

	doc := &Document{
		APIVersion: "lasa.policy/v1",
		Name:       "comprehensive-gate",
		Rules: []Rule{
			{ID: "C-PASS", Title: "Control pass", Severity: "high", Type: "control_must_pass", Target: "ctrl-pass"},
			{ID: "C-FAIL", Title: "Control fail", Severity: "high", Type: "control_must_pass", Target: "CTRL-FAIL"},
			{ID: "C-UNK", Title: "Control unknown", Severity: "medium", Type: "control_must_pass", Target: "CTRL-UNK"},
			{ID: "C-MISS", Title: "Control missing", Severity: "medium", Type: "control_must_pass", Target: "CTRL-MISS"},
			{ID: "O-EQ-PASS", Title: "Obs eq pass", Severity: "medium", Type: "observation_equals", Target: "mac.enforcing", Expected: "true"},
			{ID: "O-EQ-FAIL", Title: "Obs eq fail", Severity: "medium", Type: "observation_equals", Target: "ssh.permit_root_login", Expected: "no"},
			{ID: "O-EQ-CONFLICT", Title: "Obs eq conflict", Severity: "high", Type: "observation_equals", Target: "conflict.key", Expected: "true"},
			{ID: "O-INT-PASS", Title: "Obs max int pass", Severity: "medium", Type: "observation_max_int", Target: "uid0.extra", MaxInt: 0},
			{ID: "O-INT-FAIL", Title: "Obs max int fail", Severity: "high", Type: "observation_max_int", Target: "repo.unsigned", MaxInt: 0},
			{ID: "O-INT-NAN", Title: "Obs max int non-int", Severity: "medium", Type: "observation_max_int", Target: "bad.int", MaxInt: 5},
			{ID: "O-INT-MISS", Title: "Obs max int missing", Severity: "medium", Type: "observation_max_int", Target: "missing.int", MaxInt: 5},
			{ID: "F-FAIL-HIGH", Title: "No high findings", Severity: "high", Type: "no_findings_at_or_above", Expected: "high"},
			{ID: "F-PASS-CRIT", Title: "No critical findings", Severity: "critical", Type: "no_findings_at_or_above", Expected: "critical"},
			{ID: "F-FAIL-MED", Title: "No medium findings", Severity: "medium", Type: "no_findings_at_or_above", Expected: "medium"},
			{ID: "F-FAIL-LOW", Title: "No low findings", Severity: "low", Type: "no_findings_at_or_above", Expected: "low"},
			{ID: "F-FAIL-INFO", Title: "No info findings", Severity: "low", Type: "no_findings_at_or_above", Expected: "informational"},
			{ID: "COMP-FAIL", Title: "Min completeness", Severity: "medium", Type: "min_completeness_percent", MinPercent: 90.0},
			{ID: "VDB-FAIL", Title: "Fresh vulndb", Severity: "high", Type: "require_fresh_vulndb"},
			{ID: "UNKNOWN-TYPE", Title: "Unsupported rule", Severity: "low", Type: "custom_script_exec"},
		},
	}

	// Nil snapshot must fail closed.
	nilRes := Evaluate(doc, nil)
	if nilRes.Passed {
		t.Fatalf("nil snapshot must never pass: %+v", nilRes)
	}

	snap := &domain.Snapshot{
		Host: domain.Host{ID: "host-1"},
		ControlResults: []domain.ControlResult{
			{ID: "CTRL-PASS", Status: domain.ControlPass, Actual: "ok"},
			{ID: "CTRL-FAIL", Status: domain.ControlFail, Reason: "disabled"},
			{ID: "CTRL-UNK", Status: domain.ControlUnknown, Reason: "unreadable"},
		},
		Observations: []domain.Observation{
			// Unknown followed by Observed must promote to Observed.
			domain.Fact("host-1", "mac.enforcing", "", "probe", "mac", domain.Unknown, now),
			domain.Fact("host-1", "mac.enforcing", "TRUE ", "probe", "mac", domain.Observed, now),
			// Repeated identical Observed value does not cause conflict.
			domain.Fact("host-1", "mac.enforcing", " TRUE", "probe", "mac", domain.Observed, now),
			domain.Fact("host-1", "ssh.permit_root_login", "yes", "probe", "ssh", domain.Observed, now),
			// Conflicting host-level observations (empty subject vs host ID) -> fail closed as Unknown -> INCONCLUSIVE.
			domain.Fact("", "conflict.key", "true", "probe-a", "test", domain.Observed, now),
			domain.Fact("host-1", "conflict.key", "false", "probe-b", "test", domain.Observed, now),
			// Subsequent observation after conflict stays conflicted.
			domain.Fact("host-1", "conflict.key", "true", "probe-c", "test", domain.Observed, now),
			domain.Fact("host-1", "uid0.extra", "0", "probe", "auth", domain.Observed, now),
			domain.Fact("host-1", "repo.unsigned", "2", "probe", "pkg", domain.Observed, now),
			domain.Fact("host-1", "bad.int", "not-a-number", "probe", "test", domain.Observed, now),
		},
		Findings: []domain.Finding{
			{RuleID: "LASA-SUPP", Severity: "critical", Suppressed: true},
			{RuleID: "LASA-HIGH", Severity: "high", Suppressed: false},
			{RuleID: "LASA-MED", Severity: "medium", Suppressed: false},
			{RuleID: "LASA-LOW", Severity: "low", Suppressed: false},
			{RuleID: "LASA-INFO", Severity: "informational", Suppressed: false},
		},
		Assessment: &domain.BaselineAssessment{
			AssuranceMetrics: &domain.AssuranceMetrics{CompletenessPercent: 72.5},
		},
		VulnDB: &domain.VulnDBStatus{Available: true, Stale: true, DistroCovered: true},
	}

	res := Evaluate(doc, snap)
	if res.Passed {
		t.Fatalf("expected overall policy FAIL, got %+v", res)
	}

	want := map[string]string{
		"C-PASS":        "PASS",
		"C-FAIL":        "FAIL",
		"C-UNK":         "INCONCLUSIVE",
		"C-MISS":        "INCONCLUSIVE",
		"O-EQ-PASS":     "PASS",
		"O-EQ-FAIL":     "FAIL",
		"O-EQ-CONFLICT": "INCONCLUSIVE",
		"O-INT-PASS":    "PASS",
		"O-INT-FAIL":    "FAIL",
		"O-INT-NAN":     "INCONCLUSIVE",
		"O-INT-MISS":    "INCONCLUSIVE",
		"F-FAIL-HIGH":   "FAIL",
		"F-PASS-CRIT":   "PASS",
		"F-FAIL-MED":    "FAIL",
		"F-FAIL-LOW":    "FAIL",
		"F-FAIL-INFO":   "FAIL",
		"COMP-FAIL":     "FAIL",
		"VDB-FAIL":      "FAIL",
		"UNKNOWN-TYPE":  "INCONCLUSIVE",
	}

	if len(res.Outcomes) != len(want) {
		t.Fatalf("outcome count %d != %d", len(res.Outcomes), len(want))
	}
	for _, out := range res.Outcomes {
		if want[out.ID] != out.Status {
			t.Errorf("rule %s status = %q (detail=%q), want %q", out.ID, out.Status, out.Detail, want[out.ID])
		}
	}

	// Missing AssuranceMetrics produces INCONCLUSIVE.
	compDoc := &Document{
		Name:  "completeness-only",
		Rules: []Rule{{ID: "COMP", Type: "min_completeness_percent", MinPercent: 50}},
	}
	for _, s := range []*domain.Snapshot{
		{},
		{Assessment: &domain.BaselineAssessment{}},
	} {
		r := Evaluate(compDoc, s)
		if r.Passed || r.Inconclusive != 1 {
			t.Fatalf("expected INCONCLUSIVE when assurance metrics missing, got %+v", r)
		}
	}

	// VulnDB degraded states all FAIL require_fresh_vulndb.
	vdbDoc := &Document{
		Name:  "vulndb-only",
		Rules: []Rule{{ID: "VDB", Type: "require_fresh_vulndb"}},
	}
	degradedVDBs := []*domain.VulnDBStatus{
		nil,
		{Available: false, DistroCovered: true},
		{Available: true, Stale: true, DistroCovered: true},
		{Available: true, FutureTimestamp: true, DistroCovered: true},
		{Available: true, Partial: true, DistroCovered: true},
		{Available: true, DistroCovered: false},
	}
	for i, vdb := range degradedVDBs {
		r := Evaluate(vdbDoc, &domain.Snapshot{VulnDB: vdb})
		if r.Passed || r.FailedCount != 1 {
			t.Fatalf("case %d: expected FAIL for degraded VulnDB %+v, got %+v", i, vdb, r)
		}
	}
}

func TestSecurityRuntimePolicyValidationAndMatching(t *testing.T) {
	// Oversized runtime policy rejected.
	oversized := make([]byte, MaxPolicyBytes+1)
	if _, err := ParseRuntimePolicy(oversized); err == nil {
		t.Fatal("expected oversized runtime policy rejection")
	}

	// Invalid YAML rejected.
	if _, err := ParseRuntimePolicy([]byte(":::[bad")); err == nil {
		t.Fatal("expected invalid YAML rejection")
	}

	// Wrong apiVersion rejected.
	if _, err := ParseRuntimePolicy([]byte("apiVersion: lasa.runtime-policy/v2\nrules:\n  - id: R1\n")); err == nil {
		t.Fatal("expected wrong apiVersion rejection")
	}

	// Zero rules rejected.
	if _, err := ParseRuntimePolicy([]byte("apiVersion: lasa.runtime-policy/v1\nname: empty\nrules: []\n")); err == nil {
		t.Fatal("expected empty runtime policy rules rejection")
	}

	// Too many rules rejected.
	var sb strings.Builder
	sb.WriteString("apiVersion: lasa.runtime-policy/v1\nname: many\nrules:\n")
	for i := 0; i <= MaxPolicyRules; i++ {
		fmt.Fprintf(&sb, "  - id: RT-%d\n    event_kind: exec\n", i)
	}
	if _, err := ParseRuntimePolicy([]byte(sb.String())); err == nil {
		t.Fatal("expected error for exceeding MaxPolicyRules")
	}

	// Empty mode defaults to observe_only.
	defaultModeYAML := []byte(`apiVersion: lasa.runtime-policy/v1
name: default-observe
version: "1"
rules:
  - id: RT-NET
    title: Observe root outbound 4444
    severity: critical
    event_kind: connect
    commands: [nc, curl]
    ports: [4444, 8443]
    uid_equals: 0
    explanation: "Observed root connect to suspicious port."
`)
	rp, err := ParseRuntimePolicy(defaultModeYAML)
	if err != nil {
		t.Fatalf("ParseRuntimePolicy default mode failed: %v", err)
	}
	if rp.Mode != "observe_only" {
		t.Fatalf("expected default mode observe_only, got %q", rp.Mode)
	}

	events := []domain.RuntimeEvent{
		{ID: "e-kind-miss", Kind: "exec", Command: "curl", UID: 0, Port: 4444},
		{ID: "e-uid-miss", Kind: "connect", Command: "curl", UID: 1000, Port: 4444},
		{ID: "e-cmd-miss", Kind: "connect", Command: "wget", UID: 0, Port: 4444},
		{ID: "e-port-miss", Kind: "connect", Command: "curl", UID: 0, Port: 443},
		{ID: "e-match", Kind: "CONNECT", Command: "CURL", UID: 0, Port: 8443},
	}

	rep := SimulateRuntimePolicy(rp, events, 0)
	if rep.CoverageGap || rep.LostEvents != 0 {
		t.Fatalf("expected no coverage gap when lost=0, got %+v", rep)
	}
	if len(rep.Limitations) != 1 {
		t.Fatalf("expected 1 baseline limitation when lost=0, got %+v", rep.Limitations)
	}
	if rep.WouldDenyCount != 1 || rep.WouldDenyEvents[0].Event.ID != "e-match" {
		t.Fatalf("expected only e-match to hit, got %+v", rep.WouldDenyEvents)
	}
}
