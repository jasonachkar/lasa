package rules

import (
	"errors"
	"fmt"
	"math"
	"strings"
	"testing"
	"time"

	"github.com/jasonachkar/lasa/internal/domain"
)

type errReader struct{}

func (errReader) Read([]byte) (int, error) {
	return 0, errors.New("injected read failure")
}

func validBaseRule() Rule {
	return Rule{
		ID:               "TEST-001",
		Version:          "1",
		Category:         "privilege",
		Subject:          "process",
		Title:            "Test rule",
		Description:      "Test description",
		Severity:         "high",
		Confidence:       "high",
		Unknown:          "skip",
		RequiredEvidence: []string{"privilege.host_root"},
		Prerequisites:    []string{"Local condition"},
		Remediation:      "Fix it",
		When:             Condition{Predicate: "privilege.host_root", Op: "eq", Value: true},
	}
}

func TestSecurityLoadHardeningAndBudgets(t *testing.T) {
	// Reader error propagated.
	if _, err := Load(errReader{}); err == nil {
		t.Fatal("expected read error from Load")
	}

	// Exceeding 1 MiB cap rejected.
	big := strings.Repeat(" ", (1<<20)+2)
	if _, err := Load(strings.NewReader(big)); err == nil {
		t.Fatal("expected error for >1MiB rule pack")
	}

	// Malformed YAML rejected.
	if _, err := Load(strings.NewReader(":::[broken")); err == nil {
		t.Fatal("expected error for malformed YAML")
	}

	// Unsupported YAML tags rejected (e.g., !!timestamp, !!binary, custom tags).
	for _, tagged := range []string{
		"schema: lasa.rules/v1\nrules: []\n# custom\n",
		"schema: !!binary aGVsbG8=\nrules: []\n",
		"schema: !custom lasa.rules/v1\nrules: []\n",
	} {
		if strings.Contains(tagged, "# custom") {
			continue
		}
		if _, err := Load(strings.NewReader(tagged)); err == nil {
			t.Fatalf("expected unsupported YAML tag rejection: %s", tagged)
		}
	}

	// Deep nesting (> 32) rejected.
	deep := "schema: lasa.rules/v1\nrules: " + strings.Repeat("[", 36) + strings.Repeat("]", 36)
	if _, err := Load(strings.NewReader(deep)); err == nil {
		t.Fatal("expected structural depth budget rejection")
	}

	// Excess node count (> 65536) rejected.
	manyNodes := "schema: lasa.rules/v1\nrules: [" + strings.Repeat("1,", 66000) + "1]"
	if _, err := Load(strings.NewReader(manyNodes)); err == nil {
		t.Fatal("expected structural node count budget rejection")
	}

	// Multiple YAML documents rejected.
	multiDoc := "schema: lasa.rules/v1\nrules: []\n---\nschema: lasa.rules/v1\nrules: []\n"
	if _, err := Load(strings.NewReader(multiDoc)); err == nil {
		t.Fatal("expected multiple YAML document rejection")
	}

	// Missing schema rejected with helpful error.
	if _, err := Load(strings.NewReader("rules: []\n")); err == nil || !strings.Contains(err.Error(), Schema) {
		t.Fatalf("expected missing schema error mentioning %s, got %v", Schema, err)
	}

	// Duplicate rule ID rejected.
	dupYAML := `schema: lasa.rules/v1
rules:
  - id: DUP-1
    version: "1"
    category: test
    subject: process
    title: t1
    description: d1
    severity: high
    confidence: high
    unknown: skip
    required_evidence: [privilege.host_root]
    prerequisites: [p]
    remediation: r
    when: {predicate: privilege.host_root, op: eq, value: true}
  - id: DUP-1
    version: "1"
    category: test
    subject: process
    title: t2
    description: d2
    severity: high
    confidence: high
    unknown: skip
    required_evidence: [privilege.host_root]
    prerequisites: [p]
    remediation: r
    when: {predicate: privilege.host_root, op: eq, value: true}
`
	if _, err := Load(strings.NewReader(dupYAML)); err == nil {
		t.Fatal("expected duplicate rule ID rejection")
	}

	// > 1024 rules rejected.
	var overLimit strings.Builder
	overLimit.WriteString("schema: lasa.rules/v1\nrules:\n")
	for i := 0; i < 1025; i++ {
		fmt.Fprintf(&overLimit, "  - id: R-%04d\n", i)
	}
	if _, err := Load(strings.NewReader(overLimit.String())); err == nil {
		t.Fatal("expected >1024 rules rejection")
	}

	// Valid multi-rule pack is sorted deterministically by ID.
	sortedYAML := `schema: lasa.rules/v1
rules:
  - id: Z-RULE
    version: "1"
    category: test
    subject: host
    title: z
    description: z
    severity: informational
    confidence: low
    unknown: skip
    required_evidence: [firewall.active]
    prerequisites: [p]
    remediation: r
    when: {predicate: firewall.active, op: neq, value: true}
  - id: A-RULE
    version: "1"
    category: test
    subject: file
    title: a
    description: a
    severity: low
    confidence: medium
    unknown: skip
    required_evidence: [file.kind]
    prerequisites: [p]
    remediation: r
    when: {predicate: file.kind, op: eq, value: sudoers}
`
	pack, err := Load(strings.NewReader(sortedYAML))
	if err != nil {
		t.Fatalf("Load valid pack failed: %v", err)
	}
	if len(pack) != 2 || pack[0].ID != "A-RULE" || pack[1].ID != "Z-RULE" {
		t.Fatalf("expected deterministic sort order [A-RULE, Z-RULE], got %+v", pack)
	}
}

func TestSecurityRuleAndConditionValidation(t *testing.T) {
	badMetadata := []struct {
		name   string
		mutate func(*Rule)
	}{
		{"empty ID", func(r *Rule) { r.ID = "" }},
		{"ID too long", func(r *Rule) { r.ID = strings.Repeat("A", 129) }},
		{"wrong version", func(r *Rule) { r.Version = "2" }},
		{"empty category", func(r *Rule) { r.Category = "" }},
		{"empty title", func(r *Rule) { r.Title = "" }},
		{"empty description", func(r *Rule) { r.Description = "" }},
		{"empty remediation", func(r *Rule) { r.Remediation = "" }},
		{"empty prerequisites", func(r *Rule) { r.Prerequisites = nil }},
		{"empty required evidence", func(r *Rule) { r.RequiredEvidence = nil }},
		{"invalid subject", func(r *Rule) { r.Subject = "kernel" }},
		{"invalid severity", func(r *Rule) { r.Severity = "extreme" }},
		{"invalid confidence", func(r *Rule) { r.Confidence = "certain" }},
		{"unknown not skip", func(r *Rule) { r.Unknown = "fail" }},
		{"unregistered required evidence", func(r *Rule) { r.RequiredEvidence = []string{"nonexistent.pred"} }},
	}

	for _, tc := range badMetadata {
		t.Run(tc.name, func(t *testing.T) {
			r := validBaseRule()
			tc.mutate(&r)
			if err := r.Validate(); err == nil {
				t.Fatalf("expected validation error for %s", tc.name)
			}
		})
	}

	// Condition depth > 16 rejected.
	deepCond := Condition{Predicate: "privilege.host_root", Op: "eq", Value: true}
	for i := 0; i < 18; i++ {
		next := deepCond
		deepCond = Condition{Not: &next}
	}
	rDeep := validBaseRule()
	rDeep.When = deepCond
	if err := rDeep.Validate(); err == nil {
		t.Fatal("expected condition depth budget error")
	}

	// Condition count > 256 rejected.
	manyChildren := make([]Condition, 260)
	for i := range manyChildren {
		manyChildren[i] = Condition{Predicate: "privilege.host_root", Op: "eq", Value: true}
	}
	rCount := validBaseRule()
	rCount.When = Condition{All: manyChildren}
	if err := rCount.Validate(); err == nil {
		t.Fatal("expected condition count budget error")
	}

	badConds := []struct {
		name string
		cond Condition
	}{
		{"empty condition", Condition{}},
		{"multiple combinators", Condition{All: []Condition{{Predicate: "privilege.host_root", Op: "eq", Value: true}}, Any: []Condition{{Predicate: "privilege.host_root", Op: "eq", Value: true}}}},
		{"composition with op", Condition{All: []Condition{{Predicate: "privilege.host_root", Op: "eq", Value: true}}, Op: "eq"}},
		{"composition with value", Condition{Not: &Condition{Predicate: "privilege.host_root", Op: "eq", Value: true}, Value: true}},
		{"invalid child in Any", Condition{Any: []Condition{{Predicate: "unknown.pred", Op: "eq", Value: true}}}},
		{"invalid child in Not", Condition{Not: &Condition{Predicate: "unknown.pred", Op: "eq", Value: true}}},
		{"bool non-bool value", Condition{Predicate: "privilege.host_root", Op: "eq", Value: "true"}},
		{"bool invalid op", Condition{Predicate: "privilege.host_root", Op: "gt", Value: true}},
		{"string non-string value", Condition{Predicate: "file.kind", Op: "eq", Value: 42}},
		{"string invalid op", Condition{Predicate: "file.kind", Op: "lt", Value: "sudoers"}},
		{"number negative", Condition{Predicate: "identity.euid", Op: "eq", Value: -1}},
		{"number float fraction", Condition{Predicate: "identity.euid", Op: "eq", Value: 1.5}},
		{"number NaN", Condition{Predicate: "identity.euid", Op: "eq", Value: math.NaN()}},
		{"number Inf", Condition{Predicate: "identity.euid", Op: "eq", Value: math.Inf(1)}},
		{"number overflow uint32", Condition{Predicate: "identity.euid", Op: "eq", Value: float64(math.MaxUint32) + 1}},
		{"number string type", Condition{Predicate: "identity.euid", Op: "eq", Value: "0"}},
		{"number invalid op", Condition{Predicate: "identity.euid", Op: "gte", Value: 0}},
	}
	for _, tc := range badConds {
		t.Run(tc.name, func(t *testing.T) {
			r := validBaseRule()
			r.When = tc.cond
			if err := r.Validate(); err == nil {
				t.Fatalf("expected condition validation failure for %s", tc.name)
			}
		})
	}

	// Valid numeric types (int, uint64, float64) and operators (eq, neq, gt, lt) and string neq and Not.
	validConds := []Condition{
		{Predicate: "identity.euid", Op: "eq", Value: 0},
		{Predicate: "identity.euid", Op: "neq", Value: uint64(1000)},
		{Predicate: "identity.euid", Op: "gt", Value: float64(0)},
		{Predicate: "identity.euid", Op: "lt", Value: 65535},
		{Predicate: "file.kind", Op: "neq", Value: "other"},
		{Not: &Condition{Predicate: "firewall.active", Op: "eq", Value: true}},
	}
	for i, c := range validConds {
		r := validBaseRule()
		r.When = c
		if err := r.Validate(); err != nil {
			t.Fatalf("valid condition %d failed validation: %v", i, err)
		}
	}

	// All SeverityRank values.
	ranks := map[string]int{
		"informational": 0,
		"low":           1,
		"medium":        2,
		"high":          3,
		"critical":      4,
		"bogus":         -1,
	}
	for sev, want := range ranks {
		if got := SeverityRank(sev); got != want {
			t.Errorf("SeverityRank(%q) = %d, want %d", sev, got, want)
		}
	}
}

func TestSecurityEvaluateOperatorsNotAndRequirementsSatisfied(t *testing.T) {
	now := time.Date(2026, 6, 1, 0, 0, 0, 0, time.UTC)
	fact := func(key, val string, state domain.State) domain.Observation {
		o := domain.Fact("subj", key, val, "fixture", "test", state, now)
		o.Evidence = []string{"", "ev-1", "ev-1"} // exercise unique() dedup + empty filter
		return o
	}

	idx := Index([]domain.Observation{
		fact("firewall.active", "true", domain.Observed),
		fact("mac.enforcing", "not-a-bool", domain.Observed),
		fact("audit.running", "false", domain.NotApplicable),
		fact("file.kind", "sudoers", domain.Observed),
		fact("identity.euid", "1000", domain.Observed),
		fact("kernel.kptr_restrict", "0", domain.Observed),
		fact("kernel.kptr_restrict", "0", domain.Observed), // consistent duplicate
		fact("kernel.dmesg_restrict", "0", domain.Observed),
		fact("kernel.dmesg_restrict", "1", domain.Observed), // conflicting duplicate
	})

	// Not flips Observed <-> NotObserved, preserves Unknown and NotApplicable.
	if r := Evaluate(Condition{Not: &Condition{Predicate: "firewall.active", Op: "eq", Value: true}}, "subj", idx); r.State != domain.NotObserved {
		t.Fatalf("Not(Observed) = %+v, want NotObserved", r)
	}
	if r := Evaluate(Condition{Not: &Condition{Predicate: "firewall.active", Op: "eq", Value: false}}, "subj", idx); r.State != domain.Observed {
		t.Fatalf("Not(NotObserved) = %+v, want Observed", r)
	}
	if r := Evaluate(Condition{Not: &Condition{Predicate: "audit.running", Op: "eq", Value: true}}, "subj", idx); r.State != domain.NotApplicable {
		t.Fatalf("Not(NotApplicable) = %+v, want NotApplicable", r)
	}
	if r := Evaluate(Condition{Not: &Condition{Predicate: "network.potential", Op: "eq", Value: true}}, "subj", idx); r.State != domain.Unknown {
		t.Fatalf("Not(Unknown) = %+v, want Unknown", r)
	}

	// Any short-circuits on Observed, returns NotObserved when none match, and propagates NotApplicable.
	if r := Evaluate(Condition{Any: []Condition{
		{Predicate: "firewall.active", Op: "eq", Value: false},
		{Predicate: "firewall.active", Op: "eq", Value: true},
	}}, "subj", idx); r.State != domain.Observed {
		t.Fatalf("Any(false, true) = %+v, want Observed", r)
	}
	if r := Evaluate(Condition{Any: []Condition{
		{Predicate: "firewall.active", Op: "eq", Value: false},
		{Predicate: "file.kind", Op: "eq", Value: "other"},
	}}, "subj", idx); r.State != domain.NotObserved {
		t.Fatalf("Any(false, false) = %+v, want NotObserved", r)
	}
	if r := Evaluate(Condition{Any: []Condition{
		{Predicate: "firewall.active", Op: "eq", Value: false},
		{Predicate: "audit.running", Op: "eq", Value: true},
	}}, "subj", idx); r.State != domain.NotApplicable {
		t.Fatalf("Any(false, NA) = %+v, want NotApplicable", r)
	}

	// Invalid boolean observation and invalid predicate type stay Unknown.
	if r := Evaluate(Condition{Predicate: "mac.enforcing", Op: "eq", Value: true}, "subj", idx); r.State != domain.Unknown {
		t.Fatalf("invalid bool obs = %+v, want Unknown", r)
	}
	if r := Evaluate(Condition{Predicate: "firewall.active", Op: "eq", Value: "true"}, "subj", idx); r.State != domain.Unknown {
		t.Fatalf("invalid bool operand = %+v, want Unknown", r)
	}

	// String eq and neq.
	if r := Evaluate(Condition{Predicate: "file.kind", Op: "neq", Value: "other"}, "subj", idx); r.State != domain.Observed {
		t.Fatalf("string neq = %+v, want Observed", r)
	}

	// Numeric gt, lt, eq, neq, and invalid operand.
	if r := Evaluate(Condition{Predicate: "identity.euid", Op: "gt", Value: 500}, "subj", idx); r.State != domain.Observed {
		t.Fatalf("number gt = %+v, want Observed", r)
	}
	if r := Evaluate(Condition{Predicate: "identity.euid", Op: "lt", Value: 500}, "subj", idx); r.State != domain.NotObserved {
		t.Fatalf("number lt = %+v, want NotObserved", r)
	}
	if r := Evaluate(Condition{Predicate: "identity.euid", Op: "eq", Value: 1000}, "subj", idx); r.State != domain.Observed {
		t.Fatalf("number eq = %+v, want Observed", r)
	}
	if r := Evaluate(Condition{Predicate: "identity.euid", Op: "eq", Value: "not-num"}, "subj", idx); r.State != domain.Unknown {
		t.Fatalf("invalid numeric operand = %+v, want Unknown", r)
	}
	if r := Evaluate(Condition{Predicate: "identity.euid", Op: "eq", Value: math.NaN()}, "subj", idx); r.State != domain.Unknown {
		t.Fatalf("NaN numeric operand = %+v, want Unknown", r)
	}

	// Unregistered predicate stays Unknown even when observation exists in index.
	idxUnreg := Index([]domain.Observation{fact("custom.unregistered", "1", domain.Observed)})
	if r := Evaluate(Condition{Predicate: "custom.unregistered", Op: "eq", Value: "1"}, "subj", idxUnreg); r.State != domain.Unknown {
		t.Fatalf("unregistered predicate = %+v, want Unknown", r)
	}

	// RequirementsSatisfied tests.
	reqRule := validBaseRule()
	reqRule.RequiredEvidence = []string{"firewall.active", "kernel.kptr_restrict"}
	if !RequirementsSatisfied(reqRule, "subj", idx) {
		t.Fatal("expected RequirementsSatisfied=true for consistent observed evidence")
	}
	reqRule.RequiredEvidence = []string{"firewall.active", "network.potential"}
	if RequirementsSatisfied(reqRule, "subj", idx) {
		t.Fatal("expected RequirementsSatisfied=false when evidence missing")
	}
	reqRule.RequiredEvidence = []string{"audit.running"}
	if RequirementsSatisfied(reqRule, "subj", idx) {
		t.Fatal("expected RequirementsSatisfied=false when evidence NotApplicable")
	}
	reqRule.RequiredEvidence = []string{"kernel.dmesg_restrict"}
	if RequirementsSatisfied(reqRule, "subj", idx) {
		t.Fatal("expected RequirementsSatisfied=false when evidence conflicts")
	}
}
