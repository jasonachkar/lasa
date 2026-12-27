package correlation

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/jasonachkar/lasa/internal/domain"
	"github.com/jasonachkar/lasa/internal/rules"
)

func TestEvaluationsCarryRuleVersionForNegativeEvidence(t *testing.T) {
	s := domain.Snapshot{Graph: domain.Graph{Nodes: []domain.Node{{ID: "file", Kind: "file"}}}, Observations: []domain.Observation{{ID: "o", Key: "file.write_candidate", Subject: "file", State: domain.Observed, Value: "false"}}}
	Evaluate(&s, []rules.Rule{{ID: "check", Version: "2.3", Subject: "file", When: rules.Condition{Predicate: "file.write_candidate", Op: "eq", Value: true}}})
	raw, err := json.Marshal(s.Evaluations)
	if err != nil || len(s.Evaluations) != 1 || s.Evaluations[0].State != domain.NotObserved || !strings.Contains(string(raw), `"rule_version":"2.3"`) {
		t.Errorf("missing rule version in negative evaluation: %s", raw)
	}
}
