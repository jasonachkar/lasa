package remediation

import (
	"testing"

	"github.com/jasonachkar/lasa/internal/domain"
)

func TestCounterfactualRemediationRanking(t *testing.T) {
	snap := &domain.Snapshot{
		Host:       domain.Host{ID: "h-rem"},
		Assessment: &domain.BaselineAssessment{Baseline: "server"},
		ControlResults: []domain.ControlResult{
			{ID: "LASA-SSH-001", Domain: "ssh", Severity: "critical", Mandatory: true, Status: domain.ControlFail, Remediation: "Disable PermitRootLogin", Verification: "sshd -T"},
			{ID: "LASA-SSH-002", Domain: "ssh", Severity: "high", Mandatory: true, Status: domain.ControlFail, Remediation: "Disable PasswordAuthentication"},
			{ID: "LASA-LOG-001", Domain: "logging", Severity: "low", Mandatory: false, Status: domain.ControlFail, Remediation: "Enable logrotate"},
			{ID: "LASA-KRN-001", Domain: "kernel", Severity: "high", Mandatory: true, Status: domain.ControlPass},
		},
	}

	plan := Simulate(snap)
	if plan.TotalFailures != 3 || len(plan.Actions) != 3 {
		t.Fatalf("expected 3 resource-specific typed actions for 3 failed controls, got %+v", plan)
	}
	if plan.Actions[0].ControlID != "LASA-SSH-001" || plan.Actions[0].MandatoryResolved != 1 {
		t.Fatalf("expected critical mandatory LASA-SSH-001 to rank first, got %+v", plan.Actions[0])
	}
	if !plan.Actions[0].RecommendationOnly || plan.Actions[0].Executable || plan.Actions[0].RiskTier != "high" {
		t.Fatalf("expected SSH action to remain high-risk recommendation-only, got %+v", plan.Actions[0])
	}
	if plan.Actions[2].ControlID != "LASA-LOG-001" {
		t.Fatalf("expected low non-mandatory LASA-LOG-001 to rank last, got %+v", plan.Actions[2])
	}
}
