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
	if plan.TotalFailures != 3 || len(plan.Actions) != 2 {
		t.Fatalf("unexpected plan summary: %+v", plan)
	}
	if plan.Actions[0].Domain != "ssh" || plan.Actions[0].MandatoryResolved != 2 {
		t.Fatalf("expected ssh to rank first with 2 mandatory controls resolved, got %+v", plan.Actions[0])
	}
	if plan.Actions[0].BlastRadius != "medium" {
		t.Fatalf("expected ssh blast radius=medium, got %s", plan.Actions[0].BlastRadius)
	}
}
