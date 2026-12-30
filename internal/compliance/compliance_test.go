package compliance

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/jasonachkar/lasa/internal/domain"
)

func TestEvaluateAllFrameworksAndHonestUnknowns(t *testing.T) {
	s := domain.Snapshot{
		ScanID: "scan-1",
		Host:   domain.Host{ID: "h1", OS: "darwin"},
		ControlResults: []domain.ControlResult{
			{ID: "C-SSH-1", Domain: "macos-ssh", Status: domain.ControlPass},
			{ID: "C-SSH-2", Domain: "macos-ssh", Status: domain.ControlUnknown},
			{ID: "C-FW-1", Domain: "firewall", Status: domain.ControlFail},
			{ID: "C-ACCT-1", Domain: "accounts", Status: domain.ControlPass},
			{ID: "C-LOG-1", Domain: "logging", Status: domain.ControlUnknown},
			{ID: "C-VULN-1", Domain: "vuln", Status: domain.ControlNotApplicable},
			{ID: "C-STOR-1", Domain: "storage", Status: domain.ControlPass},
			{ID: "C-KERN-1", Domain: "kernel", Status: domain.ControlPass},
			{ID: "C-SVC-1", Domain: "services", Status: domain.ControlPass},
			{ID: "C-MISC-1", Domain: "other-custom", Status: domain.ControlPass},
		},
	}

	rep := Evaluate(s)
	if rep.Schema != SchemaVersion || len(rep.Frameworks) != len(AllFrameworks) {
		t.Fatalf("unexpected report header: schema=%q frameworks=%d", rep.Schema, len(rep.Frameworks))
	}

	for _, fw := range rep.Frameworks {
		if fw.Total != 10 || fw.Passed != 6 || fw.Failed != 1 || fw.Unknown != 2 || fw.NotApplicable != 1 {
			t.Errorf("%s: unexpected counts %+v", fw.ID, fw)
		}
		// 7 conclusive out of 9 applicable -> 77.8%; 6 passed out of 7 conclusive -> 85.7%.
		if fw.ConclusivePercent != 77.8 || fw.PassPercentOfConclusive != 85.7 {
			t.Errorf("%s: unexpected percentages conclusive=%.1f pass=%.1f", fw.ID, fw.ConclusivePercent, fw.PassPercentOfConclusive)
		}
		// Requirement containing an unknown control MUST NOT report "pass".
		sawUnknown := false
		sawFail := false
		for _, req := range fw.Requirements {
			if req.Unknown > 0 && req.Status == "pass" {
				t.Errorf("%s/%s: requirement with UNKNOWN falsely reported pass", fw.ID, req.RequirementID)
			}
			if req.Status == "unknown" {
				sawUnknown = true
			}
			if req.Status == "fail" {
				sawFail = true
			}
		}
		if !sawUnknown || !sawFail {
			t.Errorf("%s: expected both unknown and fail requirements", fw.ID)
		}
	}

	raw, err := RenderJSON(rep)
	if err != nil {
		t.Fatalf("RenderJSON failed: %v", err)
	}
	var decoded Report
	if err := json.Unmarshal(raw, &decoded); err != nil {
		t.Fatalf("invalid JSON: %v", err)
	}
	txt := RenderText(rep)
	if !strings.Contains(txt, "NIST SP 800-53 Rev. 5") || !strings.Contains(txt, "UNKNOWN=2") {
		t.Fatalf("unexpected text output:\n%s", txt)
	}
}

func TestEvaluateEmptyAndNAOnlySnapshot(t *testing.T) {
	empty := Evaluate(domain.Snapshot{ScanID: "empty", Host: domain.Host{ID: "h0", OS: "linux"}})
	for _, fw := range empty.Frameworks {
		if fw.Total != 0 || fw.ConclusivePercent != 0 || fw.PassPercentOfConclusive != 0 {
			t.Fatalf("expected zeroed empty framework summary, got %+v", fw)
		}
	}

	naOnly := Evaluate(domain.Snapshot{
		ScanID: "na",
		Host:   domain.Host{ID: "h0", OS: "linux"},
		ControlResults: []domain.ControlResult{
			{ID: "C-1", Domain: "vuln", Status: domain.ControlNotApplicable},
		},
	})
	for _, fw := range naOnly.Frameworks {
		if fw.NotApplicable != 1 || fw.Requirements[0].Status != "not_applicable" {
			t.Fatalf("expected not_applicable requirement, got %+v", fw)
		}
	}
}
