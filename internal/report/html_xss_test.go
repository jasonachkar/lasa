package report

import (
	"strings"
	"testing"

	"github.com/jasonachkar/lasa/internal/domain"
)

func TestHTMLReportEscapesHostileInputAndSeparatesOSAndVerdict(t *testing.T) {
	payload := `<script>alert("xss")</script>`
	s := domain.Snapshot{
		Schema:         domain.SchemaVersion,
		ScanID:         "scan-" + payload,
		ScannerVersion: "test",
		Host: domain.Host{
			ID:           "host-1",
			OS:           "darwin",
			Architecture: "arm64",
			Scope:        payload,
		},
		Assessment: &domain.BaselineAssessment{
			Baseline:      "macos-apple-silicon",
			Verdict:       domain.VerdictInconclusive,
			VerdictReason: "missing evidence " + payload,
			TotalControls: 10,
			Passed:        4,
			Failed:        0,
			Unknown:       6,
			NotApplicable: 0,
			DomainSummary: []domain.DomainSummary{
				{Domain: "macos-platform", Total: 10, Passed: 4, Unknown: 6},
			},
			AssuranceMetrics: &domain.AssuranceMetrics{
				ReasonCodeBreakdown: map[string]int{"MISSING_EVIDENCE": 6},
			},
		},
		Findings: []domain.Finding{
			{
				ID:          "f1",
				RuleID:      "LASA-TEST-001",
				Title:       "Title " + payload,
				Severity:    "high",
				Confidence:  "high",
				Description: payload,
				Remediation: payload,
			},
		},
	}
	raw, err := Render(s, "html")
	if err != nil {
		t.Fatalf("HTML render failed: %v", err)
	}
	out := string(raw)
	if strings.Contains(out, "<script>alert") {
		t.Fatal("rendered HTML contains unescaped <script> tag!")
	}
	if !strings.Contains(out, "macOS attack surface report") {
		t.Fatal("expected OS-aware macOS heading")
	}
	if !strings.Contains(out, "INCONCLUSIVE") || !strings.Contains(out, "40.0%") || !strings.Contains(out, "MISSING_EVIDENCE") {
		t.Fatal("expected separated Verdict, Conclusive %, and Unknown reason breakdown in HTML")
	}
	if strings.Contains(out, "https://") || strings.Contains(out, "http://") {
		t.Fatal("offline HTML report must not reference external URLs")
	}
}
