package report

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/jasonachkar/lasa/internal/domain"
)

func TestSecureObsExportPreservesIncompleteAndUncertainty(t *testing.T) {
	snap := domain.Snapshot{
		Schema:         domain.SchemaVersion,
		ScannerVersion: "0.7.0",
		ScanID:         "scan-so-1",
		Profile:        "standard",
		Complete:       false,
		Host:           domain.Host{ID: "h-so", OS: "linux", Architecture: "amd64", Distribution: "Ubuntu 24.04", Kernel: "6.8.0"},
		Platform:       &domain.PlatformInfo{Environment: "native", Limitations: []string{"unprivileged scan"}},
		Packages:       []domain.Package{{Name: "openssl", Version: "3.0.13", Manager: "apt"}},
		ControlResults: []domain.ControlResult{{ID: "LASA-KRN-001", Domain: "kernel", Status: domain.ControlUnknown}},
		Assessment: &domain.BaselineAssessment{
			Baseline:      "server",
			Verdict:       domain.VerdictInconclusive,
			VerdictReason: "1 mandatory control unknown",
			TotalControls: 1,
			Unknown:       1,
			AssuranceMetrics: &domain.AssuranceMetrics{
				CompletenessPercent: 0,
				PrivilegeScope:      "unprivileged",
			},
		},
	}

	raw, err := Render(snap, "secureobs")
	if err != nil {
		t.Fatalf("Render secureobs failed: %v", err)
	}
	var got SecureObsHostExport
	if err := json.Unmarshal(raw, &got); err != nil {
		t.Fatalf("invalid SecureObs JSON: %v", err)
	}
	if got.Schema != SecureObsExportSchema || got.OS != "linux" || got.ScanComplete {
		t.Fatalf("unexpected SecureObs export envelope: %+v", got)
	}
	if got.PostureSummary.Verdict != string(domain.VerdictInconclusive) || got.PostureSummary.UnknownControls != 1 {
		t.Fatalf("SecureObs export must preserve incomplete/inconclusive posture: %+v", got.PostureSummary)
	}
	if strings.Contains(string(raw), "PRIVATE KEY") {
		t.Fatal("unexpected secret marker in SecureObs export")
	}
}
