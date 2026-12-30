package report

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/jasonachkar/lasa/internal/domain"
)

func TestSecureObsExportPreservesIncompleteSanitizesSecretsAndIsDeterministic(t *testing.T) {
	completed := time.Date(2026, 12, 13, 18, 0, 0, 0, time.UTC)
	snap := domain.Snapshot{
		Schema:         domain.SchemaVersion,
		ScannerVersion: "0.7.0",
		ScanID:         "scan-so-1",
		Profile:        "standard",
		Completed:      completed,
		Complete:       false,
		Host:           domain.Host{ID: "h-so", OS: "linux", Architecture: "amd64", Distribution: "Ubuntu 24.04", Kernel: "6.8.0"},
		Platform:       &domain.PlatformInfo{Environment: "native", Limitations: []string{"unprivileged scan"}},
		Packages:       []domain.Package{{Name: "openssl", Version: "3.0.13", Manager: "apt"}},
		Graph: domain.Graph{
			Nodes: []domain.Node{{ID: "p1", Kind: "process", Label: "nginx"}, {ID: "s1", Kind: "socket", Label: "0.0.0.0:443"}},
			Edges: []domain.Edge{{From: "p1", To: "s1", Type: "listensOn", Evidence: []string{"ev1"}}},
		},
		ControlResults: []domain.ControlResult{{
			ID: "LASA-KRN-001", Domain: "kernel", Status: domain.ControlUnknown,
			Actual: "Bearer synthetic_secret_token_9876543210 and $6$rounds=5000$saltsaltsalt$hashhashhashhashhashhash",
		}},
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

	raw1, err := Render(snap, "secureobs")
	if err != nil {
		t.Fatalf("Render secureobs failed: %v", err)
	}
	raw2, err := Render(snap, "secureobs")
	if err != nil {
		t.Fatalf("Render secureobs second pass failed: %v", err)
	}
	if !bytes.Equal(raw1, raw2) {
		t.Fatal("SecureObs export must be byte-deterministic for the same snapshot")
	}
	var got SecureObsHostExport
	if err := json.Unmarshal(raw1, &got); err != nil {
		t.Fatalf("invalid SecureObs JSON: %v", err)
	}
	if got.Schema != SecureObsExportSchema || got.OS != "linux" || got.ScanComplete {
		t.Fatalf("unexpected SecureObs export envelope: %+v", got)
	}
	if got.PostureSummary.Verdict != string(domain.VerdictInconclusive) || got.PostureSummary.UnknownControls != 1 {
		t.Fatalf("SecureObs export must preserve incomplete/inconclusive posture: %+v", got.PostureSummary)
	}
	if len(got.GraphSummary.Nodes) != 2 || len(got.GraphSummary.Edges) != 1 {
		t.Fatalf("SecureObs export must include referenced nodes alongside edges: %+v", got.GraphSummary)
	}
	if strings.Contains(string(raw1), "synthetic_secret_token") || strings.Contains(string(raw1), "$6$rounds") {
		t.Fatalf("CRITICAL: sensitive bearer token or password hash leaked into SecureObs export: %s", string(raw1))
	}
	for _, tok := range []string{
		"AS" + "IA0000000000000000",
		"gl" + "pat-" + "synthetic_0123456789abcdef",
		"xo" + "xb-0123456789-abcdef",
	} {
		if got := sanitizeExportText("leak=" + tok); strings.Contains(got, tok) {
			t.Fatalf("sanitizeExportText leaked token prefix %q: %q", tok[:5], got)
		}
	}
}
