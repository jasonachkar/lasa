package cli

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/jasonachkar/lasa/internal/domain"
	"github.com/jasonachkar/lasa/internal/report"
)

func TestIntelCLICommandsRemediatePolicyAndCycloneDX(t *testing.T) {
	tmp := t.TempDir()
	now := time.Date(2026, 6, 1, 0, 0, 0, 0, time.UTC)
	snap := domain.Snapshot{
		Schema:         domain.SchemaVersion,
		ScanID:         "scan-intel-01",
		ScannerVersion: "0.6.0",
		Profile:        "deep",
		Started:        now,
		Completed:      now,
		Host:           domain.Host{ID: "h-cli", OS: "linux", Architecture: "amd64", Distribution: "Ubuntu 24.04"},
		Packages: []domain.Package{
			{Name: "openssl", Version: "3.0.13-0ubuntu3", Arch: "amd64", Distro: "ubuntu", Manager: "apt"},
		},
		ControlResults: []domain.ControlResult{
			{ID: "LASA-SSH-001", Domain: "ssh", Severity: "critical", Mandatory: true, Status: domain.ControlFail, Title: "Disable PermitRootLogin", Remediation: "Set PermitRootLogin no"},
		},
		Assessment: &domain.BaselineAssessment{
			Baseline:         "server",
			Verdict:          domain.VerdictFail,
			AssuranceMetrics: &domain.AssuranceMetrics{CompletenessPercent: 95.0},
		},
	}
	rawSnap, err := report.Marshal(snap)
	if err != nil {
		t.Fatal(err)
	}
	reportPath := filepath.Join(tmp, "report.json")
	if err := os.WriteFile(reportPath, rawSnap, 0o600); err != nil {
		t.Fatal(err)
	}

	// 1. lasa report --input report.json --format cyclonedx
	var out, errOut bytes.Buffer
	cmd := New(&out, &errOut)
	cmd.SetArgs([]string{"report", "--input", reportPath, "--format", "cyclonedx"})
	if err := cmd.Execute(); err != nil {
		t.Fatalf("report cyclonedx failed: %v (stderr=%s)", err, errOut.String())
	}
	if !strings.Contains(out.String(), `"bomFormat": "CycloneDX"`) || !strings.Contains(out.String(), "pkg:deb/ubuntu/openssl@") {
		t.Fatalf("unexpected CycloneDX output: %s", out.String())
	}

	// 2. lasa remediate --input report.json --format json
	out.Reset()
	errOut.Reset()
	cmd = New(&out, &errOut)
	cmd.SetArgs([]string{"remediate", "--input", reportPath, "--format", "json"})
	if err := cmd.Execute(); err != nil {
		t.Fatalf("remediate failed: %v", err)
	}
	var plan map[string]any
	if err := json.Unmarshal(out.Bytes(), &plan); err != nil {
		t.Fatalf("invalid remediate JSON: %v", err)
	}
	if plan["total_failures"].(float64) != 1 {
		t.Fatalf("expected total_failures=1, got %v", plan)
	}

	// 3. lasa policy check --policy pol.yaml --input report.json (expects exit code 4 on failing control)
	polPath := filepath.Join(tmp, "pol.yaml")
	_ = os.WriteFile(polPath, []byte("apiVersion: lasa.policy/v1\nname: gate\nrules:\n  - id: P1\n    title: SSH root must pass\n    severity: critical\n    type: control_must_pass\n    target: LASA-SSH-001\n"), 0o600)
	out.Reset()
	errOut.Reset()
	cmd = New(&out, &errOut)
	cmd.SetArgs([]string{"policy", "check", "--policy", polPath, "--input", reportPath, "--format", "json"})
	err = cmd.Execute()
	if ExitCode(err) != 4 {
		t.Fatalf("expected exit code 4 on failed policy gate, got err=%v code=%d out=%s", err, ExitCode(err), out.String())
	}
}
