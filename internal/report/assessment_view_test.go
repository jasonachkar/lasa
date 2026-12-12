package report

import (
	"strings"
	"testing"
	"time"

	"github.com/clipperhouse/displaywidth"
	"github.com/jasonachkar/lasa/internal/domain"
)

func TestAssessmentPanelsWidthAndColorParity(t *testing.T) {
	s := domain.Snapshot{
		Schema:         domain.SchemaVersion,
		ScannerVersion: "0.5.0-test",
		ScanID:         "abcdef1234567890",
		Started:        time.Date(2026, 12, 12, 10, 0, 0, 0, time.UTC),
		Completed:      time.Date(2026, 12, 12, 10, 0, 2, 0, time.UTC),
		Profile:        "deep",
		Complete:       true,
		Host:           domain.Host{ID: "h1", OS: "linux", Architecture: "amd64", Distribution: "Ubuntu 24.04", Kernel: "6.8.0"},
		Platform: &domain.PlatformInfo{
			DistroID:       "ubuntu",
			DistroVersion:  "24.04",
			Environment:    "wsl2",
			PackageManager: "apt",
			Limitations:    []string{"Windows host firewall and BitLocker are outside Linux scan scope."},
		},
		Packages: []domain.Package{{Name: "openssl", Version: "3.0.13-0ubuntu3.2", Manager: "apt"}},
		Vulnerabilities: []domain.Vulnerability{
			{ID: "CVE-2024-9999", Package: "openssl", InstalledVersion: "3.0.13-0ubuntu3.2", FixedVersion: "3.0.13-0ubuntu3.4", Severity: "critical", Ecosystem: "Ubuntu:24.04", AdvisorySource: "OSV/Ubuntu:24.04"},
		},
		VulnDB: &domain.VulnDBStatus{Available: true, AgeHours: 4, AdvisoryCount: 1500, DistroCovered: true, Source: "OSV"},
		ControlResults: []domain.ControlResult{
			{ID: "LASA-WSL-001", Title: "WSL Windows binary interop restricted", Domain: "wsl", Status: domain.ControlFail, Severity: "high", Mandatory: true, Actual: "true"},
			{ID: "LASA-KRN-001", Title: "Full ASLR enabled", Domain: "kernel", Status: domain.ControlPass, Severity: "high", Mandatory: true, Actual: "2"},
		},
		Assessment: &domain.BaselineAssessment{
			Baseline:          "wsl",
			AutoDetected:      true,
			Verdict:           domain.VerdictFail,
			VerdictReason:     "1 mandatory control(s) failed under the wsl baseline",
			TotalControls:     2,
			MandatoryControls: 2,
			Passed:            1,
			Failed:            1,
			MandatoryFailed:   1,
			DomainSummary: []domain.DomainSummary{
				{Domain: "kernel", Total: 1, Passed: 1},
				{Domain: "wsl", Total: 1, Failed: 1},
			},
		},
	}

	for _, w := range []int{32, 44, 60, 80, 100, 120, 180} {
		colored := string(RenderTerminal(s, TerminalOptions{Width: w, Color: true, TrueColor: true, Compact: true}))
		mono := string(RenderTerminal(s, TerminalOptions{Width: w, Color: false, Compact: true}))
		if stripSGR(colored) != mono {
			t.Fatalf("width %d: stripSGR(colored) != mono", w)
		}
		for i, line := range strings.Split(mono, "\n") {
			if lw := displaywidth.String(line); lw > w {
				t.Errorf("width %d line %d exceeds width (%d > %d): %q", w, i+1, lw, w, line)
			}
		}
		if !strings.Contains(mono, "SECURITY BASELINE") || !strings.Contains(mono, "FAIL") {
			t.Fatalf("width %d: expected assessment verdict in rendered output", w)
		}
		if w >= 60 && !strings.Contains(mono, "CVE-2024-9999") {
			t.Fatalf("width %d: expected CVE-2024-9999 in rendered output", w)
		}
	}
}
