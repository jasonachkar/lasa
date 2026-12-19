package assessment

import (
	"testing"
	"time"

	"github.com/jasonachkar/lasa/internal/domain"
)

// TestLinuxFreezeContract pins the frozen 252-control Linux catalog contract so
// cross-platform Windows and macOS additions can never regress Linux control
// IDs, applicability, baseline verdicts, or report schema compatibility.
func TestLinuxFreezeContract(t *testing.T) {
	specs := Catalog()
	linuxCount := 0
	seen := make(map[string]bool, len(specs))
	domains := make(map[string]int)

	for _, s := range specs {
		if seen[s.ID] {
			t.Fatalf("duplicate control ID in catalog: %s", s.ID)
		}
		seen[s.ID] = true
		if s.Title == "" || s.Domain == "" || s.Severity == "" || s.Expected == "" || s.Remediation == "" {
			t.Fatalf("control %s missing mandatory metadata fields", s.ID)
		}
		if ok, _ := s.AppliesToOS("linux"); ok {
			linuxCount++
			domains[s.Domain]++
			// Frozen Linux controls must NOT accidentally apply to Windows or macOS.
			if okW, _ := s.AppliesToOS("windows"); okW && len(s.SupportedOS) == 0 {
				t.Fatalf("Linux control %s must not apply to windows by default", s.ID)
			}
			if okD, _ := s.AppliesToOS("darwin"); okD && len(s.SupportedOS) == 0 {
				t.Fatalf("Linux control %s must not apply to darwin by default", s.ID)
			}
		}
	}
	if linuxCount != 252 {
		t.Fatalf("Linux control freeze violated: expected exactly 252 Linux controls, got %d", linuxCount)
	}
	if len(domains) < 20 {
		t.Fatalf("expected >= 20 Linux security domains, got %d", len(domains))
	}

	// Verify baseline evaluation determinism across all 6 Linux baselines.
	now := time.Date(2026, 12, 19, 12, 0, 0, 0, time.UTC)
	for _, bl := range []string{"general", "workstation", "server", "hardened", "container", "wsl"} {
		snap := &domain.Snapshot{
			Schema:    domain.SchemaVersion,
			ScanID:    "freeze-" + bl,
			Completed: now,
			Host:      domain.Host{ID: "h-freeze", OS: "linux", Architecture: "amd64"},
			Platform:  &domain.PlatformInfo{Environment: "native"},
		}
		if bl == "container" {
			snap.Platform.Environment = "container"
		} else if bl == "wsl" {
			snap.Platform.Environment = "wsl2"
		}
		r1, a1, _ := Evaluate(snap, Options{Baseline: bl})
		r2, a2, _ := Evaluate(snap, Options{Baseline: bl})
		if len(r1) != len(r2) || a1.PolicyFingerprint == "" || a1.PolicyFingerprint != a2.PolicyFingerprint {
			t.Fatalf("baseline %s evaluation non-deterministic or missing policy fingerprint", bl)
		}
		if a1.Verdict == domain.VerdictPass {
			t.Fatalf("empty Linux snapshot under baseline %s must never produce PASS", bl)
		}
	}

	// Verify Report schema v1 constant remains unchanged.
	if domain.SchemaVersion != "lasa.report/v1" {
		t.Fatalf("domain.SchemaVersion changed from lasa.report/v1 to %q", domain.SchemaVersion)
	}
}
