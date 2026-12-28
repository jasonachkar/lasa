package report

import (
	"bytes"
	"strings"
	"testing"
	"time"

	"github.com/jasonachkar/lasa/internal/domain"
)

func TestSyntheticSecretNeverLeaksAcrossReportFormats(t *testing.T) {
	synthSecret := "LASA_SYNTH_" + "VAL_" + "9f8e7d6c5b4a"
	now := time.Now().UTC()

	s := domain.Snapshot{
		Schema:         domain.SchemaVersion,
		ScannerVersion: "test",
		ScanID:         "scan-secret-test",
		Started:        now,
		Completed:      now,
		Profile:        "standard",
		Host:           domain.Host{ID: "h-1", OS: "linux", Architecture: "amd64"},
		Observations: []domain.Observation{
			{
				ID:        "obs-redis",
				Subject:   "h-1",
				Key:       "lnx4.cfg.redis_conf.requirepass",
				Value:     synthSecret,
				State:     domain.Observed,
				Source:    "/etc/redis/redis.conf",
				Collector: "hardening-v4",
				At:        now,
			},
			{
				ID:        "obs-inline",
				Subject:   "h-1",
				Key:       "generic.info",
				Value:     "requirepass " + synthSecret,
				State:     domain.Observed,
				Source:    "/etc/redis/redis.conf",
				Collector: "hardening-v4",
				At:        now,
			},
		},
		Findings: []domain.Finding{
			{
				ID:          "f-1",
				RuleID:      "LASA-TEST-001",
				RuleVersion: "1",
				Title:       "Redis auth leak check",
				Description: "Found api_key=" + synthSecret,
				Subject:     "h-1",
				Severity:    "high",
				Confidence:  "high",
				Exposure:    domain.Local,
				Evidence:    []string{"obs-redis", "obs-inline"},
				Remediation: "Remove inline secret",
			},
		},
		Diagnostics: []domain.Diagnostic{
			{
				Code:        "TEST",
				Component:   "test",
				Operation:   "parse",
				Target:      "/etc/redis/redis.conf",
				Cause:       "password_leak bearer " + synthSecret + "0123456789",
				Impact:      "test",
				Remediation: "test",
			},
		},
	}

	for _, fmtName := range []string{"json", "html", "sarif", "terminal", "secureobs"} {
		out, err := Render(s, fmtName)
		if err != nil {
			t.Fatalf("Render(%s) failed: %v", fmtName, err)
		}
		if bytes.Contains(out, []byte(synthSecret)) {
			t.Fatalf("SECURITY REGRESSION: synthetic secret leaked in %s output!", fmtName)
		}
		if fmtName == "json" && !strings.Contains(string(out), domain.PresenceConfigured) {
			t.Fatalf("expected sanitized JSON to record %q presence state", domain.PresenceConfigured)
		}
	}

	expOut := RenderExplanation(s, s.Findings[0], s.Observations, nil, TerminalOptions{Width: 100})
	if bytes.Contains(expOut, []byte(synthSecret)) {
		t.Fatalf("SECURITY REGRESSION: synthetic secret leaked in RenderExplanation output!")
	}
}
