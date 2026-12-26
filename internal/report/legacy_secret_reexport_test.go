package report

import (
	"bytes"
	"encoding/json"
	"testing"
	"time"

	"github.com/jasonachkar/lasa/internal/domain"
)

func TestLegacyReportContainingRedisSecretIsSanitizedOnReexport(t *testing.T) {
	secret := "LASA_SYNTH_" + "VAL_" + "legacy0498"
	now := time.Now().UTC()
	legacy := domain.Snapshot{
		Schema:         domain.SchemaVersion,
		ScannerVersion: "0.11.0",
		ScanID:         "scan-legacy-redis",
		Started:        now,
		Completed:      now,
		Profile:        "standard",
		Host:           domain.Host{ID: "h-legacy", OS: "linux", Architecture: "amd64"},
		Graph:          domain.Graph{Nodes: []domain.Node{{ID: "h-legacy", Kind: "host", Label: "legacy"}}},
		Observations: []domain.Observation{{
			ID: "obs-redis", Subject: "h-legacy", Key: "lnx4.cfg.redis_conf.requirepass",
			Value: secret, State: domain.Observed, Source: "/etc/redis/redis.conf",
			Collector: "hardening-v4", At: now,
		}},
		Findings: []domain.Finding{{
			ID: "f-legacy", RuleID: "LASA-LNX-CFG-0498", RuleVersion: "1",
			Title: "Redis requires client authentication", Description: "requirepass " + secret,
			Subject: "h-legacy", Severity: "critical", Confidence: "high", Exposure: domain.Local,
			Evidence: []string{"obs-redis"}, Remediation: "Configure requirepass",
		}},
	}
	raw, err := json.Marshal(legacy)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Contains(raw, []byte(secret)) {
		t.Fatal("fixture must contain the synthetic secret before re-export")
	}
	decoded, err := Decode(raw)
	if err != nil {
		t.Fatal(err)
	}
	for _, format := range []string{"json", "html", "sarif", "terminal", "secureobs"} {
		out, err := Render(decoded, format)
		if err != nil {
			t.Fatalf("Render(%s): %v", format, err)
		}
		if bytes.Contains(out, []byte(secret)) {
			t.Fatalf("legacy report re-export leaked Redis secret in %s", format)
		}
	}
}
