package cli

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/jasonachkar/lasa/internal/domain"
)

func TestReportCommandSanitizesLegacyRedisSecret(t *testing.T) {
	secret := "LASA_SYNTH_" + "VAL_" + "clilegacy0498"
	now := time.Now().UTC()
	legacy := domain.Snapshot{
		Schema: domain.SchemaVersion, ScannerVersion: "0.11.0", ScanID: "scan-legacy-cli",
		Started: now, Completed: now, Profile: "standard",
		Host:  domain.Host{ID: "h-legacy", OS: "linux", Architecture: "amd64"},
		Graph: domain.Graph{Nodes: []domain.Node{{ID: "h-legacy", Kind: "host", Label: "legacy"}}},
		Observations: []domain.Observation{{
			ID: "obs-redis", Subject: "h-legacy", Key: "lnx4.cfg.redis_conf.requirepass",
			Value: secret, State: domain.Observed, Source: "/etc/redis/redis.conf",
			Collector: "hardening-v4", At: now,
		}},
	}
	raw, err := json.Marshal(legacy)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "legacy.json")
	if err := os.WriteFile(path, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	cmd := reportCommand()
	var buf bytes.Buffer
	cmd.SetOut(&buf)
	cmd.SetErr(&buf)
	cmd.SetArgs([]string{"--input", path, "--format", "json"})
	cmd.SilenceErrors, cmd.SilenceUsage = true, true
	if err := cmd.Execute(); err != nil {
		t.Fatal(err, buf.String())
	}
	if bytes.Contains(buf.Bytes(), []byte(secret)) {
		t.Fatal("lasa report re-exported a legacy Redis secret")
	}
}
