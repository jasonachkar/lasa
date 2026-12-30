package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/jasonachkar/lasa/internal/evidence"
)

func runFleetCLI(t *testing.T, args ...string) (string, string, error) {
	t.Helper()
	var out, errBuf bytes.Buffer
	cmd := New(&out, &errBuf)
	cmd.SetArgs(args)
	err := cmd.ExecuteContext(context.Background())
	return out.String(), errBuf.String(), err
}

func TestFleetCommandsRejectUnsupportedFormatAndEnrollHostsOnlyWithIdentity(t *testing.T) {
	state := filepath.Join(t.TempDir(), "fleet", "state.json")
	if _, _, err := runFleetCLI(t, "fleet", "init", "--state", state, "--scope", "org:lab"); err != nil {
		t.Fatal(err)
	}
	if _, _, err := runFleetCLI(t, "fleet", "status", "--state", state, "--format", "html"); err == nil {
		t.Fatal("unsupported fleet format accepted")
	}

	t.Setenv("LASA_ENROLL_TOKEN", "fixture-enroll-token")
	if _, _, err := runFleetCLI(t, "fleet", "enroll", "--state", state, "--asset", "host:srv-1", "--class", "linux_server", "--scope", "org:lab"); err == nil {
		t.Fatal("host enrollment succeeded without an identity key")
	}

	kp, err := evidence.GenerateKeyPair("cli-host", time.Now().UTC())
	if err != nil {
		t.Fatal(err)
	}
	keyPath := filepath.Join(t.TempDir(), "host.pub.json")
	raw, err := json.Marshal(kp.Record)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyPath, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, _, err := runFleetCLI(t, "fleet", "enroll", "--state", state, "--asset", "host:srv-1", "--class", "linux_server", "--scope", "org:lab", "--identity-key", keyPath); err != nil {
		t.Fatal(err)
	}
	if _, _, err := runFleetCLI(t, "fleet", "enroll", "--state", state, "--asset", "fw-1", "--class", "firewall", "--scope", "org:lab"); err != nil {
		t.Fatal(err)
	}

	out, _, err := runFleetCLI(t, "fleet", "status", "--state", state, "--format", "json", "--include-topology")
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(out, "fixture-enroll-token") {
		t.Fatal("enrollment token leaked into fleet status")
	}
	if !strings.Contains(out, "host:srv-1") || !strings.Contains(out, "fw-1") {
		t.Fatalf("status missing enrolled assets: %s", out)
	}

	for _, args := range [][]string{
		{"fleet", "list", "--state", state},
		{"fleet", "schedule", "--state", state},
		{"fleet", "history", "--state", state},
		{"fleet", "drift", "--state", state},
		{"fleet", "doctor", "--state", state},
		{"fleet", "sync", "--state", state},
		{"fleet", "run", "--state", state},
	} {
		if _, _, err := runFleetCLI(t, args...); err != nil {
			t.Fatalf("%v: %v", args, err)
		}
	}

	t.Setenv("LASA_ENROLL_TOKEN", "rotated-enroll-token")
	if _, _, err := runFleetCLI(t, "fleet", "rotate", "--state", state, "--asset", "fw-1"); err != nil {
		t.Fatal(err)
	}
	if _, _, err := runFleetCLI(t, "fleet", "revoke", "--state", state, "--asset", "fw-1"); err != nil {
		t.Fatal(err)
	}
}

func TestFleetSyncWritesRedactedExportAndReportsCredentialState(t *testing.T) {
	state := filepath.Join(t.TempDir(), "fleet", "state.json")
	if _, _, err := runFleetCLI(t, "fleet", "init", "--state", state, "--scope", "org:lab"); err != nil {
		t.Fatal(err)
	}
	t.Setenv("LASA_ENROLL_TOKEN", "fixture-enroll-token")
	if _, _, err := runFleetCLI(t, "fleet", "enroll", "--state", state, "--asset", "fw-1", "--class", "firewall", "--scope", "org:lab"); err != nil {
		t.Fatal(err)
	}

	out, _, err := runFleetCLI(t, "fleet", "sync", "--state", state)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out, "disabled") {
		t.Fatalf("sync without opt-in should stay local: %s", out)
	}

	if _, _, err := runFleetCLI(t, "fleet", "sync", "--state", state, "--enable"); err != nil {
		t.Fatal(err)
	}
	exportPath := filepath.Join(t.TempDir(), "fleet.secureobs.json")
	t.Setenv("SECUREOBS_TOKEN", "")
	out, _, err = runFleetCLI(t, "fleet", "sync", "--state", state, "--output", exportPath)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out, "credential") {
		t.Fatalf("enabled sync without a credential must say so: %s", out)
	}
	if strings.Contains(out, "no live SecureObs credential is available in this environment") {
		t.Fatal("sync still uses the hardcoded unavailable-credential stub")
	}
	raw, err := os.ReadFile(exportPath)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(raw), `"schema": "lasa.network.report/v1"`) && !strings.Contains(string(raw), `"schema":"lasa.network.report/v1"`) {
		t.Fatalf("sync export missing network schema: %s", raw)
	}
	if strings.Contains(string(raw), "fixture-enroll-token") {
		t.Fatal("enrollment token leaked into fleet sync export")
	}

	stateDir := filepath.Dir(state)
	beforeState, err := os.ReadFile(state)
	if err != nil {
		t.Fatal(err)
	}
	alias := filepath.Join(t.TempDir(), "fleet-alias")
	if err := os.Symlink(stateDir, alias); err != nil {
		t.Fatal(err)
	}
	for _, badOut := range []string{
		state,
		filepath.Join(stateDir, "out.json"),
		filepath.Join(stateDir, "nested", "out.json"),
		filepath.Join(alias, "out.json"),
	} {
		if _, _, err := runFleetCLI(t, "fleet", "sync", "--state", state, "--output", badOut); err == nil {
			t.Errorf("expected fleet sync --output %q inside state dir subtree to be rejected", badOut)
		}
	}
	afterState, err := os.ReadFile(state)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(beforeState, afterState) {
		t.Fatal("fleet state file was modified by rejected sync export")
	}
}

func TestNetworkDiscoverIsPassiveAndRejectsUnsupportedFormat(t *testing.T) {
	if _, _, err := runFleetCLI(t, "network", "discover", "--format", "csv"); err == nil {
		t.Fatal("unsupported discover format accepted")
	}
	out, _, err := runFleetCLI(t, "network", "discover")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out, "Discovery does not enroll devices or authorize assessment.") {
		t.Fatalf("discover output missing authorization warning: %s", out)
	}
}
