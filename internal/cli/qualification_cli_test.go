//go:build linux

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
	"github.com/jasonachkar/lasa/internal/evidence"
	"github.com/jasonachkar/lasa/internal/remediation"
)

func runCLI(args ...string) (string, string, error) {
	var out, errBuf bytes.Buffer
	cmd := New(&out, &errBuf)
	cmd.SetArgs(args)
	err := cmd.Execute()
	return out.String(), errBuf.String(), err
}

func TestQualificationCLISecurityGates(t *testing.T) {
	dir := t.TempDir()
	now := time.Date(2026, 12, 17, 12, 0, 0, 0, time.UTC)

	// 1. `lasa evidence verify` MUST reject empty --payload-type.
	trustDir := t.TempDir()
	_ = os.Chmod(trustDir, 0o700)
	kp, err := evidence.GenerateKeyPair("cli-test", now)
	if err != nil {
		t.Fatal(err)
	}
	if err := evidence.TrustPublicKey(trustDir, kp.Record); err != nil {
		t.Fatal(err)
	}
	envPath := filepath.Join(dir, "env.json")
	_ = os.WriteFile(envPath, []byte(`{"schema":"lasa.evidence-envelope/v1","payload_type":"remediation_plan"}`), 0o600)
	_, errStr, err := runCLI("evidence", "verify", "--input", envPath, "--trust-store-dir", trustDir, "--payload-type", "")
	if err == nil || !strings.Contains(err.Error()+errStr, "--payload-type") {
		t.Fatalf("expected error requiring --payload-type, got err=%v stderr=%q", err, errStr)
	}

	// 2. `lasa remediate verify --min-assurance authenticated` without --plan MUST fail.
	beforeSnap := domain.Snapshot{
		ScanID: "s-b", Profile: "deep", Completed: now.Add(-2 * time.Minute),
		Host: domain.Host{ID: "h1", BootID: "b1", OS: "linux"},
	}
	afterSnap := domain.Snapshot{
		ScanID: "s-a", Profile: "deep", Completed: now.Add(-time.Minute),
		Host: beforeSnap.Host,
	}
	bRaw, _ := json.Marshal(beforeSnap)
	aRaw, _ := json.Marshal(afterSnap)
	beforePath := filepath.Join(dir, "before.json")
	afterPath := filepath.Join(dir, "after.json")
	_ = os.WriteFile(beforePath, bRaw, 0o600)
	_ = os.WriteFile(afterPath, aRaw, 0o600)

	_, errStr, err = runCLI("remediate", "verify", "--before", beforePath, "--after", afterPath, "--min-assurance", "authenticated")
	if err == nil || !strings.Contains(err.Error()+errStr, "--plan") {
		t.Fatalf("expected verify --min-assurance without --plan to fail, got err=%v stderr=%q", err, errStr)
	}

	// 3. `lasa remediate verify` with empty plan.Actions and --min-assurance authenticated MUST fail.
	emptyPlan := remediation.Plan{
		Schema: "lasa.remediation-plan/v1", CreatedAt: now.Add(-90 * time.Second),
		SnapshotScanID: beforeSnap.ScanID, SnapshotCompletedAt: beforeSnap.Completed,
		HostID: "h1", BootID: "b1", Profile: "deep",
	}
	pRaw, _ := json.Marshal(emptyPlan)
	planPath := filepath.Join(dir, "plan.json")
	_ = os.WriteFile(planPath, pRaw, 0o600)

	outStr, _, err := runCLI("remediate", "verify", "--plan", planPath, "--before", beforePath, "--after", afterPath, "--min-assurance", "authenticated")
	if err == nil {
		t.Fatalf("expected verify with empty plan.Actions under --min-assurance authenticated to fail, got nil out=%q", outStr)
	}
}
