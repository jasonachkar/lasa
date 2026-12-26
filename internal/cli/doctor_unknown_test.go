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

func TestDoctorClassifiesUnknownsFromReport(t *testing.T) {
	snap := domain.Snapshot{
		Schema:         domain.SchemaVersion,
		ScannerVersion: "0.11.0",
		ScanID:         "scan-doctor-unknown",
		Profile:        "standard",
		Started:        time.Date(2026, 12, 25, 0, 0, 0, 0, time.UTC),
		Completed:      time.Date(2026, 12, 25, 0, 1, 0, 0, time.UTC),
		Host:           domain.Host{ID: "h-doctor", OS: "darwin", Architecture: "arm64"},
		ControlResults: []domain.ControlResult{
			{ID: "LASA-A", Status: domain.ControlUnknown, ReasonCode: domain.ReasonPermissionDenied, Title: "perm"},
			{ID: "LASA-B", Status: domain.ControlUnknown, ReasonCode: domain.ReasonStaleEvidence, Title: "stale"},
			{ID: "LASA-C", Status: domain.ControlNotApplicable, ReasonCode: domain.ReasonNotApplicable, Title: "na"},
		},
	}
	raw, err := json.Marshal(snap)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "report.json")
	if err := os.WriteFile(path, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	var out, errBuf bytes.Buffer
	cmd := New(&out, &errBuf)
	cmd.SetArgs([]string{"doctor", "--format", "json", "--report", path})
	if err := cmd.Execute(); err != nil && errBuf.Len() == 0 && out.Len() == 0 {
		t.Fatalf("doctor --report failed: %v stderr=%s", err, errBuf.String())
	}
	if !bytes.Contains(out.Bytes(), []byte("missing_permissions")) || !bytes.Contains(out.Bytes(), []byte("expired_evidence")) {
		t.Fatalf("doctor did not classify UNKNOWN categories: %s", out.String())
	}
}
