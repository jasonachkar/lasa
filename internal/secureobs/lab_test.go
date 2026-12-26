package secureobs

import (
	"encoding/json"
	"testing"
	"time"

	"github.com/jasonachkar/lasa/internal/domain"
)

func TestLocalSecureObsLabFindingLifecycleAndTenantIsolation(t *testing.T) {
	lab := NewLab()
	failing := mustSnapshot(t, "host-a", "scan-1", domain.ControlFail)
	passing := mustSnapshot(t, "host-a", "scan-2", domain.ControlPass)
	unknown := mustSnapshot(t, "host-a", "scan-3", domain.ControlUnknown)

	if err := lab.IngestHost("org-a", "token-a", "n1", failing); err != nil {
		t.Fatal(err)
	}
	if len(lab.Assets("org-a")) != 1 {
		t.Fatal("enrolled host assessment was not ingested")
	}
	if !findingOpen(lab.Findings("org-a"), "LASA-TEST-001") {
		t.Fatal("verified failing control must generate a finding")
	}
	if err := lab.IngestHost("org-a", "token-a", "n1", failing); err == nil {
		t.Fatal("replayed nonce must be rejected")
	}
	if err := lab.IngestHost("org-a", "token-a", "n2", passing); err != nil {
		t.Fatal(err)
	}
	if findingOpen(lab.Findings("org-a"), "LASA-TEST-001") {
		t.Fatal("verified passing reassessment must resolve the finding")
	}
	reintroduced := mustSnapshot(t, "host-a", "scan-4", domain.ControlFail)
	if err := lab.IngestHost("org-a", "token-a", "n3", reintroduced); err != nil {
		t.Fatal(err)
	}
	if !findingOpen(lab.Findings("org-a"), "LASA-TEST-001") {
		t.Fatal("reintroduced failure must reopen the finding")
	}
	if err := lab.IngestHost("org-a", "token-a", "n4", unknown); err != nil {
		t.Fatal(err)
	}
	if !findingOpen(lab.Findings("org-a"), "LASA-TEST-001") {
		t.Fatal("UNKNOWN or missing evidence must not close a finding")
	}
	if len(lab.Assets("org-b")) != 0 || len(lab.Findings("org-b")) != 0 {
		t.Fatal("another organization must not access assets or findings")
	}
}

func findingOpen(findings []Finding, control string) bool {
	for _, f := range findings {
		if f.ControlID == control {
			return f.Open
		}
	}
	return false
}

func mustSnapshot(t *testing.T, host, scan string, status domain.ControlStatus) []byte {
	t.Helper()
	snap := domain.Snapshot{
		Schema:         domain.SchemaVersion,
		ScannerVersion: "0.11.0",
		ScanID:         scan,
		Profile:        "standard",
		Started:        time.Date(2026, 12, 25, 0, 0, 0, 0, time.UTC),
		Completed:      time.Date(2026, 12, 25, 0, 1, 0, 0, time.UTC),
		Complete:       true,
		Host:           domain.Host{ID: host, OS: "linux", Architecture: "amd64"},
		ControlResults: []domain.ControlResult{{ID: "LASA-TEST-001", Status: status, Title: "fixture", Domain: "test", Severity: "high"}},
	}
	raw, err := json.Marshal(snap)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}
