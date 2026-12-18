package application

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/jasonachkar/lasa/internal/config"
	"github.com/jasonachkar/lasa/internal/domain"
	"github.com/jasonachkar/lasa/internal/policy"
	"github.com/jasonachkar/lasa/internal/vuln"
)

func TestCrossPlatformProtectedFilesAndDriftAndPolicyConflict(t *testing.T) {
	// 1. protectedFiles must terminate on non-POSIX/Windows-like paths without infinite loop.
	snap := domain.Snapshot{
		Files: []domain.File{
			{ID: "f1", Path: `C:\Windows\System32\cmd.exe`},
			{ID: "f2", Path: `C:\Windows\System32`},
		},
		Processes: []domain.Process{
			{ID: "p1", Executable: `C:\Windows\System32\cmd.exe`},
		},
	}
	prot := protectedFiles(snap, snap)
	if !prot["f1"] {
		t.Fatalf("expected executable file f1 to be protected, got %+v", prot)
	}

	// 2. ComputeDrift must NOT flag zero-valued Linux UID on a Windows snapshot as privileged,
	//    and MUST recognize portable Principal high/system integrity.
	now := time.Now().UTC()
	oldWin := domain.Snapshot{
		ScanID: "s1", Completed: now.Add(-time.Minute),
		Host: domain.Host{ID: "w1", OS: "windows"},
	}
	newWin := domain.Snapshot{
		ScanID: "s2", Completed: now,
		Host: domain.Host{ID: "w1", OS: "windows"},
		Processes: []domain.Process{
			{ID: "p-unpriv", Executable: `C:\app\worker.exe`, Principal: &domain.Principal{Scheme: "windows_sid", ID: "S-1-5-21-1001", IntegrityLevel: "medium"}},
			{ID: "p-sys", Executable: `C:\Windows\System32\svc.exe`, Principal: &domain.Principal{Scheme: "windows_sid", ID: "S-1-5-18", IntegrityLevel: "system"}},
		},
	}
	drift, err := Diff(oldWin, newWin)
	if err != nil {
		t.Fatalf("Diff failed: %v", err)
	}
	if drift.ResourceDrift == nil || len(drift.ResourceDrift.NewPrivilegedProcs) != 1 || drift.ResourceDrift.NewPrivilegedProcs[0] != `C:\Windows\System32\svc.exe` {
		t.Fatalf("expected only Windows SYSTEM principal to be flagged as new privileged process, got %+v", drift.ResourceDrift)
	}

	// 3. policy.Evaluate must degrade conflicting Observed values to INCONCLUSIVE.
	doc := &policy.Document{
		APIVersion: "lasa.policy/v1", Name: "conflict-test",
		Rules: []policy.Rule{{ID: "r1", Title: "ssh", Type: "observation_equals", Target: "ssh.permit_root_login", Expected: "no"}},
	}
	conflictSnap := &domain.Snapshot{
		Host: domain.Host{ID: "h1", OS: "linux"},
		Observations: []domain.Observation{
			{ID: "o1", Subject: "h1", Key: "ssh.permit_root_login", State: domain.Observed, Value: "no"},
			{ID: "o2", Subject: "h1", Key: "ssh.permit_root_login", State: domain.Observed, Value: "yes"},
		},
	}
	eval := policy.Evaluate(doc, conflictSnap)
	if eval.Passed || eval.Inconclusive != 1 {
		t.Fatalf("conflicting observations must produce INCONCLUSIVE (Passed=false), got %+v", eval)
	}
}

func TestAnalyzePopulatesVulnNodesInTrustGraph(t *testing.T) {
	now := time.Now().UTC()
	dir := t.TempDir()
	dbPath := filepath.Join(dir, "vulndb.json")
	db := vuln.AdvisoryDB{
		SchemaVersion: vuln.DBSchemaVersion,
		UpdatedAt:     now,
		Ecosystems:    []string{"Ubuntu:24.04"},
		Advisories: []vuln.Advisory{{
			ID:           "CVE-2026-4242",
			Ecosystem:    "Ubuntu:24.04",
			Distro:       "ubuntu",
			Release:      "24.04",
			Package:      "openssl",
			Severity:     "critical",
			FixedVersion: "3.0.13-0ubuntu4",
			Ranges:       []vuln.AffectedRange{{Type: "ECOSYSTEM", Introduced: "0", Fixed: "3.0.13-0ubuntu4"}},
		}},
	}
	raw, err := json.Marshal(db)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(dbPath, raw, 0o600); err != nil {
		t.Fatal(err)
	}

	snap := &domain.Snapshot{
		ScanID:    "scan-graph-vuln",
		Profile:   "standard",
		Completed: now,
		Host:      domain.Host{ID: "h-gv", OS: "linux", Architecture: "amd64"},
		Platform:  &domain.PlatformInfo{DistroID: "ubuntu", DistroVersion: "24.04", Environment: "native"},
		Packages:  []domain.Package{{Name: "openssl", Version: "3.0.13-0ubuntu3", Manager: "dpkg"}},
	}
	eng := Engine{AssessControls: true}
	cfg := config.Config{Profile: "standard", VulnDBPath: dbPath}
	if err := eng.analyzeWithConfig(snap, cfg, nil); err != nil {
		t.Fatalf("analyzeWithConfig failed: %v", err)
	}
	if len(snap.Vulnerabilities) != 1 {
		t.Fatalf("expected 1 matched vulnerability, got %d", len(snap.Vulnerabilities))
	}
	foundVulnNode := false
	for _, n := range snap.Graph.Nodes {
		if n.Kind == "vulnerability" {
			foundVulnNode = true
			break
		}
	}
	if !foundVulnNode {
		t.Fatalf("expected vulnerability node in snap.Graph after analyzeWithConfig, got nodes=%+v", snap.Graph.Nodes)
	}
}
