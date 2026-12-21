package graph

import (
	"context"
	"testing"
	"time"

	"github.com/jasonachkar/lasa/internal/domain"
)

func mustWinSnapshot(t *testing.T, hostID string, obs []domain.Observation) *domain.Snapshot {
	t.Helper()
	return &domain.Snapshot{
		Host:         domain.Host{ID: hostID, OS: "windows"},
		Observations: obs,
		Completed:    time.Now().UTC(),
	}
}

func TestBuildContextDispatchesWindowsSnapshotsToBuildWindows(t *testing.T) {
	hostID := "win-host-1"
	snap := mustWinSnapshot(t, hostID, []domain.Observation{
		domain.Fact(hostID, "win.svc.writable_binaries_count", "1", "scm", "windows", domain.Observed, time.Now().UTC()),
	})

	g, err := BuildContext(context.Background(), snap)
	if err != nil {
		t.Fatalf("BuildContext: %v", err)
	}
	exported := g.Export()
	// Before the OS-aware dispatch existed, every snapshot -- including this
	// one -- went through buildLinuxGraph directly and never reached
	// BuildWindowsExtensions at all, so the windowsPrivilegeBoundaryID node
	// below is the clearest proof the dispatch actually routed here.
	foundBoundary := false
	for _, n := range exported.Nodes {
		if n.ID == windowsPrivilegeBoundaryID {
			foundBoundary = true
		}
	}
	if !foundBoundary {
		t.Fatalf("expected %s boundary node from BuildWindowsExtensions; BuildContext did not dispatch to BuildWindows for a windows-OS snapshot", windowsPrivilegeBoundaryID)
	}
}

func TestBuildWindowsExtensionsNeverFabricatesAnEdge(t *testing.T) {
	hostID := "win-host-2"
	now := time.Now().UTC()

	cases := []struct {
		name string
		obs  []domain.Observation
	}{
		{"no observations at all", nil},
		{
			"count observed as zero",
			[]domain.Observation{domain.Fact(hostID, "win.svc.writable_binaries_count", "0", "scm", "windows", domain.Observed, now)},
		},
		{
			"count unknown (collector failure)",
			[]domain.Observation{domain.Fact(hostID, "win.svc.writable_binaries_count", "", "scm", "windows", domain.Unknown, now)},
		},
		{
			"count not applicable",
			[]domain.Observation{domain.Fact(hostID, "win.svc.writable_binaries_count", "", "scm", "windows", domain.NotApplicable, now)},
		},
		{
			"count observed but non-integer (defensive parse failure)",
			[]domain.Observation{domain.Fact(hostID, "win.svc.writable_binaries_count", "not-a-number", "scm", "windows", domain.Observed, now)},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			snap := mustWinSnapshot(t, hostID, tc.obs)
			g, err := BuildWindows(snap)
			if err != nil {
				t.Fatalf("BuildWindows: %v", err)
			}
			exported := g.Export()
			for _, n := range exported.Nodes {
				if n.ID == windowsPrivilegeBoundaryID || n.ID == windowsCodeIntegrityNodeID || n.ID == windowsPlatformIntegrityNode {
					t.Fatalf("case %q: expected no boundary node from missing/zero/unknown evidence, found %s", tc.name, n.ID)
				}
			}
			for _, e := range exported.Edges {
				t.Fatalf("case %q: expected no edge from missing/zero/unknown evidence, found %+v", tc.name, e)
			}
		})
	}
}

func TestBuildWindowsExtensionsEmitsEvidenceBackedBoundaryEdges(t *testing.T) {
	hostID := "win-host-3"
	now := time.Now().UTC()

	obs := []domain.Observation{
		domain.Fact(hostID, "win.svc.writable_binaries_count", "2", "scm", "windows", domain.Observed, now),
		domain.Fact(hostID, "win.fs.writable_path_dirs_count", "1", "fs", "windows", domain.Observed, now),
		domain.Fact(hostID, "win.pers.writable_task_xml_count", "1", "schtasks", "windows", domain.Observed, now),
		domain.Fact(hostID, "win.exec.unsigned_privileged_exes_count", "3", "authenticode", "windows", domain.Observed, now),
		domain.Fact(hostID, "win.boot.secure_boot_enabled", "false", "firmware", "windows", domain.Observed, now),
		// Confirms Observed-only evidence matters, not just nonzero value text:
		// a positive-looking count that was never actually collected must not
		// produce an edge.
		domain.Fact(hostID, "win.svc.weak_dacls_count", "5", "scm", "windows", domain.Unknown, now),
	}
	snap := mustWinSnapshot(t, hostID, obs)

	g, err := BuildWindows(snap)
	if err != nil {
		t.Fatalf("BuildWindows: %v", err)
	}
	exported := g.Export()

	wantEdges := map[string]bool{
		EdgeCanModifyServiceSurface:   false,
		EdgeCanModifyExecutionPath:    false,
		EdgeCanModifyScheduledTask:    false,
		EdgeWeakenedCodeIntegrity:     false,
		EdgeWeakenedPlatformIntegrity: false,
	}
	for _, e := range exported.Edges {
		if e.From != hostID {
			t.Errorf("edge %s: expected From=%s (host-level aggregate edge), got %s", e.Type, hostID, e.From)
		}
		if len(e.Evidence) == 0 {
			t.Errorf("edge %s: missing evidence/provenance", e.Type)
		}
		if _, known := wantEdges[e.Type]; known {
			wantEdges[e.Type] = true
		}
	}
	for edgeType, found := range wantEdges {
		if !found {
			t.Errorf("expected edge type %s to be present given its backing evidence was observed and nonzero/false", edgeType)
		}
	}
	if len(exported.Edges) != len(wantEdges) {
		t.Errorf("got %d edges, want exactly %d (one per evidence-backed category, deduplicated); win.svc.weak_dacls_count was Unknown and must not have added a second canModifyServiceSurface edge or any extra edge", len(exported.Edges), len(wantEdges))
	}
}

func TestBuildDarwinStillReachableAndUnaffectedByWindowsDispatch(t *testing.T) {
	// Regression guard for the BuildContext dispatcher refactor: a darwin
	// snapshot must still reach BuildDarwin (not fall through to
	// buildLinuxGraph, and not be accidentally routed to BuildWindows).
	hostID := "darwin-host-regress"
	snap := &domain.Snapshot{
		Host:         domain.Host{ID: hostID, OS: "darwin"},
		Observations: nil,
		Completed:    time.Now().UTC(),
	}
	g, err := BuildContext(context.Background(), snap)
	if err != nil {
		t.Fatalf("BuildContext: %v", err)
	}
	exported := g.Export()
	for _, n := range exported.Nodes {
		if n.ID == windowsPrivilegeBoundaryID || n.ID == windowsCodeIntegrityNodeID || n.ID == windowsPlatformIntegrityNode {
			t.Fatalf("a darwin-OS snapshot must never produce a Windows boundary node, found %s", n.ID)
		}
	}
}

func TestBuildWindowsExtensionsEmitsPerResourceNodesAndEdges(t *testing.T) {
	hostID := "win-host-per-res"
	now := time.Now().UTC()

	obs := []domain.Observation{
		domain.Fact("win-service:vulnapp", "win.resource.writable_service", `VulnApp (C:\Apps\vuln.exe)`, `SCM\VulnApp`, "win-writable-resources", domain.Observed, now),
		domain.Fact("win-dir:c:\\tools", "win.resource.writable_exec_dir", `C:\Tools`, "PATH", "win-writable-resources", domain.Observed, now),
		domain.Fact("win-task:c:\\windows\\system32\\tasks\\nightly", "win.resource.writable_task", `C:\Windows\System32\Tasks\Nightly`, "Tasks", "win-writable-resources", domain.Observed, now),
		domain.Fact(`win-reg:hklm\system\currentcontrolset\services`, "win.resource.writable_regkey", "", "HKLM", "win-writable-resources", domain.Observed, now),
		// Unknown per-resource observation must NOT produce a node or edge.
		domain.Fact("win-service:ignored", "win.resource.writable_service", "Ignored", "SCM", "win-writable-resources", domain.Unknown, now),
	}
	snap := mustWinSnapshot(t, hostID, obs)

	g, err := BuildWindows(snap)
	if err != nil {
		t.Fatalf("BuildWindows: %v", err)
	}
	exported := g.Export()

	nodes := map[string]domain.Node{}
	for _, n := range exported.Nodes {
		nodes[n.ID] = n
	}
	for _, want := range []string{
		"win-service:vulnapp",
		"win-dir:c:\\tools",
		"win-task:c:\\windows\\system32\\tasks\\nightly",
		`win-reg:hklm\system\currentcontrolset\services`,
		windowsPrivilegeBoundaryID,
	} {
		if _, ok := nodes[want]; !ok {
			t.Errorf("missing expected per-resource node %q", want)
		}
	}
	if _, ok := nodes["win-service:ignored"]; ok {
		t.Fatal("Unknown per-resource observation must not create a graph node")
	}
	if nodes[`win-reg:hklm\system\currentcontrolset\services`].Label != `win-reg:hklm\system\currentcontrolset\services` {
		t.Errorf("empty value should fall back to subject label, got %q", nodes[`win-reg:hklm\system\currentcontrolset\services`].Label)
	}

	targetEdges := 0
	regEdges := 0
	for _, e := range exported.Edges {
		if e.Type == EdgeTargetsPrivilegeBoundary && e.To == windowsPrivilegeBoundaryID {
			targetEdges++
		}
		if e.Type == EdgeCanModifyRegistrySurface && e.From == hostID {
			regEdges++
		}
	}
	if targetEdges != 4 {
		t.Errorf("expected 4 targetsPrivilegeBoundary edges, got %d", targetEdges)
	}
	if regEdges != 1 {
		t.Errorf("expected 1 canModifyRegistrySurface edge, got %d", regEdges)
	}
}
