package graph

import (
	"context"
	"fmt"
	"testing"
	"time"

	"github.com/jasonachkar/lasa/internal/domain"
)

func TestTypedTrustGraphTracePathsCycleSafeAndBounded(t *testing.T) {
	g := New()
	g.AddNode(domain.Node{ID: "proc:1", Kind: "process", Label: "nginx"})
	g.AddNode(domain.Node{ID: "sock:80", Kind: "socket", Label: "0.0.0.0:80"})
	g.AddNode(domain.Node{ID: "fw:inet", Kind: "firewall", Label: "nftables"})
	obs := map[string]bool{"ev1": true, "ev2": true, "ev3": true}

	if err := g.AddEdge(domain.Edge{From: "proc:1", To: "sock:80", Type: EdgeListensOn, Evidence: []string{"ev1"}}, obs); err != nil {
		t.Fatal(err)
	}
	if err := g.AddEdge(domain.Edge{From: "sock:80", To: "fw:inet", Type: EdgeProtectedBy, Evidence: []string{"ev2"}}, obs); err != nil {
		t.Fatal(err)
	}
	// Introduce cycle back to proc:1; TracePaths must remain cycle-free!
	if err := g.AddEdge(domain.Edge{From: "fw:inet", To: "proc:1", Type: EdgeRestrictedBy, Evidence: []string{"ev3"}}, obs); err != nil {
		t.Fatal(err)
	}

	paths := g.TracePaths("proc:1", 4, 16)
	if len(paths) != 2 {
		t.Fatalf("expected 2 cycle-free paths (len 1 and len 2), got %d: %+v", len(paths), paths)
	}
	if len(paths[1].Nodes) != 3 || paths[1].Nodes[2] != "fw:inet" || len(paths[1].Evidence) != 2 {
		t.Fatalf("unexpected 2-hop trust path: %+v", paths[1])
	}
}

func TestBuildProducesAuthzTrustEdgesOnlyWithCompleteEvidence(t *testing.T) {
	now := time.Now().UTC()
	hostID := "host-1"
	pID := "proc-app"
	dirRoot := domain.File{ID: "f-root", Path: "/", Mode: 0o040755, UID: 0, GID: 0, Kind: "directory", ACL: domain.NotObserved, ReadOnly: domain.NotObserved}
	dirEtc := domain.File{ID: "f-etc", Path: "/etc", Mode: 0o040755, UID: 0, GID: 0, Kind: "directory", ACL: domain.NotObserved, ReadOnly: domain.NotObserved}
	writableSudo := domain.File{ID: "f-sudo", Path: "/etc/sudoers", Mode: 0o100666, UID: 0, GID: 0, Kind: "sudoers", ACL: domain.NotObserved, ReadOnly: domain.NotObserved}
	// Orphan file whose parent directory /secret was NOT collected: must NEVER yield confirmed canWrite!
	orphanFile := domain.File{ID: "f-orphan", Path: "/secret/sudoers", Mode: 0o100666, UID: 0, GID: 0, Kind: "sudoers", ACL: domain.NotObserved, ReadOnly: domain.NotObserved}

	snap := &domain.Snapshot{
		Host:      domain.Host{ID: hostID, UserNamespace: "user:[4026531837]"},
		Completed: now,
		Processes: []domain.Process{
			{
				ID: pID, StableID: "s-app", PID: 100, Name: "app", Executable: "/usr/bin/app",
				Identity:   domain.Credentials{UID: [4]uint32{1000, 1000, 1000, 1000}, GID: [4]uint32{1000, 1000, 1000, 1000}},
				Namespaces: map[string]string{"user": "user:[4026531837]", "pid": "pid:[4026531836]", "mnt": "mnt:[4026531840]"},
				Seccomp:    2,
			},
		},
		Files: []domain.File{dirRoot, dirEtc, writableSudo, orphanFile},
		Observations: []domain.Observation{
			domain.Fact(pID, "identity.euid", "1000", "/proc/100/status", "process", domain.Observed, now),
			domain.Fact(pID, "namespace.user", "user:[4026531837]", "/proc/100/ns/user", "process", domain.Observed, now),
			domain.Fact(pID, "namespace.pid", "pid:[4026531836]", "/proc/100/ns/pid", "process", domain.Observed, now),
			domain.Fact(pID, "namespace.mnt", "mnt:[4026531840]", "/proc/100/ns/mnt", "process", domain.Observed, now),
			domain.Fact(pID, "isolation.seccomp", "2", "/proc/100/status", "process", domain.Observed, now),
			domain.Fact(dirRoot.ID, "file.metadata", "mode=0755", "/", "filesystem", domain.Observed, now),
			domain.Fact(dirEtc.ID, "file.metadata", "mode=0755", "/etc", "filesystem", domain.Observed, now),
			domain.Fact(writableSudo.ID, "file.metadata", "mode=0666", "/etc/sudoers", "filesystem", domain.Observed, now),
			domain.Fact(orphanFile.ID, "file.metadata", "mode=0666", "/secret/sudoers", "filesystem", domain.Observed, now),
		},
	}

	if _, err := Build(snap); err != nil {
		t.Fatalf("Build failed: %v", err)
	}

	hasCanWriteSudo := false
	hasCanWriteOrphan := false
	hasConfinedBy := false
	hasOwnedBy := false
	for _, e := range snap.Graph.Edges {
		if e.From == pID && e.To == writableSudo.ID && e.Type == EdgeCanWrite {
			hasCanWriteSudo = true
			if e.Derivation != DerivationDerived {
				t.Errorf("expected derived derivation for fully evidenced canWrite, got %q", e.Derivation)
			}
		}
		if e.From == pID && e.To == orphanFile.ID && e.Type == EdgeCanWrite {
			hasCanWriteOrphan = true
		}
		if e.From == pID && e.Type == EdgeConfinedBy {
			hasConfinedBy = true
		}
		if e.From == writableSudo.ID && e.Type == EdgeOwnedBy {
			hasOwnedBy = true
		}
	}
	if !hasCanWriteSudo {
		t.Error("expected production Build() to emit evidence-backed canWrite edge to /etc/sudoers")
	}
	if hasCanWriteOrphan {
		t.Error("CRITICAL: Build() emitted canWrite edge to /secret/sudoers despite missing /secret ancestor!")
	}
	if !hasConfinedBy {
		t.Error("expected confinedBy edge for seccomp-protected process")
	}
	if !hasOwnedBy {
		t.Error("expected ownedBy edge on file with metadata")
	}
}

func TestGraphDenseStressAndCancellation(t *testing.T) {
	g := New()
	obs := map[string]bool{"ev": true}
	const nNodes = 500
	for i := 0; i < nNodes; i++ {
		g.AddNode(domain.Node{ID: fmt.Sprintf("n%d", i), Kind: "process", Label: "p"})
	}
	for i := 0; i < nNodes; i++ {
		for j := 1; j <= 8; j++ {
			to := (i + j) % nNodes
			if err := g.AddEdge(domain.Edge{From: fmt.Sprintf("n%d", i), To: fmt.Sprintf("n%d", to), Type: EdgeDependsOn, Evidence: []string{"ev"}}, obs); err != nil {
				t.Fatal(err)
			}
		}
	}
	// Duplicate edge must be deduplicated cleanly
	before := g.edges
	if err := g.AddEdge(domain.Edge{From: "n0", To: "n1", Type: EdgeDependsOn, Evidence: []string{"ev"}}, obs); err != nil {
		t.Fatal(err)
	}
	if g.edges != before {
		t.Fatalf("duplicate edge was not deduplicated: %d -> %d", before, g.edges)
	}

	res := g.TracePathsContext(context.Background(), "n0", 6, 100)
	if len(res.Paths) != 100 || !res.Truncated {
		t.Fatalf("expected 100 bounded paths with Truncated=true on dense graph, got len=%d truncated=%v", len(res.Paths), res.Truncated)
	}

	cancelledCtx, cancel := context.WithCancel(context.Background())
	cancel()
	cRes := g.TracePathsContext(cancelledCtx, "n0", 6, 100)
	if !cRes.Cancelled || !cRes.Truncated {
		t.Fatalf("expected Cancelled=true and Truncated=true on cancelled context, got %+v", cRes)
	}
}
