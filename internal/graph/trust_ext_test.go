package graph

import (
	"testing"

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
