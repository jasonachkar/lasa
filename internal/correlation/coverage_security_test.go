package correlation

import (
	"fmt"
	"testing"
	"time"

	"github.com/jasonachkar/lasa/internal/domain"
	"github.com/jasonachkar/lasa/internal/rules"
)

func TestEvaluateCrossDomainAndSecondOrder(t *testing.T) {
	now := time.Unix(1700000000, 0).UTC()
	hostID := domain.Hash("host", "h1")
	procID := domain.Hash("proc", "200")

	// Case 1: Firewall inactive + non-loopback listener + unconfined listeners + high CVE.
	s1 := &domain.Snapshot{
		Host: domain.Host{ID: hostID},
		Processes: []domain.Process{
			{ID: procID, PID: 200, Name: "nginx"},
		},
		Sockets: []domain.Socket{
			{ID: "s-loop", Address: "127.0.0.1", Port: 80, State: "listening", Owners: []string{procID}},
			{ID: "s-closed", Address: "0.0.0.0", Port: 80, State: "established", Owners: []string{procID}},
			{ID: "s-pub", Address: "0.0.0.0", Port: 443, State: "listening", Owners: []string{procID}},
		},
		Vulnerabilities: []domain.Vulnerability{
			{ID: "CVE-2026-9999", Package: "openssl", Severity: "critical"},
		},
		Observations: []domain.Observation{
			// Unknown followed by Observed tests observation preference overwrite.
			domain.Fact(hostID, "firewall.active", "true", "fw", "firewall", domain.Unknown, now),
			domain.Fact(hostID, "firewall.active", "false", "fw", "firewall", domain.Observed, now),
			domain.Fact(hostID, "mac.unconfined_listeners", "2", "mac", "mac", domain.Observed, now),
			// Non-numeric int observation tests obsInt parse failure branch.
			domain.Fact(hostID, "priv.root_equiv_group_members", "not-a-number", "id", "id", domain.Observed, now),
		},
	}

	EvaluateCrossDomain(s1)
	found := map[string]bool{}
	for _, f := range s1.Findings {
		found[f.RuleID] = true
	}
	if !found["LASA-XDOM-001"] || !found["LASA-XDOM-002"] {
		t.Fatalf("expected XDOM-001 and XDOM-002, got %v", found)
	}
	if len(s1.Graph.Edges) == 0 || s1.Graph.Edges[0].Type != "unfirewalled_listener" {
		t.Fatalf("expected unfirewalled_listener edge, got %+v", s1.Graph.Edges)
	}
	// Idempotency: re-running must not duplicate findings.
	before := len(s1.Findings)
	EvaluateCrossDomain(s1)
	if len(s1.Findings) != before {
		t.Fatalf("re-running EvaluateCrossDomain duplicated findings: %d -> %d", before, len(s1.Findings))
	}

	// Case 2: Active firewall that broadly allows listeners (firewall_allowed_listener + detail).
	s2 := &domain.Snapshot{
		Host:      domain.Host{ID: hostID},
		Processes: []domain.Process{{ID: procID, PID: 200, Name: "sshd"}},
		Sockets:   []domain.Socket{{ID: "s-pub", Address: "::", Port: 22, State: "bound", Owners: []string{procID}}},
		Observations: []domain.Observation{
			domain.Fact(hostID, "firewall.active", "true", "fw", "firewall", domain.Observed, now),
			domain.Fact(hostID, "firewall.listeners_allowed_count", "1", "fw", "firewall", domain.Observed, now),
			domain.Fact(hostID, "firewall.listeners_allowed_detail", "tcp/22 from 0.0.0.0/0", "fw", "firewall", domain.Observed, now),
		},
	}
	EvaluateCrossDomain(s2)
	if len(s2.Findings) != 1 || s2.Findings[0].RuleID != "LASA-XDOM-001" {
		t.Fatalf("expected firewall-allowed XDOM-001, got %+v", s2.Findings)
	}
	if len(s2.Graph.Edges) != 1 || s2.Graph.Edges[0].Type != "firewall_allowed_listener" {
		t.Fatalf("expected firewall_allowed_listener edge, got %+v", s2.Graph.Edges)
	}
}

func TestEvaluateRuleCorrelationDeduplicationAndTruncation(t *testing.T) {
	now := time.Unix(1700000000, 0).UTC()
	hostID := domain.Hash("host", "h2")
	fileA := domain.Hash("file", "a")
	fileB := domain.Hash("file", "b")

	o1 := domain.Fact(fileA, "file.write_candidate", "true", "fs", "fs", domain.Observed, now)
	oMeta := domain.Fact(fileA, "file.metadata", "0666", "fs", "fs", domain.Observed, now)
	oConf := domain.Fact(fileA, "network.confirmed", "true", "net", "net", domain.Observed, now)
	oPriv := domain.Fact(fileA, "privilege.host_root", "true", "proc", "proc", domain.Observed, now)
	oB := domain.Fact(fileB, "file.write_candidate", "true", "fs", "fs", domain.Observed, now)
	oBMeta := domain.Fact(fileB, "file.metadata", "0666", "fs", "fs", domain.Observed, now)

	// Add 70 supporting edges on fileA to trigger the 64-edge truncation branch in supportingGraph.
	edges := make([]domain.Edge, 0, 72)
	nodes := []domain.Node{
		{ID: fileA, StableID: "same-stable", Kind: "file"},
		{ID: fileB, StableID: "same-stable", Kind: "file"},
	}
	for i := 0; i < 70; i++ {
		tid := fmt.Sprintf("peer-%02d", i)
		nodes = append(nodes, domain.Node{ID: tid, StableID: tid, Kind: "process"})
		edges = append(edges, domain.Edge{From: fileA, To: tid, Type: "canWrite", Evidence: []string{o1.ID}})
	}
	// Add an unsupported edge (missing evidence in set) and a reverse edge to test reverse traversal.
	edges = append(edges,
		domain.Edge{From: "peer-00", To: fileA, Type: "unsupported", Evidence: []string{"not-in-set"}},
		domain.Edge{From: "peer-01", To: fileA, Type: "reverseRef", Evidence: []string{o1.ID}},
	)

	s := &domain.Snapshot{
		Host:         domain.Host{ID: hostID},
		Complete:     false,
		Coverage:     []domain.Coverage{{Collector: "fs", Complete: true}},
		Observations: []domain.Observation{o1, oMeta, oConf, oPriv, oB, oBMeta},
		Graph:        domain.Graph{Nodes: nodes, Edges: edges},
	}

	pack := []rules.Rule{
		{
			ID:          "TEST-001",
			Version:     "1",
			Subject:     "file",
			Title:       "Writable file",
			Description: "File is world writable",
			Severity:    "high",
			Confidence:  "medium",
			When:        rules.Condition{Predicate: "file.write_candidate", Op: "eq", Value: true},
		},
		{
			ID:               "TEST-REQ-FAIL",
			Version:          "1",
			Subject:          "file",
			Title:            "Missing req",
			Description:      "Requires extra evidence",
			Severity:         "low",
			Confidence:       "high",
			When:             rules.Condition{Predicate: "file.write_candidate", Op: "eq", Value: true},
			RequiredEvidence: []string{"missing.evidence.key"},
			Scenario:         "Custom scenario",
			Impact:           "Custom impact",
		},
	}

	Evaluate(s, pack)
	if len(s.Findings) != 1 {
		t.Fatalf("expected 1 deduplicated finding across fileA+fileB, got %d", len(s.Findings))
	}
	f := s.Findings[0]
	if f.Exposure != domain.Confirmed || len(f.Subjects) != 2 {
		t.Fatalf("unexpected finding: exposure=%s subjects=%v", f.Exposure, f.Subjects)
	}
	if len(f.Path.Edges) != 64 {
		t.Fatalf("expected 64 bounded edges, got %d", len(f.Path.Edges))
	}
	if scenario(pack[0]) != GenericScenario || scenario(pack[1]) != "Custom scenario" {
		t.Fatalf("scenario() mismatch")
	}
	if impact(pack[0]) != pack[0].Description || impact(pack[1]) != "Custom impact" {
		t.Fatalf("impact() mismatch")
	}

	// Verify expand ignores unknown observation IDs cleanly.
	got := expand([]string{"unknown-id", o1.ID}, map[string]domain.Observation{o1.ID: o1})
	if len(got) != 1 || got[0] != o1.ID {
		t.Fatalf("expand returned %v", got)
	}
}

func TestEvaluateCrossDomainIdempotencyAndWhitespaceNormalization(t *testing.T) {
	now := time.Now().UTC()
	s := &domain.Snapshot{
		Host: domain.Host{ID: "h-xdom"},
		Processes: []domain.Process{
			{ID: "p-1", PID: 100, Name: "sshd"},
		},
		Sockets: []domain.Socket{
			{ID: "s-1", Address: "0.0.0.0", Port: 22, State: "0A", Owners: []string{"p-1"}},
		},
		Observations: []domain.Observation{
			domain.Fact("h-xdom", "firewall.active", "false", "kernel", "firewall", domain.Observed, now),
			domain.Fact("h-xdom", "mac.unconfined_listeners", "1", "/proc/*/attr/current", "mac", domain.Observed, now),
		},
		Vulnerabilities: []domain.Vulnerability{
			{ID: "CVE-2026-0001", Severity: " High "},
		},
	}

	EvaluateCrossDomain(s)
	firstEdges := len(s.Graph.Edges)
	firstFindings := len(s.Findings)
	if firstFindings != 2 {
		t.Fatalf("expected 2 cross-domain findings (0A listen + trimmed High CVE), got %d: %+v", firstFindings, s.Findings)
	}

	// Second call must be idempotent (no duplicate graph edges).
	EvaluateCrossDomain(s)
	if len(s.Graph.Edges) != firstEdges {
		t.Errorf("EvaluateCrossDomain duplicated graph edges on rerun: first=%d second=%d", firstEdges, len(s.Graph.Edges))
	}
}
