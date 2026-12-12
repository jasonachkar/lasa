package report

import (
	"strings"
	"testing"

	"github.com/jasonachkar/lasa/internal/domain"
)

func TestRenderAttackPathBranchedCyclicAndHostile(t *testing.T) {
	s := domain.Snapshot{
		ScanID:  "path-test-1234",
		Profile: "standard",
		Graph: domain.Graph{
			Nodes: []domain.Node{
				{ID: "p1", Kind: "process", Label: "/usr/sbin/api\x1b]52;c;ZXZpbA==\x07\u202e"},
				{ID: "s1", Kind: "socket", Label: "tcp 0.0.0.0:8443"},
				{ID: "c1", Kind: "capability", Label: "CAP_NET_ADMIN"},
				{ID: "f1", Kind: "file", Label: ""}, // intentionally missing label
			},
			Edges: []domain.Edge{
				{From: "p1", To: "s1", Type: "LISTENS_ON", Evidence: []string{"o1"}},
				{From: "p1", To: "c1", Type: "HAS_CAPABILITY", Evidence: []string{"o2"}},
				{From: "c1", To: "p1", Type: "ELEVATES_CYCLE", Evidence: []string{"o2"}}, // cycle back to p1
				{From: "p1", To: "f1", Type: "EXECUTES", Evidence: []string{"o3"}},
			},
		},
		Observations: []domain.Observation{
			{ID: "o1", Subject: "p1", Key: "socket.endpoint", Value: "0.0.0.0:8443", State: domain.Observed, Source: "/proc/net/tcp", Collector: "network"},
			{ID: "o2", Subject: "p1", Key: "capability.mask", Value: "cap_net_admin", State: domain.Observed, Derived: true, Source: "graph correlation", Collector: "graph"},
			{ID: "o3", Subject: "p1", Key: "network.confirmed", Value: "false", State: domain.Unknown, Source: "graph correlation", Collector: "graph"},
		},
	}
	f := domain.Finding{
		ID:          "deadbeef11112222",
		RuleID:      "LASA-001",
		RuleVersion: "1",
		Title:       "Privileged network listener",
		Severity:    "critical",
		Confidence:  "high",
		Priority:    92,
		Subject:     "p1",
		Evidence:    []string{"o1", "o2", "o3"},
		Prerequisites: []string{
			"Reachable network path through host firewall and upstream routing.",
			"Exploitable bug or credential compromise in the listening process.",
		},
		Warnings: []string{"Internet reachability is not proven from a local bind address."},
		Path: domain.AttackPath{
			Edges:           s.Graph.Edges,
			EntryConditions: []string{"Network access to 0.0.0.0:8443"},
			ConditionalStep: "Compromising the listener could leverage CAP_NET_ADMIN in the visible network namespace.",
			PotentialImpact: "Network stack manipulation within the process namespace.",
			Uncertainties:   []string{"Upstream firewall and NAT rules are unknown."},
		},
	}

	for _, opts := range []TerminalOptions{
		{Width: 110, Color: true, TrueColor: true},
		{Width: 60, ASCII: true},
		{Width: 44, Plain: true},
	} {
		out := string(RenderAttackPath(s, f, opts))
		stripped := stripSGR(out)
		if strings.Contains(out, "\x1b]52") || strings.Contains(out, "\u202e") {
			t.Fatalf("hostile OSC or bidi override leaked into attack path output:\n%q", out)
		}
		for _, want := range []string{"OBSERVED", "DEDUCED", "REQUIRES", "CONDITIONAL", "IMPACT", "UNKNOWN", "Legend:", "(cycle)", "[unlabeled"} {
			if !strings.Contains(stripped, want) {
				t.Errorf("width %d (ascii=%v plain=%v): missing %q in:\n%s", opts.Width, opts.ASCII, opts.Plain, want, stripped)
			}
		}
	}
}

func TestRenderExplanationCoversAllOperatorQuestions(t *testing.T) {
	s := terminalFixture()
	f := s.Findings[1]
	f.Factors = []domain.Factor{
		{Name: "rule.severity", Contribution: 40, Reason: "High severity finding"},
		{Name: "privilege.host_root", Contribution: 25, Reason: "Affects root-trusted sudoers file"},
	}
	f.Prerequisites = []string{"Local shell access as an account matching the writable permission bits."}
	obs := []domain.Observation{
		{ID: "obs1", Subject: "file", Key: "file.metadata", Value: "mode=0666 uid=1000", State: domain.Observed, Source: "/etc/sudoers.d/evil", Collector: "filesystem"},
	}
	evals := []domain.Evaluation{
		{RuleID: f.RuleID, Subject: f.Subject, State: domain.Observed, Reason: "All conditions observed"},
	}

	out := string(RenderExplanation(s, f, obs, evals, TerminalOptions{Width: 110}))
	for _, want := range []string{
		"Finding Explanation",
		"DETECTION & AFFECTED RESOURCE",
		"SUPPORTING EVIDENCE",
		"RISK CONTEXT & UNKNOWNS",
		"CONDITIONAL ATTACK PATH",
		"PRIORITY CALCULATION",
		"INVESTIGATION, REMEDIATION & VERIFICATION",
		"RELEVANT COLLECTOR COVERAGE",
		"rule.severity",
		"+40",
		"sudo chmod go-w",
		"Legend:",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("explanation missing %q in:\n%s", want, out)
		}
	}
}

func TestRenderDiffAndTextTables(t *testing.T) {
	s := terminalFixture()
	diff := string(RenderDiff(s, s, DiffView{
		New:            []domain.Finding{s.Findings[1]},
		Unknown:        []domain.Finding{s.Findings[0]},
		UnknownReasons: map[string]string{s.Findings[0].ID: "process collector was partial"},
	}, TerminalOptions{Width: 100}))
	for _, want := range []string{"COMPARE SCANS", "NEW", "UNKNOWN", "process collector was partial"} {
		if !strings.Contains(strings.ToUpper(diff), strings.ToUpper(want)) {
			t.Errorf("diff missing %q in:\n%s", want, diff)
		}
	}

	tbl := string(RenderText("Doctor", "Checks complete", []TerminalSection{
		{
			Title: "Prerequisites",
			Table: &TerminalTable{
				Headers:   []string{"Check", "Status", "Detail"},
				StatusCol: 1,
				Rows: [][]string{
					{"openat2", "PASS", "Supported by kernel"},
					{"ebpf", "UNAVAILABLE", "Requires CAP_BPF"},
				},
			},
		},
	}, TerminalOptions{Width: 90, Color: true}))
	stripped := stripSGR(tbl)
	for _, want := range []string{"Doctor", "PREREQUISITES", "openat2", "PASS", "UNAVAILABLE"} {
		if !strings.Contains(stripped, want) {
			t.Errorf("table output missing %q in:\n%s", want, stripped)
		}
	}
}
