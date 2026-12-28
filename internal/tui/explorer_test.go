package tui

import (
	"strings"
	"testing"

	tea "charm.land/bubbletea/v2"
	"github.com/jasonachkar/lasa/internal/domain"
)

func explorerFixture() domain.Snapshot {
	return domain.Snapshot{
		ScanID:         "1122334455667788",
		ScannerVersion: "0.4.0-test",
		Profile:        "standard",
		Complete:       false,
		Host:           domain.Host{OS: "linux", Architecture: "amd64", Scope: "Visible host namespaces"},
		Graph: domain.Graph{
			Nodes: []domain.Node{
				{ID: "f1", Kind: "file", Label: "/etc/sudoers.d/open"},
				{ID: "p1", Kind: "process", Label: "/usr/bin/app\x1b]0;evil-title\x07"},
				{ID: "s1", Kind: "socket", Label: "tcp 0.0.0.0:9000"},
			},
			Edges: []domain.Edge{
				{From: "p1", To: "s1", Type: "LISTENS_ON", Evidence: []string{"o2"}},
			},
		},
		Files:     []domain.File{{ID: "f1", Path: "/etc/sudoers.d/open", Mode: 0o100666, UID: 0, GID: 0, Kind: "sudoers"}},
		Processes: []domain.Process{{ID: "p1", PID: 4242, Executable: "/usr/bin/app\x1b]0;evil-title\x07"}},
		Observations: []domain.Observation{
			{ID: "o1", Subject: "f1", Key: "file.metadata", Value: "mode=0666", State: domain.Observed, Source: "/etc/sudoers.d/open", Collector: "filesystem"},
			{ID: "o2", Subject: "p1", Key: "socket.endpoint", Value: "0.0.0.0:9000", State: domain.Observed, Source: "/proc/net/tcp", Collector: "network"},
		},
		Findings: []domain.Finding{
			{
				ID: "aaaa111122223333", RuleID: "LASA-009", RuleVersion: "1",
				Title: "Writable sudoers drop-in", Severity: "high", Confidence: "high", Priority: 85,
				Subject: "f1", Evidence: []string{"o1"}, Remediation: "Restrict write permissions.",
				Path: domain.AttackPath{ConditionalStep: "Local user could edit sudoers rule.", PotentialImpact: "Root escalation."},
			},
			{
				ID: "bbbb444455556666", RuleID: "LASA-003", RuleVersion: "1",
				Title: "Wildcard service listener", Severity: "medium", Confidence: "medium", Priority: 50,
				Subject: "p1", Evidence: []string{"o2"}, Suppressed: true, SuppressionReason: "Expected ingress",
				Path: domain.AttackPath{
					Edges:           []domain.Edge{{From: "p1", To: "s1", Type: "LISTENS_ON", Evidence: []string{"o2"}}},
					ConditionalStep: "Exposed port may accept untrusted requests.",
				},
			},
		},
		Coverage: []domain.Coverage{
			{Collector: "filesystem", Attempted: 10, Successful: 10, Complete: true, Scope: "configured roots"},
			{Collector: "process", Attempted: 5, Successful: 4, Inconclusive: 1, Complete: false, Scope: "procfs"},
		},
		Diagnostics: []domain.Diagnostic{
			{Code: "PERMISSION_DENIED", Component: "process", Target: "/proc/1/fd", Cause: "permission denied", Remediation: "Use --profile deep when authorized."},
		},
	}
}

func keyMsg(code rune, text string) tea.KeyPressMsg {
	return tea.KeyPressMsg{Code: code, Text: text}
}

func TestExplorerNavigationFilterSearchResizeAndSanitization(t *testing.T) {
	m := NewModel(explorerFixture(), Options{Color: true, TrueColor: true})

	// Resize across narrow and wide terminals without panicking
	for _, size := range [][2]int{{32, 12}, {60, 20}, {120, 36}, {180, 44}} {
		next, _ := m.Update(tea.WindowSizeMsg{Width: size[0], Height: size[1]})
		m = next.(ExplorerModel)
		view := m.View()
		if !view.AltScreen {
			t.Fatal("expected AltScreen to be enabled")
		}
		if strings.Contains(view.Content, "\x1b]0;evil-title") {
			t.Fatalf("hostile OSC title sequence leaked at %dx%d", size[0], size[1])
		}
	}

	// Verify initial findings sorted by active/priority
	if len(m.filtered) != 2 || m.filtered[0].RuleID != "LASA-009" {
		t.Fatalf("unexpected initial order: %+v", m.filtered)
	}

	// Move down to second finding
	next, _ := m.Update(keyMsg('j', "j"))
	m = next.(ExplorerModel)
	if m.selected != 1 {
		t.Fatalf("expected selection 1 after j, got %d", m.selected)
	}

	// Switch through all 7 tabs
	for _, want := range []string{"ATTACK PATH", "Coverage", "Diagnostics", "Controls", "Vulnerabilities", "Unknown Controls Explorer", "FINDINGS"} {
		next, _ = m.Update(tea.KeyPressMsg{Code: tea.KeyTab})
		m = next.(ExplorerModel)
		if !strings.Contains(m.View().Content, want) {
			t.Errorf("tab %d missing %q", m.tab, want)
		}
	}

	// Filter by suppression (u -> Active only)
	next, _ = m.Update(keyMsg('u', "u"))
	m = next.(ExplorerModel)
	if len(m.filtered) != 1 || m.filtered[0].Suppressed {
		t.Fatalf("expected only active finding, got %d", len(m.filtered))
	}
	// Reset filters with Esc
	next, _ = m.Update(tea.KeyPressMsg{Code: tea.KeyEscape})
	m = next.(ExplorerModel)
	if len(m.filtered) != 2 {
		t.Fatalf("expected Esc to reset filter to 2 findings, got %d", len(m.filtered))
	}

	// Live search `/` for "9000" (matches observation value!)
	next, _ = m.Update(keyMsg('/', "/"))
	m = next.(ExplorerModel)
	for _, ch := range "9000" {
		next, _ = m.Update(keyMsg(ch, string(ch)))
		m = next.(ExplorerModel)
	}
	next, _ = m.Update(tea.KeyPressMsg{Code: tea.KeyEnter})
	m = next.(ExplorerModel)
	if len(m.filtered) != 1 || m.filtered[0].RuleID != "LASA-003" {
		t.Fatalf("expected search '9000' to match LASA-003, got %+v", m.filtered)
	}

	// Toggle help overlay with `?`
	next, _ = m.Update(keyMsg('?', "?"))
	m = next.(ExplorerModel)
	if !strings.Contains(m.View().Content, "KEYBOARD SHORTCUTS") {
		t.Fatal("help overlay did not render")
	}
	next, _ = m.Update(tea.KeyPressMsg{Code: tea.KeyEscape})
	m = next.(ExplorerModel)

	// Quit with `q`
	_, cmd := m.Update(keyMsg('q', "q"))
	if cmd == nil {
		t.Fatal("expected quit command on 'q'")
	}
}
