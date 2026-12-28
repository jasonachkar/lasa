package tui

import (
	"bytes"
	"context"
	"fmt"
	"image/color"
	"strings"
	"testing"
	"time"

	tea "charm.land/bubbletea/v2"
	"github.com/jasonachkar/lasa/internal/domain"
)

func richExplorerFixture() domain.Snapshot {
	s := explorerFixture()
	s.Complete = true
	s.ScannerVersion = ""
	s.Processes = append(s.Processes, domain.Process{ID: "p-noname-exec", PID: 99, Name: "worker"})
	s.Evaluations = []domain.Evaluation{
		{RuleID: "LASA-009", Subject: "f1", State: domain.Observed, Reason: "writable sudoers"},
	}
	s.Findings = []domain.Finding{
		{
			ID: "crit000011112222", RuleID: "LASA-001", RuleVersion: "1",
			Title: "Critical root exposure", Severity: "critical", Confidence: "high", Priority: 98,
			Subject: "p-noname-exec", Evidence: []string{"o1"}, Remediation: "Fix now.",
		},
		{
			ID: "high000011112222", RuleID: "LASA-009", RuleVersion: "1",
			Title: "Writable sudoers drop-in", Severity: "high", Confidence: "high", Priority: 85,
			Subject: "f1", Evidence: []string{"o1"}, Remediation: "Restrict write permissions.",
			Path: domain.AttackPath{ConditionalStep: "Edit sudoers", PotentialImpact: "Root"},
		},
		{
			ID: "med0000011112222", RuleID: "LASA-003", RuleVersion: "1",
			Title: "Wildcard service listener", Severity: "medium", Confidence: "medium", Priority: 50,
			Subject: "p1", Evidence: []string{"o2"}, Suppressed: true, SuppressionReason: "Expected ingress",
		},
		{
			ID: "low0000011112222", RuleID: "LASA-020", RuleVersion: "1",
			Title: "Low hardening note", Severity: "low", Confidence: "low", Priority: 25,
			Subject: "raw-subject-id",
		},
		{
			ID: "info000011112222", RuleID: "LASA-099", RuleVersion: "1",
			Title: "Informational notice", Severity: "informational", Confidence: "low", Priority: 10,
			Subject: "raw-subject-id", Suppressed: true,
		},
	}
	// Add extra findings so list scrolling exercises ensureSelectionVisible thoroughly.
	for i := 0; i < 12; i++ {
		s.Findings = append(s.Findings, domain.Finding{
			ID:       fmt.Sprintf("extra%02d0011112222", i),
			RuleID:   fmt.Sprintf("LASA-1%02d", i),
			Title:    fmt.Sprintf("Extra finding %d", i),
			Severity: "low",
			Priority: 20 - i,
			Subject:  "f1",
		})
	}
	s.Assessment = &domain.BaselineAssessment{
		Baseline: "cis-linux-l1", Verdict: domain.VerdictFail, Passed: 10, Failed: 2, Unknown: 1, NotApplicable: 1,
	}
	s.ControlResults = []domain.ControlResult{
		{ID: "LASA-SSH-001", Status: domain.ControlPass, Mandatory: true, Domain: "ssh", Title: "Disable root login", Actual: "PermitRootLogin no"},
		{ID: "LASA-FS-002", Status: domain.ControlFail, Mandatory: false, Domain: "filesystem", Title: "World writable files", Reason: "found writable file"},
	}
	s.Packages = []domain.Package{{Name: "openssl", Version: "3.0.1"}}
	s.VulnDB = &domain.VulnDBStatus{Available: true, Stale: true, DistroCovered: true, Reason: "advisory DB older than 7 days"}
	s.Vulnerabilities = []domain.Vulnerability{
		{ID: "CVE-2026-0001", Severity: "high", Package: "openssl", InstalledVersion: "3.0.1", FixedVersion: "3.0.2", AdvisorySource: "osv"},
		{ID: "CVE-2026-0002", Severity: "medium", Package: "zlib", InstalledVersion: "1.2.11", FixedVersion: "", AdvisorySource: "osv"},
	}
	return s
}

func TestExplorerKeyboardNavigationFiltersSortingAndViews(t *testing.T) {
	m := NewModel(richExplorerFixture(), Options{Color: true, TrueColor: true})
	if m.Init() != nil {
		t.Fatal("expected Init() to return nil")
	}

	// BackgroundColorMsg updates LightBackground
	next, _ := m.Update(tea.BackgroundColorMsg{Color: color.White})
	m = next.(ExplorerModel)
	if !m.opts.LightBackground {
		t.Fatal("expected white background to set LightBackground=true")
	}
	next, _ = m.Update(tea.BackgroundColorMsg{Color: color.Black})
	m = next.(ExplorerModel)
	if m.opts.LightBackground {
		t.Fatal("expected black background to set LightBackground=false")
	}

	// Wide split view with color
	next, _ = m.Update(tea.WindowSizeMsg{Width: 130, Height: 16})
	m = next.(ExplorerModel)
	_ = m.View()

	// Jump to end ('G') and back to top ('g') to exercise ensureSelectionVisible in both directions
	next, _ = m.Update(keyMsg('G', "G"))
	m = next.(ExplorerModel)
	if m.selected != len(m.filtered)-1 || m.listScroll == 0 {
		t.Fatalf("expected G to scroll list to end: selected=%d listScroll=%d", m.selected, m.listScroll)
	}
	next, _ = m.Update(keyMsg('k', "k"))
	m = next.(ExplorerModel)
	next, _ = m.Update(keyMsg('g', "g"))
	m = next.(ExplorerModel)
	if m.selected != 0 || m.listScroll != 0 {
		t.Fatalf("expected g to return to top: selected=%d listScroll=%d", m.selected, m.listScroll)
	}

	// Enter toggles detailFocus; j/k/pgdown/pgup/g scroll detail pane; esc exits detailFocus
	next, _ = m.Update(tea.KeyPressMsg{Code: tea.KeyEnter})
	m = next.(ExplorerModel)
	if !m.detailFocus {
		t.Fatal("expected enter to enable detailFocus")
	}
	_ = m.View()
	for _, msg := range []tea.KeyPressMsg{
		keyMsg('j', "j"),
		{Code: tea.KeyPgDown},
		keyMsg('k', "k"),
		{Code: tea.KeyPgUp},
		keyMsg('g', "g"),
	} {
		next, _ = m.Update(msg)
		m = next.(ExplorerModel)
	}
	if m.detailScroll != 0 {
		t.Fatalf("expected detailScroll=0 after g, got %d", m.detailScroll)
	}
	next, _ = m.Update(tea.KeyPressMsg{Code: tea.KeyEscape})
	m = next.(ExplorerModel)
	if m.detailFocus {
		t.Fatal("expected esc to exit detailFocus")
	}

	// Narrow terminal drill-down mode (width < 100) with detailFocus on and off
	next, _ = m.Update(tea.WindowSizeMsg{Width: 72, Height: 20})
	m = next.(ExplorerModel)
	_ = m.View()
	next, _ = m.Update(tea.KeyPressMsg{Code: tea.KeyEnter})
	m = next.(ExplorerModel)
	_ = m.View()
	next, _ = m.Update(tea.KeyPressMsg{Code: tea.KeyEscape})
	m = next.(ExplorerModel)

	// Direct tab hotkeys 1..6 and shift+tab
	for _, r := range []rune{'1', '2', '3', '4', '5', '6'} {
		next, _ = m.Update(keyMsg(r, string(r)))
		m = next.(ExplorerModel)
		content := m.View().Content
		if content == "" {
			t.Fatalf("empty view on tab key %c", r)
		}
	}
	// Resize wide & tall enough to render full tables cleanly for Controls & Vulnerabilities tabs
	next, _ = m.Update(tea.WindowSizeMsg{Width: 140, Height: 48})
	m = next.(ExplorerModel)
	// Check Controls and Vulnerabilities tabs rendered populated data
	next, _ = m.Update(keyMsg('5', "5"))
	m = next.(ExplorerModel)
	if !strings.Contains(m.View().Content, "LASA-SSH-001") {
		t.Fatal("controls tab missing LASA-SSH-001")
	}
	next, _ = m.Update(keyMsg('6', "6"))
	m = next.(ExplorerModel)
	vout := m.View().Content
	if !strings.Contains(vout, "CVE-2026-0001") || !strings.Contains(vout, "unfixed") {
		t.Fatalf("vulnerabilities tab missing expected CVE or unfixed label:\n%s", vout)
	}
	next, _ = m.Update(tea.KeyPressMsg{Code: tea.KeyTab, Mod: tea.ModShift})
	m = next.(ExplorerModel)
	if m.tab != tabControls {
		t.Fatalf("expected shift+tab from Vulnerabilities to go to Controls, got %v", m.tab)
	}
	next, _ = m.Update(keyMsg('1', "1"))
	m = next.(ExplorerModel)

	// Cycle all severity filters ('f'), sort orders ('s'), and suppression filters ('u')
	for i := 0; i < len(severityFilters); i++ {
		next, _ = m.Update(keyMsg('f', "f"))
		m = next.(ExplorerModel)
		_ = m.View()
	}
	for i := 0; i < len(sortLabels); i++ {
		next, _ = m.Update(keyMsg('s', "s"))
		m = next.(ExplorerModel)
		_ = m.View()
	}
	for i := 0; i < len(suppressionLabels); i++ {
		next, _ = m.Update(keyMsg('u', "u"))
		m = next.(ExplorerModel)
		_ = m.View()
	}

	// Search input: fallback single-byte key (empty Text), backspace, esc cancel, and no-match view
	next, _ = m.Update(keyMsg('/', "/"))
	m = next.(ExplorerModel)
	next, _ = m.Update(tea.KeyPressMsg{Code: 'x'}) // empty Text fallback
	m = next.(ExplorerModel)
	next, _ = m.Update(tea.KeyPressMsg{Code: 'z'})
	m = next.(ExplorerModel)
	_ = m.View()
	next, _ = m.Update(tea.KeyPressMsg{Code: tea.KeyBackspace})
	m = next.(ExplorerModel)
	if m.searchQuery != "x" {
		t.Fatalf("expected searchQuery 'x' after backspace, got %q", m.searchQuery)
	}
	next, _ = m.Update(tea.KeyPressMsg{Code: tea.KeyEnter})
	m = next.(ExplorerModel)
	if !strings.Contains(m.View().Content, "No findings match") {
		// Query "x" may match "extra"; search something impossible.
		next, _ = m.Update(keyMsg('/', "/"))
		m = next.(ExplorerModel)
		for _, ch := range "zzzz-no-match" {
			next, _ = m.Update(keyMsg(ch, string(ch)))
			m = next.(ExplorerModel)
		}
		next, _ = m.Update(tea.KeyPressMsg{Code: tea.KeyEnter})
		m = next.(ExplorerModel)
		if !strings.Contains(m.View().Content, "No findings match") {
			t.Fatal("expected empty filter message")
		}
		// Attack path tab when no finding selected
		next, _ = m.Update(keyMsg('2', "2"))
		m = next.(ExplorerModel)
		if !strings.Contains(m.View().Content, "No finding selected") {
			t.Fatal("expected 'No finding selected' on attack path tab")
		}
	}
	// Search Esc clears query
	next, _ = m.Update(keyMsg('/', "/"))
	m = next.(ExplorerModel)
	next, _ = m.Update(tea.KeyPressMsg{Code: tea.KeyEscape})
	m = next.(ExplorerModel)
	if m.searchActive || m.searchQuery != "" {
		t.Fatal("expected esc in search mode to clear query")
	}

	// Help overlay 'q' quits; ctrl+c quits
	next, _ = m.Update(keyMsg('?', "?"))
	m = next.(ExplorerModel)
	_, cmd := m.Update(keyMsg('q', "q"))
	if cmd == nil {
		t.Fatal("expected q inside help overlay to quit")
	}
	_, cmd = m.Update(tea.KeyPressMsg{Code: 'c', Mod: tea.ModCtrl})
	if cmd == nil {
		t.Fatal("expected ctrl+c to quit")
	}
}

func TestExplorerNoColorASCIIEmptyAndHelpers(t *testing.T) {
	// Empty incomplete snapshot with NoColor + ASCII + LightBackground
	empty := domain.Snapshot{Profile: "quick", Complete: false}
	m := NewModel(empty, Options{Color: false, ASCII: true, LightBackground: true})
	next, _ := m.Update(tea.WindowSizeMsg{Width: 40, Height: 14})
	m = next.(ExplorerModel)
	if !strings.Contains(m.View().Content, "Collection was partial") {
		t.Fatal("expected partial collection empty state message")
	}
	// Diagnostics tab when empty
	next, _ = m.Update(keyMsg('4', "4"))
	m = next.(ExplorerModel)
	if !strings.Contains(m.View().Content, "No collection diagnostics recorded") {
		t.Fatal("expected empty diagnostics message")
	}
	// Render detail pane safely when empty
	if got := m.renderFindingDetailPane(m.palette(), 40, 10, true); got != "" {
		t.Fatalf("expected empty detail pane when filtered is empty, got %q", got)
	}

	// Rich snapshot in NoColor + ASCII mode to exercise non-color branches across all tabs
	m2 := NewModel(richExplorerFixture(), Options{Color: false, ASCII: true})
	next, _ = m2.Update(tea.WindowSizeMsg{Width: 120, Height: 24})
	m2 = next.(ExplorerModel)
	for _, r := range []rune{'1', '2', '3', '4', '5', '6'} {
		next, _ = m2.Update(keyMsg(r, string(r)))
		m2 = next.(ExplorerModel)
		_ = m2.View()
	}

	// severityRank and cell-width truncation edge cases
	if severityRank("critical") != 5 || severityRank("high") != 4 || severityRank("medium") != 3 ||
		severityRank("low") != 2 || severityRank("informational") != 1 || severityRank("other") != 0 {
		t.Fatal("unexpected severityRank values")
	}
	if truncateCells("abcdef", 0) != "" || truncateCells("ab", 5) != "ab" ||
		truncateCells("abcdef", 4) != "abc~" || truncateCells("漢字漢字", 5) != "漢字~" {
		t.Fatal("unexpected truncateCells results")
	}

	// subjectLabel fallback branches
	if got := m2.subjectLabel(domain.Finding{Subject: "p-noname-exec"}); !strings.Contains(got, "worker (pid 99)") {
		t.Fatalf("expected worker process fallback, got %q", got)
	}
	if got := m2.subjectLabel(domain.Finding{Subject: "raw-subject-id"}); got != "raw-subject-id" {
		t.Fatalf("expected raw subject fallback, got %q", got)
	}

	// Run() with cancelled context across color profiles so it exits immediately without TTY.
	for _, opts := range []Options{
		{Color: false},
		{Color: true, TrueColor: true},
		{Color: true, ANSI256: true},
		{Color: true},
	} {
		ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
		var out bytes.Buffer
		_ = Run(ctx, empty, opts, strings.NewReader("q"), &out)
		cancel()
	}
}
