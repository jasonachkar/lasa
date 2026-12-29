package tui

import (
	"regexp"
	"strings"
	"testing"

	tea "charm.land/bubbletea/v2"
	"charm.land/lipgloss/v2"
	"github.com/jasonachkar/lasa/internal/assessment"
	"github.com/jasonachkar/lasa/internal/domain"
	"github.com/jasonachkar/lasa/internal/netsec"
)

var sgr = regexp.MustCompile("\x1b\\[[0-9;]*m")

func hostileSnapshot() domain.Snapshot {
	nasty := "\x1b]8;;http://evil.example\x07click\x1b[2J \u202egnp.exe $(reboot) <script>alert(1)</script> 漢字漢字漢字漢字漢字漢字漢字漢字"
	snap := domain.Snapshot{Host: domain.Host{ID: "h", OS: "darwin"}, Observations: []domain.Observation{
		{ID: "o1", Key: "macos.platform.sip.enabled", Value: "false", State: domain.Observed, Source: nasty, Subject: "h", Limitations: []string{nasty}},
	}}
	results, assessed, _ := assessment.Evaluate(&snap, assessment.Options{Selected: map[string]bool{"LASA-MACOS-PLAT-001": true, "LASA-MACOS-STOR-004": true}})
	snap.ControlResults, snap.Assessment = results, &assessed
	return snap
}

// Every view, at every width, must stay inside the terminal and pass no report
// control sequence through.
func TestExplorerIsSafeAndFitsAtEveryWidth(t *testing.T) {
	for _, width := range []int{40, 80, 100, 160} {
		var m tea.Model = NewModel(hostileSnapshot(), Options{ASCII: true})
		m, _ = m.Update(tea.WindowSizeMsg{Width: width, Height: 24})
		keys := []tea.KeyPressMsg{keyMsg('5', "5"), {Code: tea.KeyEnter}, keyMsg('r', "r"), keyMsg('x', "x"), keyMsg('j', "j"), keyMsg('a', "a"), keyMsg('n', "n"), keyMsg('b', "b"), keyMsg('7', "7"), {Code: tea.KeyEnter}, {Code: tea.KeyPgDown}, {Code: tea.KeyEscape}, keyMsg('2', "2"), keyMsg('1', "1")}
		for step, key := range keys {
			m, _ = m.Update(key)
			out := m.View().Content
			for _, bad := range []string{"\x1b]", "\x1b[2J", "\u202e", "\x07"} {
				if strings.Contains(out, bad) {
					t.Fatalf("width %d step %d: %q reached the terminal", width, step, bad)
				}
			}
			for _, line := range strings.Split(sgr.ReplaceAllString(out, ""), "\n") {
				if lipgloss.Width(line) > width {
					t.Fatalf("width %d step %d: line is %d cells: %q", width, step, lipgloss.Width(line), line)
				}
			}
		}
	}
}

func TestExplorerReachesEveryLineOfADetail(t *testing.T) {
	m := NewModel(hostileSnapshot(), Options{ASCII: true})
	next, _ := m.Update(tea.WindowSizeMsg{Width: 40, Height: 14})
	next, _ = next.Update(keyMsg('5', "5"))
	next, _ = next.Update(tea.KeyPressMsg{Code: tea.KeyEnter})
	var seen strings.Builder
	for range 600 {
		seen.WriteString(next.View().Content)
		next, _ = next.Update(keyMsg('j', "j"))
	}
	for _, want := range []string{"RISK CONTEXT", "lasa diff host.json", "Legend:"} {
		if !strings.Contains(seen.String(), want) {
			t.Errorf("scrolling never showed %q", want)
		}
	}
}

func TestNetworkExplorerDrillDown(t *testing.T) {
	env := netsec.CombineOfflineReports(nil, []netsec.TopologyImport{{Source: "lab", Assets: []netsec.Asset{{ID: "secret-router-name", Class: netsec.AssetRouter}}}}, hostileSnapshot().Completed)
	var m tea.Model = NewNetworkModel(env, Options{ASCII: true})
	m, _ = m.Update(tea.WindowSizeMsg{Width: 80, Height: 24})
	list := m.View().Content
	m, _ = m.Update(tea.KeyPressMsg{Code: tea.KeyEnter})
	results := m.View().Content
	if !strings.Contains(results, "LASA-NET-RTR") {
		t.Fatalf("no device results:\n%s", results)
	}
	m, _ = m.Update(tea.KeyPressMsg{Code: tea.KeyEnter})
	detail := m.View().Content
	if !strings.Contains(detail, "Explanation") && !strings.Contains(detail, "EXPLANATION") {
		t.Fatalf("no explanation:\n%s", detail)
	}
	for _, out := range []string{list, results, detail} {
		if strings.Contains(out, "secret-router-name") {
			t.Fatalf("an undisclosed asset name was shown:\n%s", out)
		}
	}
	m, _ = m.Update(tea.KeyPressMsg{Code: tea.KeyEscape})
	m, _ = m.Update(tea.KeyPressMsg{Code: tea.KeyEscape})
	if m.View().Content != list {
		t.Fatal("backing out did not restore the asset list")
	}
	m, _ = m.Update(keyMsg('g', "g"))
	if !strings.Contains(m.View().Content, "LASA-XNET-") {
		t.Fatalf("cross-asset results unreachable:\n%s", m.View().Content)
	}
}
