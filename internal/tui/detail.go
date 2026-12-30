package tui

import (
	"fmt"
	"slices"
	"strings"

	"charm.land/lipgloss/v2"
	"github.com/clipperhouse/displaywidth"
	"github.com/jasonachkar/lasa/internal/domain"
	"github.com/jasonachkar/lasa/internal/explain"
	"github.com/jasonachkar/lasa/internal/report"
)

// Section headings the jump keys move to.
var jumps = map[string]string{
	"v": "SUPPORTING EVIDENCE",
	"w": "HOW LASA DECIDED",
	"r": "RISK CONTEXT & UNKNOWNS",
	"x": "INVESTIGATION, REMEDIATION",
}

// controlItems lists the results shown on the Controls or Unknowns tab, after
// the search and severity filters.
func (m ExplorerModel) controlItems(unknownOnly bool) []domain.ControlResult {
	query := strings.ToLower(strings.TrimSpace(m.searchQuery))
	minSev := severityFilters[m.sevIdx]
	reasonFilter := ""
	if unknownOnly && m.unknownReasonIdx > 0 && m.unknownReasonIdx < len(unknownReasonFilters) {
		reasonFilter = unknownReasonFilters[m.unknownReasonIdx]
	}
	var out []domain.ControlResult
	for _, r := range m.snapshot.ControlResults {
		if unknownOnly && r.Status != domain.ControlUnknown && r.Status != domain.ControlError {
			continue
		}
		if reasonFilter != "" && string(r.ReasonCode) != reasonFilter {
			continue
		}
		if minSev != "" && severityRank(r.Severity) < severityRank(minSev) {
			continue
		}
		if query != "" && !strings.Contains(strings.ToLower(strings.Join([]string{r.ID, r.Title, r.Domain, string(r.Status), string(r.ReasonCode), r.Actual}, " ")), query) {
			continue
		}
		out = append(out, r)
	}
	// Failures and open questions first; report order breaks ties.
	slices.SortStableFunc(out, func(a, b domain.ControlResult) int { return controlRank(a.Status) - controlRank(b.Status) })
	return out
}

func controlRank(s domain.ControlStatus) int {
	switch s {
	case domain.ControlFail:
		return 0
	case domain.ControlError, domain.ControlUnknown:
		return 1
	case domain.ControlPass:
		return 2
	}
	return 3
}

func (m ExplorerModel) listTab() (items []domain.ControlResult, selected int, ok bool) {
	switch m.tab {
	case tabControls:
		items = m.controlItems(false)
		selected = m.controlSel
	case tabUnknowns:
		items = m.controlItems(true)
		selected = m.unknownSel
	default:
		return nil, 0, false
	}
	return items, max(0, min(selected, len(items)-1)), true
}

func (m *ExplorerModel) moveControl(delta int) {
	items, selected, ok := m.listTab()
	if !ok || len(items) == 0 {
		return
	}
	selected = max(0, min(len(items)-1, selected+delta))
	if m.tab == tabControls {
		m.controlSel = selected
	} else {
		m.unknownSel = selected
	}
	m.focusControl = items[selected].ID
	m.detailScroll, m.edgeSel = 0, 0
}

// current is the explanation the detail and path views show.
func (m ExplorerModel) current() (explain.Detail, bool) {
	if m.focusControl != "" {
		return m.service.Control(m.focusControl)
	}
	if len(m.filtered) == 0 {
		return explain.Detail{}, false
	}
	return m.service.Finding(m.filtered[m.selected]), true
}

// detailWidth is the text width of the pane showing a detail.
func (m ExplorerModel) detailWidth() int {
	if m.width >= 100 {
		return m.width - max(38, m.width*42/100) - 3
	}
	return max(20, m.width-2)
}

// detailLines renders the selected item once per width and wraps every line, so
// no reason, caveat or command is cut off by the pane.
func (m ExplorerModel) detailLines(width int) []string {
	var key string
	switch {
	case m.tab == tabFindings && len(m.filtered) > 0:
		key = "f:" + m.filtered[m.selected].ID
	case (m.tab == tabControls || m.tab == tabUnknowns) && m.focusControl != "":
		key = "c:" + m.focusControl
	default:
		return nil
	}
	key += fmt.Sprintf(":%d:%t", width, m.opts.LightBackground)
	if lines, ok := m.cache[key]; ok {
		return lines
	}
	var raw []byte
	if m.tab == tabFindings {
		f := m.filtered[m.selected]
		var obs []domain.Observation
		for _, id := range f.Evidence {
			if o, ok := m.obsByID[id]; ok {
				obs = append(obs, o)
			}
		}
		raw = report.RenderFindingExplanation(m.service, m.snapshot, f, obs, nil, m.reportOpts(width))
	} else if d, ok := m.service.Control(m.focusControl); ok {
		raw = report.RenderDetail(d, m.reportOpts(width))
	}
	lines := wrapAll(string(raw), width)
	if len(m.cache) > 32 {
		clear(m.cache)
	}
	m.cache[key] = lines
	return lines
}

func wrapAll(text string, width int) []string {
	var out []string
	for _, line := range strings.Split(strings.TrimRight(text, "\n"), "\n") {
		if lipgloss.Width(line) <= width {
			out = append(out, line)
			continue
		}
		out = append(out, strings.Split(lipgloss.Wrap(line, width, " /-"), "\n")...)
	}
	return out
}

func window(lines []string, scroll, height int) string {
	scroll = max(0, min(scroll, len(lines)-height))
	return strings.Join(lines[scroll:min(len(lines), scroll+height)], "\n")
}

// jump scrolls the open detail to a section.
func (m *ExplorerModel) jump(heading string) {
	for i, line := range m.detailLines(m.detailWidth()) {
		if strings.Contains(strings.ToUpper(line), heading) {
			m.detailScroll = max(0, i-1)
			return
		}
	}
}

func (m ExplorerModel) detailPane(p tuiPalette, width, height int, focused bool) string {
	border := lipgloss.NormalBorder()
	if m.opts.ASCII {
		border = lipgloss.ASCIIBorder()
	}
	box := lipgloss.NewStyle().Border(border, false, false, false, true).PaddingLeft(1).Width(width).Height(height)
	if p.hasColor {
		c := p.border
		if focused {
			c = p.brand
		}
		box = box.BorderForeground(c)
	}
	return box.Render(window(m.detailLines(width-2), m.detailScroll, max(2, height)))
}

func (m ExplorerModel) controlList(p tuiPalette, heading []string, width, height int) string {
	items, selected, _ := m.listTab()
	inner := max(16, width-4)
	lines := append([]string(nil), heading...)
	rows := max(1, height-2-len(lines))
	start := max(0, selected-rows+1)
	for i := start; i < len(items) && i < start+rows; i++ {
		r := items[i]
		mark := "  "
		if i == selected {
			mark = "> "
			if !m.opts.ASCII {
				mark = "▸ "
			}
		}
		row := mark + fmt.Sprintf("%-7s %s %s", statusWord(r.Status), report.Safe(r.ID), report.Safe(r.Title))
		row = truncateCells(row, inner)
		if i == selected && p.hasColor {
			row = lipgloss.NewStyle().Background(p.selectBg).Foreground(p.selectFg).Bold(true).Width(inner).Render(row)
		}
		lines = append(lines, row)
	}
	box := lipgloss.NewStyle().Border(p.bdr).Padding(0, 1).Width(width).Height(height)
	if p.hasColor {
		box = box.BorderForeground(p.brand)
	}
	return box.Render(strings.Join(lines, "\n"))
}

func statusWord(s domain.ControlStatus) string {
	switch s {
	case domain.ControlNotApplicable:
		return "N/A"
	case domain.ControlNotAssessed:
		return "SKIPPED"
	}
	return string(s)
}

func (m ExplorerModel) listWidth() int {
	if m.width >= 100 {
		return max(38, m.width*42/100)
	}
	return m.width
}

// controlView is the list and detail layout of the Controls and Unknowns tabs:
// side by side when wide, one at a time when narrow.
func (m ExplorerModel) controlView(p tuiPalette, heading []string, height int) string {
	if m.width >= 100 {
		left := m.listWidth()
		list := m.controlList(p, heading, left, height)
		if m.focusControl == "" {
			return list
		}
		return lipgloss.JoinHorizontal(lipgloss.Top, list, " ", m.detailPane(p, m.width-left-1, height, m.detailFocus))
	}
	if m.detailFocus && m.focusControl != "" {
		return m.detailPane(p, m.width, height, true)
	}
	return m.controlList(p, heading, m.width, height)
}

// pathView draws the selected item's graph with one edge expanded.
func (m ExplorerModel) pathView(p tuiPalette, height int) string {
	inner := max(20, m.width-4)
	d, ok := m.current()
	if !ok {
		return m.scrollableBox(p, p.fg(p.muted, false, "No finding selected. Choose a finding or a control."), m.width, height, max(2, height-2))
	}
	head := fmt.Sprintf("ATTACK PATH · %s (%s)", report.Safe(d.Title), report.Safe(d.RuleID))
	if n := len(d.Graph.Edges); n > 0 {
		head += fmt.Sprintf("\nStep %d of %d selected · n/p to move", min(m.edgeSel, n-1)+1, n)
	}
	var body []byte
	if d.Strategy.Source == "finding_record" && m.focusControl == "" {
		body = report.RenderAttackPath(m.snapshot, m.filtered[m.selected], m.reportOpts(inner))
	} else {
		body = report.RenderGraph(d, min(m.edgeSel, max(0, len(d.Graph.Edges)-1)), m.reportOpts(inner))
	}
	lines := wrapAll(head+"\n\n"+string(body), inner)
	return m.scrollableBox(p, strings.Join(lines, "\n"), m.width, height, max(2, height-2))
}

// truncateCells shortens by terminal cell width, never inside a character.
func truncateCells(s string, width int) string {
	if width <= 0 {
		return ""
	}
	if displaywidth.String(s) <= width {
		return s
	}
	return displaywidth.TruncateString(s, width, "~")
}
