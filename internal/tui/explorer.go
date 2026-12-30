// Package tui implements LASA's interactive terminal findings explorer using
// Bubble Tea and Lip Gloss. It operates strictly on saved or already-collected
// snapshots: it never rescans the host, makes network calls, or executes
// remediation commands.
package tui

import (
	"cmp"
	"context"
	"fmt"
	"image/color"
	"io"
	"slices"
	"strings"

	tea "charm.land/bubbletea/v2"
	"charm.land/lipgloss/v2"
	"github.com/charmbracelet/colorprofile"
	"github.com/jasonachkar/lasa/internal/domain"
	"github.com/jasonachkar/lasa/internal/explain"
	"github.com/jasonachkar/lasa/internal/report"
)

// Options configures terminal appearance for the interactive explorer.
type Options struct {
	Color           bool
	TrueColor       bool
	ANSI256         bool
	LightBackground bool
	ASCII           bool
}

type viewTab int

const (
	tabFindings viewTab = iota
	tabAttackPath
	tabCoverage
	tabDiagnostics
	tabControls
	tabVulnerabilities
	tabUnknowns
)

var tabNames = []string{"Findings", "Attack Path", "Coverage", "Diagnostics", "Controls", "Vulnerabilities", "Unknowns"}

type sortMode int

const (
	sortPriority sortMode = iota
	sortSeverity
	sortRuleID
)

var sortLabels = []string{"Priority", "Severity", "Rule ID"}

type suppressionFilter int

const (
	filterAllFindings suppressionFilter = iota
	filterActiveOnly
	filterSuppressedOnly
)

var suppressionLabels = []string{"All", "Active", "Suppressed"}

var severityFilters = []string{"", "critical", "high", "medium", "low"}

var unknownReasonFilters = []string{
	"",
	string(domain.ReasonPermissionDenied),
	string(domain.ReasonNotConfigured),
	string(domain.ReasonMissingEvidence),
	string(domain.ReasonUnsupportedPlatform),
}

var unknownReasonLabels = []string{"All", "Permission Denied", "Not Configured", "Missing Evidence", "Unsupported"}

// ExplorerModel is the Bubble Tea model for inspecting a LASA snapshot.
type ExplorerModel struct {
	snapshot domain.Snapshot
	opts     Options
	width    int
	height   int

	tab         viewTab
	detailFocus bool // in narrow mode, Enter zooms into finding detail; in wide mode, toggles scroll focus
	showHelp    bool

	searchActive     bool
	searchQuery      string
	sevIdx           int
	unknownReasonIdx int
	sortIdx          sortMode
	suppIdx          suppressionFilter

	filtered     []domain.Finding
	selected     int
	listScroll   int
	detailScroll int

	ids         map[string]string
	obsByID     map[string]domain.Observation
	nodeLabels  map[string]string
	processByID map[string]domain.Process
	fileByID    map[string]domain.File

	service      *explain.Service
	cache        map[string][]string
	controlSel   int
	unknownSel   int
	focusControl string // control shown in detail and path views; empty means the selected finding
	edgeSel      int
}

// NewModel builds an interactive explorer state for the given snapshot.
func NewModel(s domain.Snapshot, opts Options) ExplorerModel {
	s = domain.SanitizeSnapshot(s)
	m := ExplorerModel{
		snapshot:    s,
		opts:        opts,
		width:       100,
		height:      30,
		ids:         report.ShortIDs(s.Findings),
		obsByID:     make(map[string]domain.Observation, len(s.Observations)),
		nodeLabels:  make(map[string]string, len(s.Graph.Nodes)),
		processByID: make(map[string]domain.Process, len(s.Processes)),
		fileByID:    make(map[string]domain.File, len(s.Files)),
	}
	m.service, m.cache = explain.New(s), map[string][]string{}
	for _, o := range s.Observations {
		m.obsByID[o.ID] = o
	}
	for _, n := range s.Graph.Nodes {
		m.nodeLabels[n.ID] = n.Label
	}
	for _, p := range s.Processes {
		m.processByID[p.ID] = p
	}
	for _, f := range s.Files {
		m.fileByID[f.ID] = f
	}
	m.applyFilters()
	return m
}

// Run starts the interactive Bubble Tea explorer on the given terminal streams.
func Run(ctx context.Context, s domain.Snapshot, opts Options, in io.Reader, out io.Writer) error {
	profile := colorprofile.Ascii
	if opts.Color {
		switch {
		case opts.TrueColor:
			profile = colorprofile.TrueColor
		case opts.ANSI256:
			profile = colorprofile.ANSI256
		default:
			profile = colorprofile.ANSI
		}
	}
	model := NewModel(s, opts)
	p := tea.NewProgram(
		model,
		tea.WithContext(ctx),
		tea.WithInput(in),
		tea.WithOutput(out),
		tea.WithColorProfile(profile),
	)
	_, err := p.Run()
	return err
}

func (m ExplorerModel) Init() tea.Cmd {
	return nil
}

func (m ExplorerModel) Update(msg tea.Msg) (tea.Model, tea.Cmd) {
	switch msg := msg.(type) {
	case tea.WindowSizeMsg:
		m.width = max(30, msg.Width)
		m.height = max(12, msg.Height)
		return m, nil

	case tea.BackgroundColorMsg:
		m.opts.LightBackground = !msg.IsDark()
		return m, nil

	case tea.KeyPressMsg:
		key := msg.String()
		if key == "ctrl+c" {
			return m, tea.Quit
		}

		// Search input mode
		if m.searchActive {
			switch key {
			case "esc":
				m.searchActive = false
				m.searchQuery = ""
				m.applyFilters()
			case "enter":
				m.searchActive = false
			case "backspace":
				runes := []rune(m.searchQuery)
				if len(runes) > 0 {
					m.searchQuery = string(runes[:len(runes)-1])
					m.applyFilters()
				}
			default:
				if text := msg.Key().Text; text != "" {
					m.searchQuery += report.Safe(text)
					m.applyFilters()
				} else if len(key) == 1 && key[0] >= 32 && key[0] < 127 {
					m.searchQuery += key
					m.applyFilters()
				}
			}
			return m, nil
		}

		// Help overlay intercepts escape / ? / q
		if m.showHelp {
			switch key {
			case "?", "esc", "enter":
				m.showHelp = false
			case "q":
				return m, tea.Quit
			}
			return m, nil
		}

		switch key {
		case "q":
			return m, tea.Quit
		case "?":
			m.showHelp = true
		case "/":
			m.searchActive = true
			if m.tab != tabControls && m.tab != tabUnknowns {
				m.tab = tabFindings
			}
		case "tab":
			m.switchTab(viewTab((int(m.tab) + 1) % len(tabNames)))
		case "shift+tab":
			m.switchTab(viewTab((int(m.tab) + len(tabNames) - 1) % len(tabNames)))
		case "1", "2", "3", "4", "5", "6", "7":
			m.switchTab(viewTab(key[0] - '1'))
		case "n":
			if m.tab == tabAttackPath {
				if d, ok := m.current(); ok && m.edgeSel < len(d.Graph.Edges)-1 {
					m.edgeSel++
				}
			}
		case "p":
			if m.tab == tabAttackPath && m.edgeSel > 0 {
				m.edgeSel--
			}
		case "a":
			if _, ok := m.current(); ok {
				m.switchTab(tabAttackPath)
			}
		case "b":
			if m.tab == tabAttackPath {
				if m.focusControl != "" {
					m.switchTab(tabControls)
				} else {
					m.switchTab(tabFindings)
				}
			} else {
				m.detailFocus = false
				m.detailScroll = 0
			}
		case "v", "w", "r", "x":
			if m.tab == tabFindings || (m.tab == tabControls || m.tab == tabUnknowns) && m.focusControl != "" {
				m.detailFocus = true
				m.jump(jumps[key])
			}
		case "f":
			m.sevIdx = (m.sevIdx + 1) % len(severityFilters)
			m.applyFilters()
		case "s":
			m.sortIdx = sortMode((int(m.sortIdx) + 1) % len(sortLabels))
			m.applyFilters()
		case "u":
			m.suppIdx = suppressionFilter((int(m.suppIdx) + 1) % len(suppressionLabels))
			m.applyFilters()
		case "c":
			if m.tab == tabUnknowns {
				m.unknownReasonIdx = (m.unknownReasonIdx + 1) % len(unknownReasonFilters)
				m.unknownSel = 0
				m.applyFilters()
			}
		case "enter":
			if m.tab == tabFindings && len(m.filtered) > 0 {
				m.detailFocus = !m.detailFocus
				m.detailScroll = 0
			} else if items, selected, ok := m.listTab(); ok && len(items) > 0 {
				m.detailFocus = !m.detailFocus || m.focusControl != items[selected].ID
				m.focusControl = items[selected].ID
				m.detailScroll, m.edgeSel = 0, 0
			}
		case "esc":
			if m.detailFocus {
				m.detailFocus = false
				m.detailScroll = 0
			} else if m.searchQuery != "" || m.sevIdx != 0 || m.suppIdx != 0 {
				m.searchQuery = ""
				m.sevIdx = 0
				m.suppIdx = 0
				m.applyFilters()
			}
		case "up", "k":
			if _, _, ok := m.listTab(); ok && !m.detailFocus {
				m.moveControl(-1)
			} else if m.tab == tabFindings && !m.detailFocus {
				if m.selected > 0 {
					m.selected--
					m.detailScroll, m.edgeSel = 0, 0
					m.ensureSelectionVisible()
				}
			} else if m.detailScroll > 0 {
				m.detailScroll--
			}
		case "down", "j":
			if _, _, ok := m.listTab(); ok && !m.detailFocus {
				m.moveControl(1)
			} else if m.tab == tabFindings && !m.detailFocus {
				if m.selected < len(m.filtered)-1 {
					m.selected++
					m.detailScroll, m.edgeSel = 0, 0
					m.ensureSelectionVisible()
				}
			} else {
				m.detailScroll++
			}
		case "pgup", "ctrl+u":
			m.detailScroll = max(0, m.detailScroll-8)
		case "pgdown", "ctrl+d":
			m.detailScroll += 8
		case "home", "g":
			if _, _, ok := m.listTab(); ok && !m.detailFocus {
				m.moveControl(-len(m.snapshot.ControlResults))
			} else if m.tab == tabFindings && !m.detailFocus {
				m.selected = 0
				m.listScroll = 0
				m.detailScroll = 0
			} else {
				m.detailScroll = 0
			}
		case "end", "G":
			if _, _, ok := m.listTab(); ok && !m.detailFocus {
				m.moveControl(len(m.snapshot.ControlResults))
			} else if m.tab == tabFindings && !m.detailFocus && len(m.filtered) > 0 {
				m.selected = len(m.filtered) - 1
				m.detailScroll = 0
				m.ensureSelectionVisible()
			}
		}
		if lines := m.detailLines(m.detailWidth()); lines != nil {
			m.detailScroll = min(m.detailScroll, max(0, len(lines)-1))
		}
	}
	return m, nil
}

// switchTab keeps each list's selection; only the scroll position resets.
func (m *ExplorerModel) switchTab(tab viewTab) {
	m.tab, m.detailScroll, m.detailFocus = tab, 0, false
	switch tab {
	case tabFindings:
		m.focusControl = ""
	case tabControls, tabUnknowns:
		m.focusControl = ""
		if items, selected, _ := m.listTab(); len(items) > 0 {
			m.focusControl = items[selected].ID
		}
	}
}

func (m *ExplorerModel) applyFilters() {
	minSev := severityFilters[m.sevIdx]
	query := strings.ToLower(strings.TrimSpace(m.searchQuery))
	var out []domain.Finding
	for _, f := range m.snapshot.Findings {
		if m.suppIdx == filterActiveOnly && f.Suppressed {
			continue
		}
		if m.suppIdx == filterSuppressedOnly && !f.Suppressed {
			continue
		}
		if minSev != "" && severityRank(f.Severity) < severityRank(minSev) {
			continue
		}
		if query != "" && !m.matchesQuery(f, query) {
			continue
		}
		out = append(out, f)
	}

	slices.SortFunc(out, func(a, b domain.Finding) int {
		switch m.sortIdx {
		case sortSeverity:
			if c := cmp.Compare(severityRank(b.Severity), severityRank(a.Severity)); c != 0 {
				return c
			}
			if c := cmp.Compare(b.Priority, a.Priority); c != 0 {
				return c
			}
		case sortRuleID:
			if c := cmp.Compare(a.RuleID, b.RuleID); c != 0 {
				return c
			}
		default:
			if a.Suppressed != b.Suppressed {
				if a.Suppressed {
					return 1
				}
				return -1
			}
			if c := cmp.Compare(b.Priority, a.Priority); c != 0 {
				return c
			}
		}
		return cmp.Compare(a.ID, b.ID)
	})

	m.filtered = out
	if m.selected >= len(m.filtered) {
		m.selected = max(0, len(m.filtered)-1)
	}
	m.listScroll = 0
	m.detailScroll = 0
	m.ensureSelectionVisible()
	if items, selected, ok := m.listTab(); ok {
		m.focusControl = ""
		if len(items) > 0 {
			m.focusControl = items[selected].ID
		}
	}
}

func (m *ExplorerModel) ensureSelectionVisible() {
	listH := max(3, m.height-9)
	if m.selected < m.listScroll {
		m.listScroll = m.selected
	}
	if m.selected >= m.listScroll+listH {
		m.listScroll = m.selected - listH + 1
	}
}

func (m ExplorerModel) matchesQuery(f domain.Finding, q string) bool {
	haystack := strings.ToLower(strings.Join([]string{
		f.Title,
		f.RuleID,
		f.ID,
		m.subjectLabel(f),
		f.Description,
		f.Severity,
		f.Remediation,
	}, " "))
	if strings.Contains(haystack, q) {
		return true
	}
	for _, id := range f.Evidence {
		if o, ok := m.obsByID[id]; ok {
			if strings.Contains(strings.ToLower(o.Key+" "+o.Value+" "+o.Source), q) {
				return true
			}
		}
	}
	return false
}

func (m ExplorerModel) subjectLabel(f domain.Finding) string {
	if p, ok := m.processByID[f.Subject]; ok {
		name := p.Executable
		if name == "" {
			name = p.Name
		}
		return fmt.Sprintf("%s (pid %d)", report.Safe(name), p.PID)
	}
	if lbl := m.nodeLabels[f.Subject]; lbl != "" {
		return report.Safe(lbl)
	}
	return report.Safe(f.Subject)
}

func (m ExplorerModel) View() tea.View {
	v := tea.NewView(m.renderScreen())
	v.AltScreen = true
	return v
}

func (m ExplorerModel) renderScreen() string {
	p := m.palette()
	bodyH := max(4, m.height-6)

	header := m.renderHeader(p)
	tabs := m.renderTabs(p)
	var body string
	if m.showHelp {
		body = m.renderHelp(p, bodyH)
	} else {
		switch m.tab {
		case tabFindings:
			body = m.renderFindingsView(p, bodyH)
		case tabAttackPath:
			body = m.renderAttackPathView(p, bodyH)
		case tabCoverage:
			body = m.renderCoverageView(p, bodyH)
		case tabDiagnostics:
			body = m.renderDiagnosticsView(p, bodyH)
		case tabControls:
			body = m.renderControlsView(p, bodyH)
		case tabVulnerabilities:
			body = m.renderVulnerabilitiesView(p, bodyH)
		case tabUnknowns:
			body = m.renderUnknownsView(p, bodyH)
		}
	}
	footer := m.renderFooter(p)

	return strings.Join([]string{header, tabs, body, footer}, "\n")
}

type tuiPalette struct {
	brand, accent, border, text, muted, dim color.Color
	critFg, critBg, high, med, low, ok, wrn color.Color
	selectBg, selectFg                      color.Color
	bdr                                     lipgloss.Border
	hasColor                                bool
}

func (m ExplorerModel) palette() tuiPalette {
	bdr := lipgloss.RoundedBorder()
	if m.opts.ASCII {
		bdr = lipgloss.ASCIIBorder()
	}
	if !m.opts.Color {
		return tuiPalette{bdr: bdr, hasColor: false}
	}
	pick := func(dark, light string) color.Color {
		if m.opts.LightBackground {
			return lipgloss.Color(light)
		}
		return lipgloss.Color(dark)
	}
	return tuiPalette{
		brand:    pick("#38BDF8", "#0369A1"),
		accent:   pick("#2DD4BF", "#0F766E"),
		border:   pick("#475569", "#64748B"),
		text:     nil,
		muted:    pick("#94A3B8", "#334155"),
		dim:      pick("#94A3B8", "#475569"),
		critFg:   lipgloss.Color("#FFFFFF"),
		critBg:   pick("#E11D48", "#BE123C"),
		high:     pick("#FB923C", "#C2410C"),
		med:      pick("#FACC15", "#92400E"),
		low:      pick("#38BDF8", "#0369A1"),
		ok:       pick("#34D399", "#047857"),
		wrn:      pick("#FBBF24", "#B45309"),
		selectBg: pick("#1E293B", "#DBEAFE"),
		selectFg: pick("#38BDF8", "#0369A1"),
		bdr:      bdr,
		hasColor: true,
	}
}

func (p tuiPalette) fg(c color.Color, bold bool, s string) string {
	if !p.hasColor {
		return s
	}
	st := lipgloss.NewStyle()
	if c != nil {
		st = st.Foreground(c)
	}
	if bold {
		st = st.Bold(true)
	}
	return st.Render(s)
}

func (m ExplorerModel) renderHeader(p tuiPalette) string {
	ver := m.snapshot.ScannerVersion
	if ver == "" {
		ver = domain.Version
	}
	cov := "COMPLETE"
	covCol := p.ok
	if !m.snapshot.Complete {
		cov = "PARTIAL"
		covCol = p.wrn
	}
	active, supp := 0, 0
	for _, f := range m.snapshot.Findings {
		if f.Suppressed {
			supp++
		} else {
			active++
		}
	}
	left := p.fg(p.brand, true, "LASA "+report.Safe(ver)) + " " + p.fg(p.text, true, "Explorer") +
		p.fg(p.muted, false, fmt.Sprintf("  %s · %d active · %d suppressed", report.Safe(m.snapshot.Profile), active, supp))
	right := p.fg(covCol, true, cov)
	gap := m.width - lipgloss.Width(left) - lipgloss.Width(right)
	if gap >= 2 {
		return left + strings.Repeat(" ", gap) + right
	}
	return lipgloss.NewStyle().MaxWidth(m.width).Render(left + " " + right)
}

func (m ExplorerModel) renderTabs(p tuiPalette) string {
	var items []string
	for i, name := range tabNames {
		label := fmt.Sprintf("[%d] %s", i+1, name)
		if viewTab(i) == m.tab {
			if p.hasColor {
				items = append(items, lipgloss.NewStyle().Bold(true).Foreground(p.selectFg).Background(p.selectBg).Padding(0, 1).Render(label))
			} else {
				items = append(items, "*"+label+"*")
			}
		} else {
			items = append(items, p.fg(p.muted, false, " "+label+" "))
		}
	}
	sep := "─"
	if m.opts.ASCII {
		sep = "-"
	}
	filterParts := []string{}
	if sev := severityFilters[m.sevIdx]; sev != "" {
		filterParts = append(filterParts, "sev>="+sev)
	}
	if m.suppIdx != filterAllFindings {
		filterParts = append(filterParts, suppressionLabels[m.suppIdx])
	}
	if m.tab == tabUnknowns && m.unknownReasonIdx != 0 {
		filterParts = append(filterParts, "reason:"+unknownReasonLabels[m.unknownReasonIdx])
	}
	filterParts = append(filterParts, "sort:"+sortLabels[m.sortIdx])
	if m.searchActive {
		filterParts = append(filterParts, "search:/"+m.searchQuery+"_")
	} else if m.searchQuery != "" {
		filterParts = append(filterParts, "search:"+m.searchQuery)
	}
	tabLine := strings.Join(items, " ")
	// A narrow terminal names the open view and its number instead of clipping.
	if lipgloss.Width(tabLine) > m.width {
		tabLine = fmt.Sprintf("View %d/%d: %s  (Tab or 1-%d)", int(m.tab)+1, len(tabNames), tabNames[m.tab], len(tabNames))
	}
	filterLine := p.fg(p.accent, false, strings.Join(filterParts, " · "))
	row := tabLine
	if lipgloss.Width(tabLine)+lipgloss.Width(filterLine)+2 <= m.width {
		row = tabLine + strings.Repeat(" ", m.width-lipgloss.Width(tabLine)-lipgloss.Width(filterLine)) + filterLine
	} else {
		row = lipgloss.NewStyle().MaxWidth(m.width).Render(tabLine + " " + filterLine)
	}
	return row + "\n" + p.fg(p.border, false, strings.Repeat(sep, m.width))
}

func (m ExplorerModel) renderFindingsView(p tuiPalette, height int) string {
	if len(m.filtered) == 0 {
		msg := "No findings match the current filter."
		if len(m.snapshot.Findings) == 0 {
			msg = "No findings recorded in this scan."
			if !m.snapshot.Complete {
				msg += " Collection was partial — review Coverage and Diagnostics tabs."
			}
		}
		box := lipgloss.NewStyle().Border(p.bdr).Padding(1, 2).Width(m.width).Height(height)
		if p.hasColor {
			box = box.BorderForeground(p.border)
		}
		return box.Render(p.fg(p.muted, false, msg))
	}

	// Split-pane on wide terminals (>= 100 cols), drill-down on narrow terminals.
	if m.width >= 100 {
		leftW := max(38, m.width*42/100)
		rightW := m.width - leftW - 1
		left := m.renderFindingsListPane(p, leftW, height, !m.detailFocus)
		right := m.renderFindingDetailPane(p, rightW, height, m.detailFocus)
		return lipgloss.JoinHorizontal(lipgloss.Top, left, " ", right)
	}

	if m.detailFocus {
		return m.renderFindingDetailPane(p, m.width, height, true)
	}
	return m.renderFindingsListPane(p, m.width, height, true)
}

func (m ExplorerModel) renderFindingsListPane(p tuiPalette, width, height int, focused bool) string {
	innerW := max(16, width-4)
	innerH := max(2, height-2)
	titleLine := p.fg(p.brand, true, fmt.Sprintf("FINDINGS (%d/%d)", len(m.filtered), len(m.snapshot.Findings)))
	lines := []string{titleLine}

	visibleRows := max(1, innerH-1)
	end := min(len(m.filtered), m.listScroll+visibleRows)
	for i := m.listScroll; i < end; i++ {
		f := m.filtered[i]
		cursor := "  "
		if i == m.selected {
			cursor = "▸ "
			if m.opts.ASCII {
				cursor = "> "
			}
		}
		sev := m.compactSev(p, f.Severity)
		id := m.ids[f.ID]
		if id == "" && len(f.ID) >= 8 {
			id = f.ID[:8]
		}
		suppTag := ""
		if f.Suppressed {
			suppTag = " [S]"
		}
		prefixW := 2 + 5 + 4 + len(id) + 2
		titleW := max(8, innerW-prefixW)
		titleText := truncateCells(report.Safe(f.Title)+suppTag, titleW)
		row := fmt.Sprintf("%s%s %3d %s %s", cursor, sev, f.Priority, p.fg(p.muted, false, id), titleText)
		if i == m.selected && p.hasColor {
			row = lipgloss.NewStyle().Background(p.selectBg).Foreground(p.text).Bold(true).Width(innerW).Render(row)
		}
		lines = append(lines, row)
	}

	box := lipgloss.NewStyle().Border(p.bdr).Padding(0, 1).Width(width).Height(height)
	if p.hasColor {
		bc := p.border
		if focused {
			bc = p.brand
		}
		box = box.BorderForeground(bc)
	}
	return box.Render(strings.Join(lines, "\n"))
}

func (m ExplorerModel) renderFindingDetailPane(p tuiPalette, width, height int, focused bool) string {
	if len(m.filtered) == 0 || m.selected >= len(m.filtered) {
		return ""
	}
	return m.detailPane(p, width, height, focused)
}

func (m ExplorerModel) renderAttackPathView(p tuiPalette, height int) string {
	return m.pathView(p, height)
}

func (m ExplorerModel) renderCoverageView(p tuiPalette, height int) string {
	innerW := max(20, m.width-4)
	innerH := max(2, height-2)
	rows := make([][]string, 0, len(m.snapshot.Coverage))
	for _, c := range m.snapshot.Coverage {
		st := "COMPLETE"
		if !c.Complete {
			st = "PARTIAL"
		}
		rows = append(rows, []string{
			c.Collector,
			st,
			fmt.Sprintf("%d/%d ok (%d gaps)", c.Successful, c.Attempted, c.Skipped+c.Inconclusive),
			c.Scope,
		})
	}
	sections := []report.TerminalSection{{
		Title: "Collector coverage",
		Table: &report.TerminalTable{
			Headers:   []string{"Collector", "Status", "Counts", "Scope"},
			Rows:      rows,
			StatusCol: 1,
		},
	}}
	raw := string(report.RenderText("Coverage", m.snapshot.Host.Scope, sections, m.reportOpts(innerW)))
	return m.scrollableBox(p, raw, m.width, height, innerH)
}

func (m ExplorerModel) renderDiagnosticsView(p tuiPalette, height int) string {
	innerW := max(20, m.width-4)
	innerH := max(2, height-2)
	if len(m.snapshot.Diagnostics) == 0 {
		return m.scrollableBox(p, p.fg(p.ok, true, "No collection diagnostics recorded."), m.width, height, innerH)
	}
	rows := make([][]string, 0, len(m.snapshot.Diagnostics))
	for _, d := range m.snapshot.Diagnostics {
		detail := d.Cause
		if d.Remediation != "" {
			if detail != "" {
				detail += " | "
			}
			detail += d.Remediation
		}
		rows = append(rows, []string{d.Code, d.Component, d.Target, detail})
	}
	sections := []report.TerminalSection{{
		Title: "Diagnostics",
		Table: &report.TerminalTable{
			Headers:   []string{"Code", "Component", "Target", "Detail"},
			Rows:      rows,
			StatusCol: -1,
		},
	}}
	raw := string(report.RenderText("Diagnostics", fmt.Sprintf("%d recorded diagnostics", len(m.snapshot.Diagnostics)), sections, m.reportOpts(innerW)))
	return m.scrollableBox(p, raw, m.width, height, innerH)
}

func (m ExplorerModel) renderControlsView(p tuiPalette, height int) string {
	if len(m.snapshot.ControlResults) == 0 {
		return m.scrollableBox(p, p.fg(p.muted, false, "No security baseline controls were evaluated in this snapshot."), m.width, height, max(3, height-2))
	}
	items, _, _ := m.listTab()
	title := fmt.Sprintf("Security Controls (%d of %d)", len(items), len(m.snapshot.ControlResults))
	heading := []string{p.fg(p.brand, true, title)}
	if a := m.snapshot.Assessment; a != nil {
		heading = append(heading, p.fg(p.muted, false, truncateCells(fmt.Sprintf("%s: %d pass, %d fail, %d unknown, %d n/a", report.Safe(a.Baseline), a.Passed, a.Failed, a.Unknown+a.Errors+a.NotAssessed, a.NotApplicable), max(16, m.width/2))))
	}
	return m.controlView(p, heading, height)
}

func (m ExplorerModel) renderVulnerabilitiesView(p tuiPalette, height int) string {
	innerW := max(24, m.width-4)
	innerH := max(3, height-2)
	var sections []report.TerminalSection
	dbSummary := "Offline vulnerability database status not recorded."
	if m.snapshot.VulnDB != nil {
		db := m.snapshot.VulnDB
		dbSummary = db.Reason
		badge := "PASS"
		if !db.Available || db.Stale || !db.DistroCovered {
			badge = "WARN"
		}
		sections = append(sections, report.TerminalSection{
			Title: "Offline Advisory Database",
			Items: []report.TerminalItem{
				{Status: badge, Title: "Status", Detail: db.Reason},
				{Status: "INFO", Title: "Packages inventoried", Detail: fmt.Sprintf("%d", len(m.snapshot.Packages))},
			},
		})
	}
	if len(m.snapshot.Vulnerabilities) > 0 {
		rows := make([][]string, 0, len(m.snapshot.Vulnerabilities))
		for _, v := range m.snapshot.Vulnerabilities {
			fixed := v.FixedVersion
			if fixed == "" {
				fixed = "unfixed"
			}
			rows = append(rows, []string{v.ID, strings.ToUpper(v.Severity), v.Package, v.InstalledVersion, fixed, v.AdvisorySource})
		}
		sections = append(sections, report.TerminalSection{
			Title: "Matched Package Vulnerabilities",
			Table: &report.TerminalTable{
				Headers:   []string{"CVE", "Severity", "Package", "Installed", "Fixed", "Source"},
				Rows:      rows,
				StatusCol: -1,
			},
		})
	} else {
		sections = append(sections, report.TerminalSection{
			Title: "Matched Package Vulnerabilities",
			Items: []report.TerminalItem{{Status: "INFO", Title: "No matched package advisories", Detail: dbSummary}},
		})
	}
	raw := string(report.RenderText("Package Vulnerabilities", fmt.Sprintf("%d matched · %d packages", len(m.snapshot.Vulnerabilities), len(m.snapshot.Packages)), sections, m.reportOpts(innerW)))
	return m.scrollableBox(p, raw, m.width, height, innerH)
}

func (m ExplorerModel) scrollableBox(p tuiPalette, raw string, width, height, innerH int) string {
	allLines := strings.Split(strings.TrimRight(raw, "\n"), "\n")
	maxScroll := max(0, len(allLines)-innerH)
	scroll := min(m.detailScroll, maxScroll)
	end := min(len(allLines), scroll+innerH)
	box := lipgloss.NewStyle().Border(p.bdr).Padding(0, 1).Width(width).Height(height)
	if p.hasColor {
		box = box.BorderForeground(p.brand)
	}
	return box.Render(strings.Join(allLines[scroll:end], "\n"))
}

func (m ExplorerModel) renderHelp(p tuiPalette, height int) string {
	lines := []string{
		p.fg(p.brand, true, "KEYBOARD SHORTCUTS"),
		"",
		"  ↑/↓ or j/k       Move selection or scroll detail pane",
		"  PgUp / PgDn      Scroll detail view faster (or Ctrl+u / Ctrl+d)",
		"  Enter            Open or close the selected finding or control",
		"  Esc              Back to list / clear active search or filters",
		"  Tab / Shift+Tab  Switch views (seven views)",
		"  1 .. 7           Jump directly to view tab",
		"  v w r x          Jump to evidence, decision, risk or fix in a detail",
		"  a / b            Open the attack path / go back",
		"  n / p            Select the next or previous step of a path",
		"  /                Search findings, or controls on the Controls and Unknowns tabs",
		"  f                Cycle severity filter (All, Critical, High+, Medium+, Low+)",
		"  s                Cycle sort order (Priority, Severity, Rule ID)",
		"  u                Cycle suppression filter (All, Active, Suppressed)",
		"  ?                Toggle this help overlay",
		"  q / Ctrl+C       Exit explorer",
		"",
		p.fg(p.muted, false, "LASA Explorer is read-only and offline. Remediation commands are never executed automatically."),
	}
	box := lipgloss.NewStyle().Border(p.bdr).Padding(1, 2).Width(m.width).Height(height)
	if p.hasColor {
		box = box.BorderForeground(p.accent)
	}
	return box.Render(strings.Join(lines, "\n"))
}

func (m ExplorerModel) renderFooter(p tuiPalette) string {
	if m.searchActive {
		return p.fg(p.brand, true, "Search: ") + report.Safe(m.searchQuery) + p.fg(p.muted, false, "  (Enter to apply · Esc to clear)")
	}
	help := "↑/↓ move · Enter detail · r risk · x fix · a path · / search · Tab/1-7 views · ? help · q quit"
	if m.width < 88 {
		help = "↑/↓ · Enter · r x a · / · Tab · ? help · q quit"
	}
	return lipgloss.NewStyle().MaxWidth(m.width).Render(p.fg(p.muted, false, help))
}

func (m ExplorerModel) compactSev(p tuiPalette, sev string) string {
	switch strings.ToLower(sev) {
	case "critical":
		if p.hasColor {
			return lipgloss.NewStyle().Bold(true).Foreground(p.critFg).Background(p.critBg).Render("CRIT")
		}
		return "CRIT"
	case "high":
		return p.fg(p.high, true, "HIGH")
	case "medium":
		return p.fg(p.med, true, "MED ")
	case "low":
		return p.fg(p.low, true, "LOW ")
	default:
		return p.fg(p.muted, false, "INFO")
	}
}

func (m ExplorerModel) reportOpts(width int) report.TerminalOptions {
	return report.TerminalOptions{
		Width:           width,
		Color:           m.opts.Color,
		TrueColor:       m.opts.TrueColor,
		ANSI256:         m.opts.ANSI256,
		LightBackground: m.opts.LightBackground,
		ASCII:           m.opts.ASCII,
	}
}

func severityRank(sev string) int {
	switch strings.ToLower(sev) {
	case "critical":
		return 5
	case "high":
		return 4
	case "medium":
		return 3
	case "low":
		return 2
	case "informational":
		return 1
	default:
		return 0
	}
}
