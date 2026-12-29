package tui

import (
	"context"
	"fmt"
	"io"
	"strings"

	tea "charm.land/bubbletea/v2"
	"github.com/charmbracelet/colorprofile"
	"github.com/jasonachkar/lasa/internal/explain"
	"github.com/jasonachkar/lasa/internal/netsec"
	"github.com/jasonachkar/lasa/internal/report"
)

// NetworkModel is an offline interactive network posture explorer.
type NetworkModel struct {
	env      netsec.Environment
	filter   netsec.PostureFilter
	opts     Options
	width    int
	height   int
	cursor   int
	classIdx int
	sevIdx   int
	enroll   int
	fresh    bool

	// Drill-down: 0 assets, 1 results of one asset or all cross-asset
	// results, 2 one explanation.
	explain *explain.Network
	level   int
	rows    []networkRow
	row     int
	scroll  int
	subject string
}

type networkRow struct {
	cross bool
	index int
}

var networkClasses = []netsec.AssetClass{"", netsec.AssetLinuxServer, netsec.AssetWindowsServer, netsec.AssetMacOSWorkstation, netsec.AssetRouter, netsec.AssetFirewall, netsec.AssetNetworkSwitch, netsec.AssetWirelessAP, netsec.AssetPrinter, netsec.AssetNAS, netsec.AssetHypervisor}
var networkEnrollments = []netsec.EnrollmentStatus{"", netsec.EnrollmentEnrolled, netsec.EnrollmentUnverified, netsec.EnrollmentImported, netsec.EnrollmentRevoked}

// NewNetworkModel builds an interactive network view over an already collected environment.
func NewNetworkModel(env netsec.Environment, opts Options) NetworkModel {
	opt := netsec.ExportOptions{Interactive: true}
	return NetworkModel{env: netsec.ExportEnvironment(env, opt), explain: explain.NewNetwork(env, opt), opts: opts, width: 80, height: 24}
}

func (m NetworkModel) Init() tea.Cmd { return nil }

func (m NetworkModel) filtered() netsec.Environment {
	return netsec.FilterEnvironment(m.env, m.filter)
}

func (m NetworkModel) Update(msg tea.Msg) (tea.Model, tea.Cmd) {
	switch msg := msg.(type) {
	case tea.WindowSizeMsg:
		m.width = max(20, msg.Width)
		m.height = max(8, msg.Height)
	case tea.KeyPressMsg:
		if key := msg.String(); key == "enter" || key == "esc" || key == "g" || m.level > 0 && key != "q" && key != "ctrl+c" {
			m.drill(key)
			return m, nil
		}
		switch msg.String() {
		case "q", "ctrl+c":
			return m, tea.Quit
		case "j", "down":
			m.cursor++
		case "k", "up":
			if m.cursor > 0 {
				m.cursor--
			}
		case "c":
			m.classIdx = (m.classIdx + 1) % len(networkClasses)
			m.filter.Class = networkClasses[m.classIdx]
		case "s":
			m.sevIdx = (m.sevIdx + 1) % len(severityFilters)
			m.filter.Severity = severityFilters[m.sevIdx]
		case "e":
			m.enroll = (m.enroll + 1) % len(networkEnrollments)
			m.filter.Enrollment = networkEnrollments[m.enroll]
		case "f":
			m.fresh = !m.fresh
			m.filter.OnlyStale = m.fresh
		}
	}
	assets := m.filtered().Assets
	if m.cursor >= len(assets) {
		m.cursor = max(0, len(assets)-1)
	}
	return m, nil
}

// drill moves between the asset list, a result list and one explanation. The
// asset cursor and filters are untouched, so backing out restores them.
func (m *NetworkModel) drill(key string) {
	switch key {
	case "g":
		m.subject, m.level, m.row, m.rows = "all assets", 1, 0, nil
		for _, i := range m.explain.CrossResults() {
			m.rows = append(m.rows, networkRow{true, i})
		}
	case "enter":
		switch {
		case m.level == 0:
			assets := m.filtered().Assets
			if m.cursor >= len(assets) {
				return
			}
			m.subject, m.level, m.row, m.rows = assets[m.cursor].ID, 1, 0, nil
			device, cross := m.explain.ResultsFor(m.subject)
			for _, i := range device {
				m.rows = append(m.rows, networkRow{false, i})
			}
			for _, i := range cross {
				m.rows = append(m.rows, networkRow{true, i})
			}
		case m.level == 1 && len(m.rows) > 0:
			m.level, m.scroll = 2, 0
		}
	case "esc", "b":
		m.level = max(0, m.level-1)
	case "j", "down":
		if m.level == 1 {
			m.row = min(m.row+1, max(0, len(m.rows)-1))
		} else if m.level == 2 {
			m.scroll = min(m.scroll+1, max(0, len(m.detailLines())-1))
		}
	case "k", "up":
		if m.level == 1 {
			m.row = max(0, m.row-1)
		} else if m.level == 2 {
			m.scroll = max(0, m.scroll-1)
		}
	case "pgdown", "ctrl+d":
		if m.level == 2 {
			m.scroll = min(m.scroll+8, max(0, len(m.detailLines())-1))
		}
	case "pgup", "ctrl+u":
		m.scroll = max(0, m.scroll-8)
	}
}

func (m NetworkModel) detail(r networkRow) (explain.Detail, bool) {
	if r.cross {
		return m.explain.Cross(r.index)
	}
	return m.explain.Device(r.index)
}

func (m NetworkModel) detailLines() []string {
	if m.row >= len(m.rows) {
		return nil
	}
	d, ok := m.detail(m.rows[m.row])
	if !ok {
		return nil
	}
	width := max(20, m.width)
	return wrapAll(string(report.RenderDetail(d, report.TerminalOptions{Width: width, ASCII: m.opts.ASCII, Plain: width < 60, Color: m.opts.Color, TrueColor: m.opts.TrueColor, ANSI256: m.opts.ANSI256, LightBackground: m.opts.LightBackground})), width)
}

func (m NetworkModel) drillView() string {
	height := max(1, m.height-3)
	if m.level == 2 {
		return window(m.detailLines(), m.scroll, height) + "\nj/k scroll  esc back  q quit"
	}
	var b strings.Builder
	b.WriteString(truncateCells(fmt.Sprintf("Results for %s (%d)", report.Safe(m.subject), len(m.rows)), m.width) + "\n")
	start := max(0, m.row-height+1)
	for i := start; i < len(m.rows) && i < start+height; i++ {
		d, ok := m.detail(m.rows[i])
		if !ok {
			continue
		}
		mark := "  "
		if i == m.row {
			mark = "> "
		}
		b.WriteString(truncateCells(fmt.Sprintf("%s%-7s %s %s", mark, report.Safe(d.Status), report.Safe(d.RuleID), report.Safe(d.Title)), m.width) + "\n")
	}
	if len(m.rows) == 0 {
		b.WriteString("No control results name this asset. Press g for cross-asset results.\n")
	}
	b.WriteString("enter open  j/k move  esc back  q quit")
	return b.String()
}

func (m NetworkModel) View() tea.View {
	if m.level > 0 {
		v := tea.NewView(m.drillView())
		v.AltScreen = true
		return v
	}
	env := m.filtered()
	sum := netsec.SummarizePosture(env, netsec.PostureFilter{})
	var b strings.Builder
	fmt.Fprintf(&b, "Network posture  assets=%d  findings=%d  class=%s  severity=%s  enrollment=%s  stale=%t\n",
		len(env.Assets), len(env.SegmentationFindings), emptyDash(string(m.filter.Class)), emptyDash(m.filter.Severity), emptyDash(string(m.filter.Enrollment)), m.filter.OnlyStale)
	fmt.Fprintf(&b, "Host controls pass=%d fail=%d unknown=%d   Device pass=%d fail=%d unknown=%d\n",
		sum.HostControlsPassed, sum.HostControlsFailed, sum.HostControlsUnknown, sum.DeviceControlsPassed, sum.DeviceControlsFailed, sum.DeviceControlsUnknown)
	b.WriteString(truncateCells("enter results  g cross-asset  c class  s severity  e enrollment  f stale  j/k move  q quit", m.width) + "\n")
	limit := max(1, m.height-5)
	start := 0
	if m.cursor >= limit {
		start = m.cursor - limit + 1
	}
	for i := start; i < len(env.Assets) && i < start+limit; i++ {
		a := env.Assets[i]
		mark := " "
		if i == m.cursor {
			mark = ">"
		}
		line := fmt.Sprintf("%s %-24s %-18s %-16s %-10s stale=%t", mark, report.Safe(a.ID), a.Class, a.ClassificationState, a.Enrollment, a.Stale)
		line = truncateCells(line, m.width)
		b.WriteString(line)
		b.WriteByte('\n')
	}
	if len(env.Assets) == 0 {
		b.WriteString("No assets match the current filters.\n")
	}
	v := tea.NewView(b.String())
	v.AltScreen = true
	return v
}

func emptyDash(v string) string {
	if v == "" {
		return "-"
	}
	return v
}

// RunNetwork starts the interactive network explorer.
func RunNetwork(ctx context.Context, env netsec.Environment, opts Options, in io.Reader, out io.Writer) error {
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
	p := tea.NewProgram(NewNetworkModel(env, opts), tea.WithContext(ctx), tea.WithInput(in), tea.WithOutput(out), tea.WithColorProfile(profile))
	_, err := p.Run()
	return err
}
