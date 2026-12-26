package tui

import (
	"context"
	"fmt"
	"io"
	"strings"

	tea "charm.land/bubbletea/v2"
	"github.com/charmbracelet/colorprofile"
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
}

var networkClasses = []netsec.AssetClass{"", netsec.AssetLinuxServer, netsec.AssetWindowsServer, netsec.AssetMacOSWorkstation, netsec.AssetRouter, netsec.AssetFirewall, netsec.AssetNetworkSwitch, netsec.AssetWirelessAP, netsec.AssetPrinter, netsec.AssetNAS, netsec.AssetHypervisor}
var networkEnrollments = []netsec.EnrollmentStatus{"", netsec.EnrollmentEnrolled, netsec.EnrollmentUnverified, netsec.EnrollmentImported, netsec.EnrollmentRevoked}

// NewNetworkModel builds an interactive network view over an already collected environment.
func NewNetworkModel(env netsec.Environment, opts Options) NetworkModel {
	return NetworkModel{env: netsec.ExportEnvironment(env, netsec.ExportOptions{Interactive: true}), opts: opts, width: 80, height: 24}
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

func (m NetworkModel) View() tea.View {
	env := m.filtered()
	sum := netsec.SummarizePosture(env, netsec.PostureFilter{})
	var b strings.Builder
	fmt.Fprintf(&b, "Network posture  assets=%d  findings=%d  class=%s  severity=%s  enrollment=%s  stale=%t\n",
		len(env.Assets), len(env.SegmentationFindings), emptyDash(string(m.filter.Class)), emptyDash(m.filter.Severity), emptyDash(string(m.filter.Enrollment)), m.filter.OnlyStale)
	fmt.Fprintf(&b, "Host controls pass=%d fail=%d unknown=%d   Device pass=%d fail=%d unknown=%d\n",
		sum.HostControlsPassed, sum.HostControlsFailed, sum.HostControlsUnknown, sum.DeviceControlsPassed, sum.DeviceControlsFailed, sum.DeviceControlsUnknown)
	b.WriteString("c class  s severity  e enrollment  f stale  j/k move  q quit\n")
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
		if m.width > 0 && len(line) > m.width {
			line = line[:m.width]
		}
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
