package report

import (
	"fmt"
	"strings"
	"time"

	"github.com/clipperhouse/displaywidth"
	"github.com/jasonachkar/lasa/internal/domain"
)

// TerminalOptions controls presentation without changing the report data.
type TerminalOptions struct {
	Width           int
	Color           bool
	TrueColor       bool
	LightBackground bool
	Compact         bool
	MinimumSeverity string
	Limit           int
}

// RenderTerminal renders a report with the capabilities of its destination.
func RenderTerminal(s domain.Snapshot, options TerminalOptions) []byte {
	return renderTerminal(s, options)
}

type terminalReport struct {
	strings.Builder
	width  int
	color  bool
	accent string
}

var severityColors = map[string]string{
	"critical":      "1;37;41",
	"high":          "1;31",
	"medium":        "1;33",
	"low":           "1;36",
	"informational": "1",
}

var severityOrder = []string{"critical", "high", "medium", "low", "informational"}

func newTerminal(options TerminalOptions) *terminalReport {
	width := options.Width
	if width <= 0 {
		width = 100
	}
	accent := "1;36"
	if options.TrueColor {
		accent = "1;38;2;110;222;202"
		if options.LightBackground {
			accent = "1;38;2;0;105;95"
		}
	}
	return &terminalReport{width: min(180, max(20, width)), color: options.Color, accent: accent}
}

func renderTerminal(s domain.Snapshot, options TerminalOptions) []byte {
	t := newTerminal(options)
	v := newView(s)
	ids := ShortIDs(s.Findings)
	t.header(s)
	findings := t.findings(s, options)
	if options.Compact {
		t.compactFindings(v, findings, ids)
		t.compactDiagnostics(s)
		t.section("Next steps")
		t.wrapped("  ", "  ", "Use --verbose to read evidence and full diagnostics.")
		t.wrapped("  ", "  ", "Save with --format json --output scan.json to inspect findings with lasa explain.")
		return []byte(t.String())
	}
	common := commonWarnings(findings)
	observations := make(map[string]domain.Observation, len(s.Observations))
	for _, item := range s.Observations {
		observations[item.ID] = item
	}
	for _, finding := range findings {
		t.details(v, finding, ids[finding.ID], common)
		if len(finding.Evidence) > 0 {
			t.styled("1", "  ", "  ", "RECORDED EVIDENCE")
		}
		for _, id := range finding.Evidence {
			if observation, ok := observations[id]; ok {
				t.wrapped("    ", "      ", fmt.Sprintf("%s = %s · %s · %s", observation.Key, observation.Value, observation.State, observation.Source))
			}
		}
	}
	t.collectorCoverage("Collector coverage", s.Coverage)
	t.gaps(s)
	s.Findings = findings
	t.notes(s)
	return []byte(t.String())
}

func (t *terminalReport) header(s domain.Snapshot) {
	t.styled(t.accent, "", "", "LASA "+scannerVersion(s)+" · Scan report")
	line := fmt.Sprintf("%s profile · Scan %s", s.Profile, short(s.ScanID))
	if elapsed := scanDuration(s); elapsed != "" {
		line += " · " + elapsed
	}
	if !s.Started.IsZero() {
		line += " · " + s.Started.UTC().Format("02 Jan 2006 15:04 UTC")
	}
	t.wrapped("", "", line)
	t.field("Scope", scanScope(s))
	t.field("Visibility", s.Host.Scope)
	t.field("Coverage", coverageStatus(s))
}

func scanScope(s domain.Snapshot) string {
	return strings.Join([]string{
		quantity(len(s.Processes), "process", "processes"),
		quantity(len(s.Sockets), "socket", "sockets"),
		quantity(len(s.Files), "file", "files"),
	}, " · ")
}

func quantity(count int, singular, plural string) string {
	if count == 1 {
		return "1 " + singular
	}
	return fmt.Sprintf("%d %s", count, plural)
}

func scannerVersion(s domain.Snapshot) string {
	if s.ScannerVersion != "" {
		return s.ScannerVersion
	}
	return domain.Version
}

func scanDuration(s domain.Snapshot) string {
	if s.Started.IsZero() || !s.Completed.After(s.Started) {
		return ""
	}
	elapsed := s.Completed.Sub(s.Started)
	if elapsed < time.Millisecond {
		return "<1 ms"
	}
	return elapsed.Round(time.Millisecond).String()
}

func coverageStatus(s domain.Snapshot) string {
	if s.Complete {
		return "Complete"
	}
	attempted := 0
	for _, coverage := range s.Coverage {
		if coverage.Successful > 0 || coverage.Complete {
			return "Partial"
		}
		attempted += coverage.Attempted
	}
	if attempted > 0 {
		return "Failed"
	}
	return "Partial"
}

func title(f domain.Finding) string {
	if f.Suppressed {
		return f.Title + " [suppressed]"
	}
	return f.Title
}

func (t *terminalReport) details(v view, f domain.Finding, id string, common map[string]bool) {
	t.WriteByte('\n')
	t.wrapped(t.severity(f.Severity, 0)+"  ", "  ", f.Title)
	t.field("ID", id+" (rule "+f.RuleID+" v"+f.RuleVersion+")")
	if id != f.ID {
		t.field("Fingerprint", f.ID)
	}
	t.field("Affected", v.subject(f))
	why := v.why(f)
	t.field("Why", why)
	if f.Description != why && f.Description != f.Path.ConditionalStep {
		t.field("Description", f.Description)
	}
	if f.Suppressed {
		status := "suppressed"
		if f.SuppressionReason != "" {
			status += ": " + f.SuppressionReason
		}
		t.field("Status", status)
	}
	t.field("Risk", f.Path.ConditionalStep)
	if f.Path.PotentialImpact != "" && f.Path.PotentialImpact != f.Description && f.Path.PotentialImpact != f.Path.ConditionalStep {
		t.field("Impact", f.Path.PotentialImpact)
	}
	t.field("Requires", strings.Join(f.Prerequisites, " "))
	t.field("Fix", f.Remediation)
	if cmd := v.suggestion(f); cmd != "" {
		// Commands are never wrapped so they stay copyable; suggestion only
		// offers paths that need no display escaping.
		t.field("Suggested", "Review this command before running it.")
		t.WriteString("  " + cmd + "\n")
	}
	t.field("Assessment", fmt.Sprintf("priority %d/100 · confidence %s · exposure %s", f.Priority, f.Confidence, v.exposure(f)))
	for _, factor := range f.Factors {
		t.field("Score", fmt.Sprintf("%+d %s · %s", factor.Contribution, factor.Name, factor.Reason))
	}
	for _, w := range f.Warnings {
		if !common[w] {
			t.field("Caveat", w)
		}
	}
}

func (t *terminalReport) gaps(s domain.Snapshot) {
	groups := groupDiagnostics(s.Diagnostics)
	var gaps, expected []diagnosticGroup
	for _, g := range groups {
		if g.Expected {
			expected = append(expected, g)
		} else {
			gaps = append(gaps, g)
		}
	}
	if len(gaps) > 0 {
		t.section("Collection gaps")
		t.dim("  ", "  ", "Some checks could not be completed.")
		for _, g := range gaps {
			t.group(g, true)
		}
	}
	if len(expected) > 0 {
		t.section("Not inspected by design")
		for _, g := range expected {
			t.group(g, false)
		}
	}
	if len(s.Diagnostics) > 0 {
		t.section("Diagnostic details")
		for _, d := range s.Diagnostics {
			heading := d.Code + " · " + d.Component
			if d.Operation != "" {
				heading += " · " + d.Operation
			}
			t.styled("1", "  ", "  ", heading)
			t.field("Target", d.Target)
			t.field("Cause", d.Cause)
			t.field("Requirement", d.Requirement)
			t.field("Impact", d.Impact)
			t.field("Action", d.Remediation)
		}
	}
}

func (t *terminalReport) group(g diagnosticGroup, action bool) {
	examples := make([]string, len(g.Examples))
	for i, e := range g.Examples {
		examples[i] = Safe(e)
	}
	more := ""
	if g.Count > len(g.Examples) {
		more = ", …"
	}
	t.wrapped(fmt.Sprintf("  %-11s ", Safe(g.Component)), strings.Repeat(" ", 14), fmt.Sprintf("%d %s (e.g. %s%s)", g.Count, g.Summary, strings.Join(examples, ", "), more))
	if action && g.Action != "" {
		t.wrapped(strings.Repeat(" ", 14)+"→ ", strings.Repeat(" ", 16), g.Action)
	}
}

func (t *terminalReport) notes(s domain.Snapshot) {
	common := commonWarnings(s.Findings)
	if len(common) == 0 {
		return
	}
	t.section("Notes")
	for _, f := range s.Findings {
		for _, w := range f.Warnings {
			if common[w] {
				t.wrapped("  • ", "    ", w)
				delete(common, w)
			}
		}
	}
}

// RenderExplanation renders one finding with its recorded evidence and the
// coverage of the collectors that supplied it.
func RenderExplanation(s domain.Snapshot, f domain.Finding, observations []domain.Observation, evaluations []domain.Evaluation, options TerminalOptions) []byte {
	t := newTerminal(options)
	v := newView(s)
	t.header(s)
	t.details(v, f, f.ID, nil)
	t.section("Recorded evidence")
	for _, o := range observations {
		t.wrapped("  ", "    ", fmt.Sprintf("%s = %s (%s, %s collector)", o.Key, o.Value, o.State, o.Collector))
		t.dim("    ", "    ", "source "+o.Source+" · id "+o.ID)
	}
	if len(evaluations) > 0 {
		t.section("Rule evaluation")
		for _, e := range evaluations {
			t.wrapped("  ", "    ", fmt.Sprintf("%s: %s", e.State, e.Reason))
		}
	}
	collectors := map[string]bool{}
	for _, o := range observations {
		collectors[o.Collector] = true
	}
	var relevant []domain.Coverage
	for _, c := range s.Coverage {
		if collectors[c.Collector] {
			relevant = append(relevant, c)
		}
	}
	t.collectorCoverage("Coverage of these collectors", relevant)
	return []byte(t.String())
}

func (t *terminalReport) collectorCoverage(title string, coverage []domain.Coverage) {
	if len(coverage) == 0 {
		return
	}
	t.section(title)
	for _, c := range coverage {
		status := "complete"
		if !c.Complete {
			status = "partial"
		}
		t.wrapped("  ", "    ", fmt.Sprintf("%s: %s · %d attempted, %d successful, %d skipped, %d not applicable, %d inconclusive", c.Collector, status, c.Attempted, c.Successful, c.Skipped, c.Unsupported, c.Inconclusive))
	}
}

func (t *terminalReport) severity(sev string, width int) string {
	text := strings.ToUpper(Safe(sev))
	if width > 0 {
		text = fmt.Sprintf("%-*s", width, text)
	}
	return t.style(severityColors[sev], text)
}

func (t *terminalReport) style(code, text string) string {
	if t.color && code != "" {
		return "\x1b[" + code + "m" + text + "\x1b[0m"
	}
	return text
}

func (t *terminalReport) section(title string) {
	fmt.Fprintln(&t.Builder, "\n"+t.style("1", strings.ToUpper(title)))
}

func (t *terminalReport) field(label, value string) {
	if value == "" {
		return
	}
	if t.width < 50 {
		fmt.Fprintln(&t.Builder, "  "+t.style("1", label))
		t.wrapped("    ", "    ", value)
		return
	}
	t.wrapped("  "+t.style("1", fmt.Sprintf("%-11s", label))+" ", "              ", value)
}

// dim wraps value and renders each line in the secondary style.
func (t *terminalReport) dim(prefix, indent, value string) { t.wrapped(prefix, indent, value) }

// styled wraps value and applies a formatter-owned style to each line.
func (t *terminalReport) styled(code, prefix, indent, value string) {
	var inner terminalReport
	inner.width, inner.color = t.width, false
	inner.wrapped(prefix, indent, value)
	for _, line := range strings.SplitAfter(strings.TrimSuffix(inner.String(), "\n"), "\n") {
		line = strings.TrimSuffix(line, "\n")
		lead := len(line) - len(strings.TrimLeft(line, " "))
		t.WriteString(line[:lead] + t.style(code, line[lead:]) + "\n")
	}
}

// visible measures printed width, ignoring formatter-owned color escapes.
func visible(s string) int {
	return (displaywidth.Options{ControlSequences: true}).String(s)
}

// wrapped prefers word boundaries and keeps long values visible by splitting
// them at rune boundaries. The continuation indent is the visible prefix width.
func (t *terminalReport) wrapped(prefix, indent, value string) {
	value = Safe(value)
	width := max(2, t.width-max(visible(prefix), visible(indent)))
	for {
		end, next := len(value), len(value)
		space, column, offset := -1, 0, 0
		graphemes := displaywidth.StringGraphemes(value)
		for graphemes.Next() {
			cluster := graphemes.Value()
			if column+graphemes.Width() > width {
				end, next = offset, offset
				if cluster == " " {
					next++
				} else if space > 0 {
					end, next = space, space+1
				}
				break
			}
			if cluster == " " {
				space = offset
			}
			offset += len(cluster)
			column += graphemes.Width()
		}
		t.WriteString(prefix)
		t.WriteString(value[:end])
		t.WriteByte('\n')
		if next == len(value) {
			return
		}
		value, prefix = value[next:], indent
	}
}
