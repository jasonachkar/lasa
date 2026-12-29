package report

import (
	"fmt"
	"strings"
	"time"

	"github.com/clipperhouse/displaywidth"
	"github.com/jasonachkar/lasa/internal/domain"
	"github.com/jasonachkar/lasa/internal/explain"
)

// TerminalOptions controls presentation without changing the report data.
type TerminalOptions struct {
	Width           int
	Color           bool
	TrueColor       bool
	ANSI256         bool
	LightBackground bool
	ASCII           bool
	Plain           bool
	Compact         bool
	MinimumSeverity string
	Limit           int
}

var severityOrder = []string{"critical", "high", "medium", "low", "informational"}

// RenderTerminal renders a scan report as a responsive static dashboard
// (default/compact) or full evidence-backed breakdown (--verbose).
func RenderTerminal(s domain.Snapshot, options TerminalOptions) []byte {
	return renderTerminal(s, options)
}

func renderTerminal(s domain.Snapshot, options TerminalOptions) []byte {
	t := newTheme(options)
	v := newView(s)
	ids := ShortIDs(s.Findings)

	var blocks []string
	blocks = append(blocks, t.renderScanBanner(s))

	totals := summarizeFindings(s.Findings)
	blocks = append(blocks, t.renderOverviewPanels(s, totals))
	blocks = append(blocks, t.renderAssessmentPanels(s)...)

	matching, shown := selectFindings(s.Findings, options)
	if options.Compact {
		blocks = append(blocks, t.renderFindingsDashboard(s, v, matching, shown, ids, options))
		if pathPanel := t.renderRiskPathSummary(s, v, matching[:shown], ids); pathPanel != "" {
			blocks = append(blocks, pathPanel)
		}
		if covPanel := t.renderCoverageSection("Collector coverage", s.Coverage, true); covPanel != "" {
			blocks = append(blocks, covPanel)
		}
		if gapPanel := t.renderCompactGaps(s); gapPanel != "" {
			blocks = append(blocks, gapPanel)
		}
		if recPanel := t.renderTopRecommendations(v, matching[:shown]); recPanel != "" {
			blocks = append(blocks, recPanel)
		}
		blocks = append(blocks, t.renderNextSteps(s, matching[:shown], ids))
		return []byte(strings.Join(nonEmpty(blocks), "\n\n") + "\n")
	}

	// Verbose mode: full evidence-backed breakdown for every selected finding.
	blocks = append(blocks, t.renderFindingsFilterSummary(s, matching, shown, options))
	observations := make(map[string]domain.Observation, len(s.Observations))
	for _, item := range s.Observations {
		observations[item.ID] = item
	}
	common := commonWarnings(matching[:shown])
	service := explain.New(s)
	for idx, finding := range matching[:shown] {
		var fObs []domain.Observation
		for _, id := range finding.Evidence {
			if o, ok := observations[id]; ok {
				fObs = append(fObs, o)
			}
		}
		blocks = append(blocks, t.renderVerboseFinding(service, s, v, finding, ids[finding.ID], idx+1, shown, fObs, common))
	}
	if covPanel := t.renderCoverageSection("Collector coverage", s.Coverage, false); covPanel != "" {
		blocks = append(blocks, covPanel)
	}
	if gapPanel := t.renderVerboseGaps(s); gapPanel != "" {
		blocks = append(blocks, gapPanel)
	}
	if notePanel := t.renderCommonNotes(matching[:shown]); notePanel != "" {
		blocks = append(blocks, notePanel)
	}
	return []byte(strings.Join(nonEmpty(blocks), "\n\n") + "\n")
}

// RenderExplanation renders one finding with all 11 operator questions answered
// from saved evidence, plus its conditional attack-path diagram and collector coverage.
func RenderExplanation(s domain.Snapshot, f domain.Finding, observations []domain.Observation, evaluations []domain.Evaluation, options TerminalOptions) []byte {
	return RenderFindingExplanation(explain.New(s), s, f, observations, evaluations, options)
}

// RenderFindingExplanation is RenderExplanation for a caller that keeps one
// explanation service for many findings.
func RenderFindingExplanation(service *explain.Service, s domain.Snapshot, f domain.Finding, observations []domain.Observation, _ []domain.Evaluation, options TerminalOptions) []byte {
	s = domain.SanitizeSnapshot(s)
	detail := domain.SanitizeSnapshot(domain.Snapshot{ScanID: s.ScanID, Findings: []domain.Finding{f}, Observations: observations})
	f, observations = detail.Findings[0], detail.Observations
	t := newTheme(options)
	v := newView(s)

	var blocks []string

	// 1. Branded Finding Header Banner
	meta := []kvPair{
		{Label: "Rule", Value: fmt.Sprintf("%s v%s", Safe(f.RuleID), Safe(f.RuleVersion))},
		{Label: "Priority", Value: fmt.Sprintf("%d/100 (score %s)", f.Priority, Safe(nonEmptyStr(f.ScoreVersion, "v1")))},
		{Label: "Confidence", Value: Safe(f.Confidence)},
		{Label: "Exposure", Value: Safe(v.exposure(f))},
		{Label: "Fingerprint", Value: Safe(f.ID)},
		{Label: "Scan", Value: fmt.Sprintf("%s (%s profile · %s)", short(s.ScanID), Safe(s.Profile), coverageStatus(s))},
	}
	if f.Suppressed {
		status := "Suppressed"
		if f.SuppressionReason != "" {
			status += " — " + f.SuppressionReason
		}
		meta = append(meta, kvPair{Label: "Status", Value: status})
	}
	blocks = append(blocks, t.renderBanner("Finding Explanation · "+Safe(f.Title), scannerVersion(s), strings.ToUpper(Safe(f.Severity)), meta))

	d := service.Finding(f)
	// A baseline finding's subject is the host; the finding keeps its identity
	// and the detail carries every affected resource.
	extra := []kvPair{{Label: "Affected", Value: v.subject(f)}}
	if why := v.why(f); why != "" {
		extra = append(extra, kvPair{Label: "Observed", Value: why})
	}
	blocks = append(blocks, t.detailFound(d, extra, t.width))
	blocks = append(blocks, t.renderEvidenceSection(observations))
	blocks = append(blocks, t.detailDecision(d, t.width))
	blocks = append(blocks, t.detailRisk(d, t.width))
	// A finding with a recorded graph path keeps that drawing.
	if d.Strategy.Source == "finding_record" {
		blocks = append(blocks, t.renderAttackPath(s, v, f, t.width))
	} else {
		blocks = append(blocks, t.detailGraph(d, -1, t.width))
	}
	blocks = append(blocks, t.renderPriorityBreakdown(f, t.width))
	blocks = append(blocks, t.detailFix(d, v.suggestion(f), t.width))

	// 8. Relevant Collector Coverage
	collectors := map[string]bool{}
	for _, o := range observations {
		collectors[o.Collector] = true
	}
	for _, name := range f.Coverage {
		collectors[name] = true
	}
	var relevant []domain.Coverage
	for _, c := range s.Coverage {
		if collectors[c.Collector] {
			relevant = append(relevant, c)
		}
	}
	if len(relevant) == 0 {
		relevant = s.Coverage
	}
	if covPanel := t.renderCoverageSection("Relevant collector coverage", relevant, false); covPanel != "" {
		blocks = append(blocks, covPanel)
	}

	return []byte(strings.Join(nonEmpty(blocks), "\n\n") + "\n")
}

func (t uiTheme) renderScanBanner(s domain.Snapshot) string {
	hostDesc := strings.TrimSpace(Safe(s.Host.Distribution))
	osArch := strings.TrimSpace(Safe(s.Host.OS) + "/" + Safe(s.Host.Architecture))
	if osArch == "/" {
		osArch = "linux"
	}
	if hostDesc != "" {
		hostDesc = hostDesc + " (" + osArch + ")"
	} else {
		hostDesc = osArch
	}
	if s.Host.Kernel != "" {
		hostDesc += " · kernel " + Safe(s.Host.Kernel)
	}

	timing := Safe(s.Profile) + " profile"
	if elapsed := scanDuration(s); elapsed != "" {
		timing += " · " + elapsed
	}
	if !s.Started.IsZero() {
		timing += " · " + s.Started.UTC().Format("02 Jan 2006 15:04 UTC")
	}

	meta := []kvPair{
		{Label: "Host", Value: hostDesc},
		{Label: "Profile", Value: timing},
		{Label: "Scan ID", Value: short(s.ScanID)},
		{Label: "Scope", Value: scanScope(s)},
		{Label: "Visibility", Value: nonEmptyStr(s.Host.Scope, "Visible Linux namespaces")},
	}
	return t.renderBanner("Security Surface Report", scannerVersion(s), coverageStatus(s), meta)
}

func (t uiTheme) renderEvidenceSection(observations []domain.Observation) string {
	if len(observations) == 0 {
		return t.renderCallout("Supporting Evidence", t.warnFg, []string{
			t.styled(t.muted, false, "No recorded observations were attached to this finding (evidence unavailable)."),
		})
	}
	cols := []tableColumn{
		{Header: "State", MinWidth: 8, MaxWidth: 14, Priority: 0},
		{Header: "Kind", MinWidth: 8, MaxWidth: 9, Priority: 2},
		{Header: "Key", MinWidth: 14, MaxWidth: 28, Weight: 2, Priority: 0, Wrap: true},
		{Header: "Value", MinWidth: 12, MaxWidth: 36, Weight: 3, Priority: 1, Wrap: true},
		{Header: "Source", MinWidth: 12, MaxWidth: 34, Weight: 2, Priority: 3, Wrap: true},
	}
	rows := make([]tableRow, 0, len(observations))
	for _, o := range observations {
		kind := "observed"
		if o.Derived {
			kind = "deduced"
		}
		stateStyled := t.styled(t.passFg, true, Safe(string(o.State)))
		if o.State == domain.Unknown {
			stateStyled = t.styled(t.warnFg, true, Safe(string(o.State)))
		} else if o.State == domain.NotObserved {
			stateStyled = t.styled(t.muted, false, Safe(string(o.State)))
		}
		src := Safe(o.Source)
		if o.Collector != "" {
			src = Safe(o.Collector) + ": " + src
		}
		rows = append(rows, tableRow{
			Plain:  []string{Safe(string(o.State)), kind, Safe(o.Key), Safe(o.Value), src},
			Styled: []string{stateStyled, "", "", "", ""},
		})
	}
	header := t.sectionHeader("Supporting evidence", quantity(len(observations), "observation", "observations"))
	return header + "\n" + t.renderTable(cols, rows, t.width)
}

func (t uiTheme) renderPriorityBreakdown(f domain.Finding, width int) string {
	innerW := max(24, width-4)
	if t.plain {
		innerW = width
	}
	var lines []string
	scoreVer := nonEmptyStr(f.ScoreVersion, "v1")
	lines = append(lines, t.styled(t.text, true, fmt.Sprintf("Priority %d / 100", f.Priority))+
		t.styled(t.muted, false, fmt.Sprintf("  %s  scoring %s  %s  prioritization index (not exploit probability)", t.glyphs.Dot, Safe(scoreVer), t.glyphs.Dot)))
	if len(f.Factors) > 0 {
		bars := make([]barRow, 0, len(f.Factors))
		for _, factor := range f.Factors {
			val := factor.Contribution
			if val < 0 {
				val = -val
			}
			col := t.brand
			if factor.Contribution >= 30 {
				col = t.highFg
			} else if factor.Contribution >= 15 {
				col = t.warnFg
			}
			bars = append(bars, barRow{
				Label:   Safe(factor.Name),
				Value:   val,
				Max:     100,
				Display: fmt.Sprintf("%+d", factor.Contribution),
				Color:   col,
			})
		}
		lines = append(lines, "")
		lines = append(lines, t.renderBarChart(bars, innerW))
		lines = append(lines, "")
		for _, factor := range f.Factors {
			if factor.Reason != "" {
				for _, wl := range wrapLines(fmt.Sprintf("%s (%+d): %s", Safe(factor.Name), factor.Contribution, Safe(factor.Reason)), innerW-2) {
					lines = append(lines, "  "+t.styled(t.muted, false, wl))
				}
			}
		}
	} else {
		lines = append(lines, t.styled(t.muted, false, "No individual scoring factors recorded."))
	}
	return t.renderPanel("Priority Calculation", "Transparent factor breakdown", strings.Join(lines, "\n"), width, t.border)
}

func (t uiTheme) renderVerboseFinding(service *explain.Service, s domain.Snapshot, v view, f domain.Finding, shortID string, index, total int, obs []domain.Observation, common map[string]bool) string {
	innerW := max(24, t.width-4)
	if t.plain {
		innerW = t.width
	}
	subtitle := fmt.Sprintf("#%d/%d · ID %s · %s v%s · Priority %d/100 · %s confidence · %s exposure",
		index, total, shortID, Safe(f.RuleID), Safe(f.RuleVersion), f.Priority, Safe(f.Confidence), Safe(v.exposure(f)))

	var pairs []kvPair
	pairs = append(pairs, kvPair{Label: "Severity", Value: t.severityBadge(f.Severity, false), Raw: true})
	pairs = append(pairs, kvPair{Label: "Affected", Value: v.subject(f)})
	if shortID != f.ID {
		pairs = append(pairs, kvPair{Label: "Fingerprint", Value: f.ID})
	}
	if f.Suppressed {
		st := "suppressed"
		if f.SuppressionReason != "" {
			st += ": " + f.SuppressionReason
		}
		pairs = append(pairs, kvPair{Label: "Status", Value: st})
	}
	if why := v.why(f); why != "" {
		pairs = append(pairs, kvPair{Label: "Observed", Value: why})
	}
	if f.Description != "" && f.Description != f.Path.ConditionalStep {
		pairs = append(pairs, kvPair{Label: "What", Value: f.Description})
	}
	d := service.Finding(f)
	if d.Lead != f.Description {
		pairs = pair(pairs, "Finding", d.Lead)
	}
	if d.Strategy.Source != "finding_record" {
		pairs = pair(pairs, "Impact", d.Risk.Consequence)
	}
	// A recorded rule keeps its own scenario; its caveats are listed below.
	recorded := d.Strategy.Source == "finding_record"
	if recorded {
		pairs = pair(pairs, "Scenario", f.Path.ConditionalStep)
		pairs = pair(pairs, "Impact", f.Path.PotentialImpact)
	}
	for _, c := range d.Risk.Conditions {
		pairs = pair(pairs, "Condition", c)
	}
	for _, g := range d.Risk.Unknowns {
		if !recorded {
			pairs = pair(pairs, "Not proven", g.Missing)
		}
	}
	for _, c := range append(append([]string(nil), d.Fix.Check...), d.Fix.Manual...) {
		pairs = pair(pairs, "Investigate", c)
	}
	for _, c := range d.Fix.Change {
		pairs = pair(pairs, "Remediation", c)
	}
	for _, c := range d.Fix.Verify {
		pairs = pair(pairs, "Verify", c)
	}

	for _, factor := range f.Factors {
		pairs = append(pairs, kvPair{Label: "Score", Value: fmt.Sprintf("%+d %s · %s", factor.Contribution, factor.Name, factor.Reason)})
	}
	for _, w := range f.Warnings {
		if !common[w] {
			pairs = append(pairs, kvPair{Label: "Unknown", Value: w})
		}
	}

	var sections []string
	sections = append(sections, t.renderKVList(pairs, innerW))

	if len(obs) > 0 {
		var obsLines []string
		obsLines = append(obsLines, t.styled(t.brand, true, "RECORDED EVIDENCE"))
		for _, o := range obs {
			tag := string(o.State)
			if o.Derived {
				tag += "/deduced"
			}
			line := fmt.Sprintf("%s = %s [%s · %s]", Safe(o.Key), Safe(o.Value), Safe(tag), Safe(o.Source))
			for _, wl := range wrapLines(line, innerW-2) {
				obsLines = append(obsLines, "  "+t.styled(t.muted, false, wl))
			}
		}
		sections = append(sections, strings.Join(obsLines, "\n"))
	}

	// Include compact conditional attack path if edges or path details exist.
	if len(f.Path.Edges) > 0 || len(f.Path.EntryConditions) > 0 {
		subTheme := t
		subTheme.width = innerW
		sections = append(sections, subTheme.renderAttackPath(s, v, f, innerW))
	}

	borderCol := t.severityColor(f.Severity)
	panel := t.renderPanelStyled(title(f), subtitle, strings.Join(sections, "\n\n"), t.width, borderCol, false)
	if cmd := v.suggestion(f); cmd != "" {
		// Keep copyable command unwrapped directly underneath the finding card
		// so narrow terminals never clip or split the command inside the box.
		panel += "\n" + t.styled(t.warnFg, true, "  Suggested command (review before running):") + "\n  " + t.styled(t.brandSub, true, cmd)
	}
	return panel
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

func nonEmptyStr(a, b string) string {
	if strings.TrimSpace(a) != "" {
		return a
	}
	return b
}

func nonEmpty(parts []string) []string {
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		if strings.TrimSpace(p) != "" {
			out = append(out, p)
		}
	}
	return out
}

// visible measures printed width, ignoring ANSI color escapes.
func visible(s string) int {
	return (displaywidth.Options{ControlSequences: true}).String(s)
}

// wrapLines wraps plain text at grapheme boundaries, preferring spaces, so no
// line ever exceeds width display columns.
func wrapLines(value string, width int) []string {
	value = Safe(value)
	if width < 2 {
		width = 2
	}
	if value == "" {
		return []string{""}
	}
	var out []string
	for {
		end, next := len(value), len(value)
		space, hyphen, column, offset := -1, -1, 0, 0
		graphemes := displaywidth.StringGraphemes(value)
		for graphemes.Next() {
			cluster := graphemes.Value()
			gw := graphemes.Width()
			if column+gw > width {
				end, next = offset, offset
				if cluster == " " {
					next++
				} else if space > 0 {
					end, next = space, space+1
				} else if hyphen > 0 {
					end, next = hyphen, hyphen
				} else if offset == 0 {
					// Single grapheme wider than width; take it to guarantee progress.
					end, next = len(cluster), len(cluster)
				}
				break
			}
			if cluster == " " {
				space = offset
			} else if cluster == "-" && offset > 0 && column+gw <= width {
				hyphen = offset + len(cluster)
			}
			offset += len(cluster)
			column += gw
		}
		out = append(out, value[:end])
		if next >= len(value) {
			break
		}
		value = value[next:]
	}
	return out
}
