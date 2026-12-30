package report

import (
	"cmp"
	"fmt"
	"slices"
	"strconv"
	"strings"

	"charm.land/lipgloss/v2"
	"github.com/jasonachkar/lasa/internal/domain"
)

type findingTotals struct {
	bySeverity         map[string]int
	active, suppressed int
}

func normalizeSeverity(s string) string {
	return strings.ToLower(strings.TrimSpace(s))
}

func summarizeFindings(findings []domain.Finding) findingTotals {
	totals := findingTotals{bySeverity: make(map[string]int)}
	for _, finding := range findings {
		totals.bySeverity[normalizeSeverity(finding.Severity)]++
		if finding.Suppressed {
			totals.suppressed++
		} else {
			totals.active++
		}
	}
	return totals
}

func sortedFindings(findings []domain.Finding) []domain.Finding {
	result := slices.Clone(findings)
	slices.SortFunc(result, func(a, b domain.Finding) int {
		if a.Suppressed != b.Suppressed {
			if a.Suppressed {
				return 1
			}
			return -1
		}
		if priority := cmp.Compare(b.Priority, a.Priority); priority != 0 {
			return priority
		}
		return cmp.Compare(a.ID, b.ID)
	})
	return result
}

func selectFindings(findings []domain.Finding, options TerminalOptions) ([]domain.Finding, int) {
	var matching []domain.Finding
	for _, finding := range sortedFindings(findings) {
		if meetsMinimum(finding.Severity, options.MinimumSeverity) {
			matching = append(matching, finding)
		}
	}
	shown := len(matching)
	if options.Limit > 0 {
		shown = min(shown, options.Limit)
	}
	return matching, shown
}

func meetsMinimum(severity, minimum string) bool {
	minSev := normalizeSeverity(minimum)
	if minSev == "" {
		return true
	}
	sev := normalizeSeverity(severity)
	for _, candidate := range severityOrder {
		if candidate == sev {
			return true
		}
		if candidate == minSev {
			return false
		}
	}
	return false
}

func (t uiTheme) renderOverviewPanels(s domain.Snapshot, totals findingTotals) string {
	cov := coverageStatus(s)
	covColor := t.passFg
	if cov == "Partial" {
		covColor = t.warnFg
	} else if cov == "Failed" {
		covColor = t.failFg
	}

	activeColor := t.passFg
	if totals.bySeverity["critical"] > 0 {
		activeColor = t.failFg
	} else if totals.bySeverity["high"] > 0 {
		activeColor = t.highFg
	} else if totals.active > 0 {
		activeColor = t.warnFg
	}

	cards := []metricCard{
		{Label: "Active Findings", Value: strconv.Itoa(totals.active), Sub: fmt.Sprintf("%d supp · %d total", totals.suppressed, len(s.Findings)), Accent: activeColor},
		{Label: "Processes", Value: strconv.Itoa(len(s.Processes)), Sub: quantity(len(s.Services), "service", "services"), Accent: t.brand},
		{Label: "Sockets", Value: strconv.Itoa(len(s.Sockets)), Sub: quantity(len(s.Containers), "container", "containers"), Accent: t.brandSub},
		{Label: "Files Scanned", Value: strconv.Itoa(len(s.Files)), Sub: quantity(len(s.Observations), "obs", "obs"), Accent: t.text},
		{Label: "Coverage", Value: cov, Sub: collectorRatio(s.Coverage), Accent: covColor},
	}

	strip := t.renderMetricStrip(cards)

	// Severity distribution bar chart (never fabricates a security score/percentage).
	maxCount := 0
	for _, sev := range severityOrder {
		if c := totals.bySeverity[sev]; c > maxCount {
			maxCount = c
		}
	}
	barRows := make([]barRow, 0, len(severityOrder))
	for _, sev := range severityOrder {
		lbl := strings.ToUpper(sev)
		if sev == "informational" {
			lbl = "INFO"
		}
		barRows = append(barRows, barRow{
			Label:   lbl,
			Value:   totals.bySeverity[sev],
			Max:     max(1, maxCount),
			Display: strconv.Itoa(totals.bySeverity[sev]),
			Color:   t.severityColor(sev),
		})
	}

	sevInnerW := max(24, t.width-4)
	if t.plain {
		sevInnerW = t.width
	}
	chart := t.renderBarChart(barRows, sevInnerW)
	subNote := fmt.Sprintf("%d total · %d active · %d suppressed", len(s.Findings), totals.active, totals.suppressed)
	sevPanel := t.renderPanel("Severity Distribution", subNote, chart, t.width, t.border)

	return strip + "\n\n" + sevPanel
}

func collectorRatio(cov []domain.Coverage) string {
	if len(cov) == 0 {
		return "0 collectors"
	}
	done := 0
	for _, c := range cov {
		if c.Complete {
			done++
		}
	}
	return fmt.Sprintf("%d/%d complete", done, len(cov))
}

func (t uiTheme) renderFindingsFilterSummary(s domain.Snapshot, matching []domain.Finding, shown int, options TerminalOptions) string {
	var notes []string
	if options.MinimumSeverity != "" {
		notes = append(notes, fmt.Sprintf("Display filter: %s and above (%d of %d findings match; exit gates evaluate all findings).", Safe(options.MinimumSeverity), len(matching), len(s.Findings)))
	}
	if shown < len(matching) {
		notes = append(notes, fmt.Sprintf("Showing %d of %d matching findings (%d omitted by --limit). Use --limit 0 to show all.", shown, len(matching), len(matching)-shown))
	}
	if !s.Complete {
		notes = append(notes, "Collection incomplete: some checks were skipped or inconclusive, so additional findings may exist.")
	}
	if len(s.Findings) == 0 {
		msg := "No findings in the collected evidence."
		if !s.Complete {
			msg += " Verify collection gaps before assuming absence of risk."
		}
		notes = append(notes, msg)
	} else if len(matching) == 0 {
		notes = append(notes, "No findings match the selected --min-severity filter.")
	}
	if len(notes) == 0 {
		return ""
	}
	return t.renderCallout("Findings Summary", t.warnFg, notes)
}

func (t uiTheme) renderFindingsDashboard(s domain.Snapshot, v view, matching []domain.Finding, shown int, ids map[string]string, options TerminalOptions) string {
	rightNote := fmt.Sprintf("Showing %d of %d", shown, len(matching))
	if len(matching) != len(s.Findings) {
		rightNote += fmt.Sprintf(" (%d total)", len(s.Findings))
	}
	var parts []string
	parts = append(parts, t.sectionHeader("Prioritized findings", rightNote))

	if !s.Complete {
		parts = append(parts, t.renderCallout("Incomplete collection", t.warnFg, []string{
			"Collection incomplete. Some findings may be missing.",
		}))
	}

	if len(s.Findings) == 0 {
		msg := "No active findings in the collected evidence."
		accent := t.passFg
		if !s.Complete {
			msg = "No findings in the collected subset — review collection gaps below before concluding the host is clean."
			accent = t.warnFg
		}
		parts = append(parts, t.renderCallout("Findings", accent, []string{msg}))
		return strings.Join(parts, "\n")
	}

	if len(matching) == 0 {
		parts = append(parts, t.renderCallout("Filtered view", t.muted, []string{
			fmt.Sprintf("No findings match --min-severity %s (%d lower-severity findings exist in this report).", Safe(options.MinimumSeverity), len(s.Findings)),
		}))
		return strings.Join(parts, "\n")
	}

	if options.MinimumSeverity != "" {
		parts = append(parts, t.styled(t.muted, false, fmt.Sprintf("Filter: %s and above (%d of %d findings match)", Safe(options.MinimumSeverity), len(matching), len(s.Findings))))
	}

	// Ultra-narrow terminals (< 58 cols): render compact stacked cards so titles &
	// resources never collapse into unreadable 8-char columns!
	if t.width < 58 {
		var cards []string
		cardInner := max(16, t.width-4)
		for _, f := range matching[:shown] {
			id := nonEmptyStr(ids[f.ID], short(f.ID))
			var lines []string
			meta := fmt.Sprintf("Priority %d/100 · %s", f.Priority, Safe(id))
			if cardInner < 34 {
				meta = fmt.Sprintf("P%d · %s", f.Priority, Safe(id))
			}
			lines = append(lines, t.severityBadge(f.Severity, true)+" "+t.styled(t.muted, false, truncateDisplay(meta, max(8, cardInner-5))))
			for _, wl := range wrapLines(title(f), cardInner) {
				lines = append(lines, t.styled(t.text, true, wl))
			}
			for _, wl := range wrapLines(v.subject(f), cardInner) {
				lines = append(lines, t.styled(t.brandSub, false, wl))
			}
			if f.Suppressed && f.SuppressionReason != "" {
				for _, wl := range wrapLines("Suppressed: "+f.SuppressionReason, cardInner) {
					lines = append(lines, t.styled(t.muted, false, wl))
				}
			}
			cards = append(cards, t.renderPanel("", "", strings.Join(lines, "\n"), t.width, t.severityColor(f.Severity)))
		}
		parts = append(parts, strings.Join(cards, "\n"))
	} else {
		cols := []tableColumn{
			{Header: "Sev", MinWidth: 5, MaxWidth: 5, Align: lipgloss.Center, Priority: 0},
			{Header: "Pri", MinWidth: 3, MaxWidth: 3, Align: lipgloss.Right, Priority: 1},
			{Header: "Conf", MinWidth: 6, MaxWidth: 9, Priority: 4},
			{Header: "ID", MinWidth: 8, MaxWidth: 12, Priority: 2},
			{Header: "Finding", MinWidth: 18, MaxWidth: 54, Weight: 4, Priority: 0, Wrap: true},
			{Header: "Affected Resource", MinWidth: 16, MaxWidth: 52, Weight: 3, Priority: 3, Wrap: true},
		}
		rows := make([]tableRow, 0, shown)
		for _, f := range matching[:shown] {
			id := nonEmptyStr(ids[f.ID], short(f.ID))
			normSev := normalizeSeverity(f.Severity)
			sevPlain := strings.ToUpper(Safe(normSev))
			switch normSev {
			case "critical":
				sevPlain = "CRIT"
			case "medium":
				sevPlain = "MED"
			case "informational":
				sevPlain = "INFO"
			}
			priStr := strconv.Itoa(f.Priority)
			priStyled := t.styled(t.severityColor(normSev), true, priStr)
			rows = append(rows, tableRow{
				Plain:  []string{sevPlain, priStr, Safe(f.Confidence), Safe(id), Safe(title(f)), Safe(v.subject(f))},
				Styled: []string{t.severityBadge(normSev, true), priStyled, "", t.styled(t.muted, false, Safe(id)), "", ""},
			})
		}
		parts = append(parts, t.renderTable(cols, rows, t.width))
	}

	if shown < len(matching) {
		omitted := len(matching) - shown
		notice := fmt.Sprintf("%s Showing %d of %d matching findings (%d omitted by --limit %d). Use --limit 0 to display all or --interactive to browse.",
			t.glyphs.Bullet, shown, len(matching), omitted, options.Limit)
		for _, wl := range wrapLines(notice, t.width) {
			parts = append(parts, t.styled(t.warnFg, false, wl))
		}
	}

	return strings.Join(parts, "\n")
}

func (t uiTheme) renderRiskPathSummary(s domain.Snapshot, v view, findings []domain.Finding, ids map[string]string) string {
	var candidates []domain.Finding
	for _, f := range findings {
		if f.Suppressed {
			continue
		}
		if len(f.Path.Edges) > 0 || f.Path.ConditionalStep != "" {
			candidates = append(candidates, f)
		}
		if len(candidates) == 3 {
			break
		}
	}
	if len(candidates) == 0 {
		return ""
	}
	innerW := max(24, t.width-4)
	if t.plain {
		innerW = t.width
	}
	g := t.glyphs
	var lines []string
	for i, f := range candidates {
		id := nonEmptyStr(ids[f.ID], short(f.ID))
		edgeCount := len(f.Path.Edges)
		edgeNote := fmt.Sprintf("%d observed %s", edgeCount, pluralWord(edgeCount, "relationship", "relationships"))
		if edgeCount == 0 {
			edgeNote = "direct observation"
		}
		head := fmt.Sprintf("%s %s  %s  %s (%s)",
			t.severityBadge(f.Severity, true),
			t.styled(t.muted, false, Safe(id)),
			t.styled(t.text, true, Safe(v.subject(f))),
			t.styled(t.dim, false, g.Dot),
			t.styled(t.brandSub, false, edgeNote),
		)
		lines = append(lines, wrapStyledText(head, innerW))
		step := nonEmptyStr(f.Path.ConditionalStep, f.Description)
		for _, wl := range wrapLines(step, max(16, innerW-8)) {
			lines = append(lines, "  "+t.styled(t.highFg, false, g.CondArrow)+" "+t.styled(t.muted, false, wl))
		}
		if i < len(candidates)-1 {
			lines = append(lines, "")
		}
	}
	lines = append(lines, "")
	lines = append(lines, t.styled(t.dim, false, "All paths are conditional scenarios. Run `lasa explain <id> --report <file>` or `--interactive` for full graph diagrams."))
	return t.renderPanel("Conditional Risk Paths", "Top unsuppressed scenarios", strings.Join(lines, "\n"), t.width, t.border)
}

func (t uiTheme) renderCoverageSection(heading string, coverage []domain.Coverage, compact bool) string {
	if len(coverage) == 0 {
		return ""
	}
	completeCount := 0
	for _, c := range coverage {
		if c.Complete {
			completeCount++
		}
	}
	header := t.sectionHeader(heading, fmt.Sprintf("%d/%d complete", completeCount, len(coverage)))
	cols := []tableColumn{
		{Header: "Collector", MinWidth: 10, MaxWidth: 34, Priority: 0, Wrap: true},
		{Header: "Status", MinWidth: 9, MaxWidth: 12, Priority: 0},
		{Header: "Checked", MinWidth: 7, MaxWidth: 8, Align: lipgloss.Right, Priority: 2},
		{Header: "OK", MinWidth: 4, MaxWidth: 8, Align: lipgloss.Right, Priority: 1},
		{Header: "Gaps", MinWidth: 4, MaxWidth: 8, Align: lipgloss.Right, Priority: 1},
		{Header: "Scope", MinWidth: 16, MaxWidth: 72, Weight: 4, Priority: 3, Wrap: true},
	}
	if compact && t.width < 88 {
		cols[5].Priority = 5
	}
	rows := make([]tableRow, 0, len(coverage))
	for _, c := range coverage {
		statusPlain := "COMPLETE"
		statusStyled := t.statusBadge("COMPLETE")
		if !c.Complete {
			if c.Successful == 0 && c.Attempted > 0 {
				statusPlain = "FAILED"
				statusStyled = t.statusBadge("FAILED")
			} else {
				statusPlain = "PARTIAL"
				statusStyled = t.statusBadge("PARTIAL")
			}
		}
		gaps := c.Skipped + c.Inconclusive
		gapStr := strconv.Itoa(gaps)
		gapStyled := t.styled(t.muted, false, gapStr)
		if gaps > 0 {
			gapStyled = t.styled(t.warnFg, true, gapStr)
		}
		scope := Safe(c.Scope)
		if c.Unsupported > 0 {
			extra := fmt.Sprintf("(%d excluded/unsupported)", c.Unsupported)
			if scope != "" {
				scope += " " + extra
			} else {
				scope = extra
			}
		}
		rows = append(rows, tableRow{
			Plain:  []string{Safe(c.Collector), statusPlain, strconv.Itoa(c.Attempted), strconv.Itoa(c.Successful), gapStr, scope},
			Styled: []string{t.styled(t.text, true, Safe(c.Collector)), statusStyled, "", "", gapStyled, ""},
		})
	}
	return header + "\n" + t.renderTable(cols, rows, t.width)
}

func (t uiTheme) renderCompactGaps(s domain.Snapshot) string {
	groups := groupDiagnostics(s.Diagnostics)
	if len(groups) == 0 {
		return ""
	}
	var blocks []string
	for _, expected := range []bool{false, true} {
		total, groupCount := 0, 0
		var subset []diagnosticGroup
		for _, group := range groups {
			if group.Expected == expected {
				total += group.Count
				groupCount++
				subset = append(subset, group)
			}
		}
		if groupCount == 0 {
			continue
		}
		title := "Collection gaps"
		accent := t.warnFg
		if expected {
			title = "Not inspected by design"
			accent = t.muted
		}
		var lines []string
		lines = append(lines, t.styled(t.muted, false, fmt.Sprintf("%s across %s", quantity(total, "diagnostic", "diagnostics"), quantity(groupCount, "group", "groups"))))
		limit := min(4, len(subset))
		for _, g := range subset[:limit] {
			examples := make([]string, len(g.Examples))
			for i, e := range g.Examples {
				examples[i] = Safe(e)
			}
			line := fmt.Sprintf("%s: %d %s", Safe(g.Component), g.Count, Safe(g.Summary))
			if len(examples) > 0 {
				line += " (e.g. " + strings.Join(examples, ", ") + ")"
			}
			for _, wl := range wrapLines(line, max(20, t.width-6)) {
				lines = append(lines, t.styled(t.text, false, wl))
			}
			if !expected && g.Action != "" {
				for _, wl := range wrapLines(t.glyphs.Bullet+" "+g.Action, max(20, t.width-8)) {
					lines = append(lines, "  "+t.styled(t.brandSub, false, wl))
				}
			}
		}
		if len(subset) > limit {
			lines = append(lines, t.styled(t.dim, false, fmt.Sprintf("+%d additional groups — run with --verbose or --format json for full diagnostics.", len(subset)-limit)))
		}
		blocks = append(blocks, t.renderCallout(title, accent, lines))
	}
	return strings.Join(blocks, "\n\n")
}

func (t uiTheme) renderVerboseGaps(s domain.Snapshot) string {
	if len(s.Diagnostics) == 0 {
		return ""
	}
	var parts []string
	if summary := t.renderCompactGaps(s); summary != "" {
		parts = append(parts, summary)
	}
	cols := []tableColumn{
		{Header: "Code", MinWidth: 12, MaxWidth: 22, Priority: 0},
		{Header: "Component", MinWidth: 9, MaxWidth: 12, Priority: 1},
		{Header: "Target", MinWidth: 14, MaxWidth: 34, Weight: 2, Priority: 2, Wrap: true},
		{Header: "Cause & Action", MinWidth: 20, MaxWidth: 64, Weight: 4, Priority: 0, Wrap: true},
	}
	rows := make([]tableRow, 0, len(s.Diagnostics))
	for _, d := range s.Diagnostics {
		var detailParts []string
		if strings.TrimSpace(d.Cause) != "" {
			detailParts = append(detailParts, Safe(d.Cause))
		}
		if strings.TrimSpace(d.Remediation) != "" {
			detailParts = append(detailParts, "Action: "+Safe(d.Remediation))
		}
		rows = append(rows, tableRow{
			Plain: []string{Safe(d.Code), Safe(d.Component), Safe(d.Target), strings.Join(detailParts, " | ")},
		})
	}
	parts = append(parts, t.sectionHeader("Diagnostic details", quantity(len(s.Diagnostics), "entry", "entries"))+"\n"+t.renderTable(cols, rows, t.width))
	return strings.Join(parts, "\n\n")
}

func (t uiTheme) renderTopRecommendations(v view, findings []domain.Finding) string {
	innerW := max(16, t.width-4)
	if t.plain {
		innerW = t.width
	}
	seen := map[string]bool{}
	var lines []string
	count := 0
	for _, f := range findings {
		if f.Suppressed {
			continue
		}
		rec := strings.TrimSpace(f.Remediation)
		if rec == "" || seen[rec] {
			continue
		}
		seen[rec] = true
		count++
		prefix := fmt.Sprintf("%d. [%s] ", count, strings.ToUpper(Safe(f.Severity)))
		for li, wl := range wrapLines(prefix+rec, innerW) {
			if li == 0 {
				lines = append(lines, t.styled(t.text, false, wl))
			} else {
				lines = append(lines, "   "+t.styled(t.text, false, wl))
			}
		}
		if cmd := v.suggestion(f); cmd != "" {
			if len("Review: "+cmd) <= innerW-3 {
				lines = append(lines, "   "+t.styled(t.brandSub, false, "Review: "+cmd))
			} else {
				for _, wl := range wrapLines("Reviewable command available via --verbose or lasa explain.", max(12, innerW-3)) {
					lines = append(lines, "   "+t.styled(t.brandSub, false, wl))
				}
			}
		}
		if count == 3 {
			break
		}
	}
	if len(lines) == 0 {
		return ""
	}
	return t.renderPanel("Top Actionable Recommendations", "Review before applying", strings.Join(lines, "\n"), t.width, t.brand)
}

func (t uiTheme) renderNextSteps(s domain.Snapshot, shown []domain.Finding, ids map[string]string) string {
	innerW := max(16, t.width-4)
	if t.plain {
		innerW = t.width
	}
	var cmds []string
	cmds = append(cmds, "lasa scan --interactive                     # explore findings, evidence and attack paths")
	cmds = append(cmds, "lasa scan --verbose --limit 0               # print full evidence and diagnostics")
	if len(shown) > 0 {
		id := nonEmptyStr(ids[shown[0].ID], short(shown[0].ID))
		cmds = append(cmds, fmt.Sprintf("lasa scan --format json --output scan.json && lasa explain %s --report scan.json", Safe(id)))
	} else {
		cmds = append(cmds, "lasa scan --format json --output scan.json  # save a machine-readable baseline")
	}
	if !s.Complete && s.Profile == "standard" {
		cmds = append(cmds, "sudo lasa scan --profile deep               # run authorized elevated inspection")
	}

	var lines []string
	for _, cmd := range cmds {
		if innerW < 68 {
			if idx := strings.Index(cmd, "  #"); idx > 0 {
				cmd = strings.TrimSpace(cmd[:idx])
			}
		}
		for li, wl := range wrapLines(cmd, max(12, innerW-2)) {
			if li == 0 {
				lines = append(lines, t.styled(t.brandSub, false, t.glyphs.Bullet+" ")+t.styled(t.text, false, wl))
			} else {
				lines = append(lines, "  "+t.styled(t.text, false, wl))
			}
		}
	}
	return t.renderPanel("Next Steps", "", strings.Join(lines, "\n"), t.width, t.border)
}

func (t uiTheme) renderCommonNotes(findings []domain.Finding) string {
	common := commonWarnings(findings)
	if len(common) == 0 {
		return ""
	}
	var lines []string
	for _, f := range findings {
		for _, w := range f.Warnings {
			if common[w] {
				for _, wl := range wrapLines(w, max(20, t.width-8)) {
					lines = append(lines, t.styled(t.muted, false, t.glyphs.Bullet+" "+wl))
				}
				delete(common, w)
			}
		}
	}
	return t.renderCallout("Shared Caveats", t.muted, lines)
}

func pluralWord(n int, singular, plural string) string {
	if n == 1 {
		return singular
	}
	return plural
}
