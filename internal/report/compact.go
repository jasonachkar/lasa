package report

import (
	"cmp"
	"fmt"
	"slices"
	"strings"

	"github.com/jasonachkar/lasa/internal/domain"
)

type findingTotals struct {
	bySeverity         map[string]int
	active, suppressed int
}

func summarizeFindings(findings []domain.Finding) findingTotals {
	totals := findingTotals{bySeverity: make(map[string]int)}
	for _, finding := range findings {
		totals.bySeverity[finding.Severity]++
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

func (t *terminalReport) findings(s domain.Snapshot, options TerminalOptions) []domain.Finding {
	totals := summarizeFindings(s.Findings)
	t.section("Findings")
	t.wrapped("  ", "  ", fmt.Sprintf("%d total · %d active · %d suppressed", len(s.Findings), totals.active, totals.suppressed))

	line := "  "
	for _, severity := range severityOrder {
		count := fmt.Sprintf("%s %d", strings.ToUpper(severity), totals.bySeverity[severity])
		segment := count
		if totals.bySeverity[severity] > 0 {
			segment = t.style(severityColors[severity], count)
		}
		if line != "  " && visible(line+"  "+segment) > t.width {
			fmt.Fprintln(&t.Builder, line)
			line = "  "
		}
		if line != "  " {
			line += "  "
		}
		line += segment
	}
	fmt.Fprintln(&t.Builder, line)

	var matching []domain.Finding
	for _, finding := range sortedFindings(s.Findings) {
		if meetsMinimum(finding.Severity, options.MinimumSeverity) {
			matching = append(matching, finding)
		}
	}
	shown := len(matching)
	if options.Limit > 0 {
		shown = min(shown, options.Limit)
	}
	if options.MinimumSeverity != "" {
		t.field("Filter", fmt.Sprintf("%s and above · %d of %d findings match", options.MinimumSeverity, len(matching), len(s.Findings)))
	}
	if shown < len(matching) {
		t.wrapped("  ", "  ", fmt.Sprintf("Showing %d of %d matching findings. %d omitted. Use --limit 0 to show all.", shown, len(matching), len(matching)-shown))
	}
	if len(s.Findings) == 0 {
		t.wrapped("  ", "  ", "No findings in the collected evidence.")
	} else if len(matching) == 0 {
		t.wrapped("  ", "  ", "No findings match the selected severity.")
	}
	if !s.Complete {
		t.wrapped("  ", "  ", "Collection incomplete. Some findings may be missing.")
	}
	return matching[:shown]
}

func (t *terminalReport) compactFindings(v view, findings []domain.Finding, ids map[string]string) {
	for _, finding := range findings {
		t.WriteByte('\n')
		prefix := "  " + t.severity(finding.Severity, 0) + "  "
		if t.width < 54 {
			fmt.Fprintln(&t.Builder, strings.TrimRight(prefix, " "))
			prefix = "  "
		}
		t.wrapped(prefix, "  ", title(finding))
		id := ids[finding.ID]
		if id == "" {
			id = finding.ID
		}
		t.wrapped("  ", "  ", fmt.Sprintf("ID %s · Priority %d/100", id, finding.Priority))
		t.wrapped("  ", "  ", v.subject(finding))
		if finding.Suppressed {
			t.field("Reason", finding.SuppressionReason)
		} else {
			t.field("Fix", finding.Remediation)
		}
	}
}

func meetsMinimum(severity, minimum string) bool {
	if minimum == "" {
		return true
	}
	for _, candidate := range severityOrder {
		if candidate == severity {
			return true
		}
		if candidate == minimum {
			return false
		}
	}
	return false
}

// compactDiagnostics distinguishes collection failures from expected exclusions.
// Counts are complete even when the displayed group list is shortened.
func (t *terminalReport) compactDiagnostics(s domain.Snapshot) {
	groups := groupDiagnostics(s.Diagnostics)
	for _, expected := range []bool{false, true} {
		total, groupCount := 0, 0
		for _, group := range groups {
			if group.Expected == expected {
				total += group.Count
				groupCount++
			}
		}
		if groupCount == 0 {
			continue
		}
		heading := "Collection gaps"
		if expected {
			heading = "Not inspected by design"
		}
		t.section(heading)
		t.wrapped("  ", "  ", quantity(total, "diagnostic", "diagnostics")+" in "+quantity(groupCount, "group", "groups"))
		displayed := 0
		for _, group := range groups {
			if group.Expected != expected || displayed == 3 {
				continue
			}
			t.wrapped("  ", "    ", fmt.Sprintf("%s: %d %s", group.Component, group.Count, group.Summary))
			displayed++
		}
		if groupCount > displayed {
			t.dim("  ", "  ", fmt.Sprintf("%d more groups; use --verbose or JSON.", groupCount-displayed))
		}
	}
}
