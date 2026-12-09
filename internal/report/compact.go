package report

import (
	"fmt"
	"strings"

	"github.com/jasonachkar/lasa/internal/domain"
)

// renderCompact presents the scan without duplicating every finding in a
// separate detail section. Filtering changes presentation, not the snapshot.
func renderCompact(s domain.Snapshot, options TerminalOptions) []byte {
	t := newTerminal(options)
	v := newView(s)
	ids := ShortIDs(s.Findings)

	t.styled("1;36", "", "  ", fmt.Sprintf("LASA %s · Linux Attack Surface Analyzer", domain.Version))
	t.wrapped("", "  ", fmt.Sprintf("%s profile · scan %s", s.Profile, short(s.ScanID)))
	if !s.Started.IsZero() {
		t.dim("", "", s.Started.UTC().Format("2006-01-02 15:04 UTC"))
	}
	t.wrapped("", "  ", fmt.Sprintf("Scope: %d processes · %d sockets · %d files", len(s.Processes), len(s.Sockets), len(s.Files)))
	if s.Complete {
		t.styled("1;32", "", "  ", "Coverage: complete")
	} else {
		t.styled("1;33", "", "  ", "Coverage: partial")
	}

	counts := make(map[string]int)
	suppressed := 0
	shown := 0
	for _, f := range s.Findings {
		counts[f.Severity]++
		if f.Suppressed {
			suppressed++
		}
		if meetsMinimum(f.Severity, options.MinimumSeverity) {
			shown++
		}
	}

	t.section("Findings")
	t.wrapped("  ", "  ", fmt.Sprintf("%d total · %d active · %d suppressed", len(s.Findings), len(s.Findings)-suppressed, suppressed))
	// Use a single severity row when it fits, otherwise two or more lines.
	var segments []string
	for _, severity := range severityOrder {
		segments = append(segments, t.style(severityColors[severity], fmt.Sprintf("%s %d", strings.ToUpper(severity), counts[severity])))
	}
	line := "  "
	for _, segment := range segments {
		separator := ""
		if line != "  " {
			separator = "  "
		}
		if visible(line+separator+segment) > t.width && line != "  " {
			fmt.Fprintln(&t.Builder, line)
			line, separator = "  ", ""
		}
		line += separator + segment
	}
	fmt.Fprintln(&t.Builder, line)

	if options.MinimumSeverity != "" {
		t.wrapped("  ", "  ", fmt.Sprintf("Showing %d of %d (%s and above)", shown, len(s.Findings), options.MinimumSeverity))
	}
	switch {
	case len(s.Findings) == 0:
		t.wrapped("  ", "  ", "No findings in the collected evidence.")
	case shown == 0:
		t.wrapped("  ", "  ", "No findings match the selected severity.")
	default:
		for _, f := range s.Findings {
			if !meetsMinimum(f.Severity, options.MinimumSeverity) {
				continue
			}
			t.WriteByte('\n')
			prefix := "  " + t.severity(f.Severity, 0) + "  "
			t.wrapped(prefix, strings.Repeat(" ", visible(prefix)), title(f))
			id := ids[f.ID]
			if id == "" {
				id = f.ID
			}
			t.dim("    ", "    ", fmt.Sprintf("ID %s · Priority %d/100", id, f.Priority))
			t.wrapped("    ", "    ", v.subject(f))
			if f.Remediation != "" && !f.Suppressed {
				t.wrapped("    Fix: ", "         ", f.Remediation)
			}
		}
	}

	t.compactDiagnostics(s)
	if !s.Complete {
		t.wrapped("  ", "  ", "Incomplete collection can leave findings undetected.")
	}
	t.section("Details")
	t.wrapped("  ", "  ", "Add --verbose for evidence, risk, commands and full diagnostic groups.")
	t.wrapped("  ", "  ", "Use --format json to save a report for lasa explain.")
	return []byte(t.String())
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
		t.wrapped("  ", "  ", fmt.Sprintf("%d diagnostics across %d groups", total, groupCount))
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
