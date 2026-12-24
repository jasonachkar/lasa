package report

import (
	"fmt"
	"image/color"
	"strconv"
	"strings"

	"charm.land/lipgloss/v2"
	"github.com/jasonachkar/lasa/internal/domain"
)

// DiffView is the presentation input for a snapshot comparison.
type DiffView struct {
	New, Changed, Resolved, Unknown, Continuing []domain.Finding
	UnknownReasons                              map[string]string
}

// RenderDiff renders a snapshot comparison using the shared dashboard system;
// JSON remains the interchange format.
func RenderDiff(previous, current domain.Snapshot, d DiffView, options TerminalOptions) []byte {
	t := newTheme(options)
	before, after := newView(previous), newView(current)

	meta := []kvPair{
		{Label: "Previous", Value: fmt.Sprintf("%s (%s · %s)", short(previous.ScanID), Safe(previous.Profile), coverageStatus(previous))},
		{Label: "Current", Value: fmt.Sprintf("%s (%s · %s)", short(current.ScanID), Safe(current.Profile), coverageStatus(current))},
		{Label: "Host", Value: nonEmptyStr(Safe(current.Host.Distribution), Safe(current.Host.OS)+"/"+Safe(current.Host.Architecture))},
	}

	var blocks []string
	blocks = append(blocks, t.renderBanner(fmt.Sprintf("Compare Scans · %s -> %s", short(previous.ScanID), short(current.ScanID)), scannerVersion(current), "", meta))

	cards := []metricCard{
		{Label: "New", Value: strconv.Itoa(len(d.New)), Sub: "introduced", Accent: countAccent(len(d.New), t.failFg, t.muted)},
		{Label: "Changed", Value: strconv.Itoa(len(d.Changed)), Sub: "material delta", Accent: countAccent(len(d.Changed), t.warnFg, t.muted)},
		{Label: "Resolved", Value: strconv.Itoa(len(d.Resolved)), Sub: "verified fixed", Accent: countAccent(len(d.Resolved), t.passFg, t.muted)},
		{Label: "Unknown", Value: strconv.Itoa(len(d.Unknown)), Sub: "coverage gap", Accent: countAccent(len(d.Unknown), t.warnFg, t.muted)},
		{Label: "Continuing", Value: strconv.Itoa(len(d.Continuing)), Sub: "unchanged", Accent: t.brand},
	}
	blocks = append(blocks, t.renderMetricStrip(cards))

	var all []domain.Finding
	for _, group := range [][]domain.Finding{d.New, d.Changed, d.Resolved, d.Unknown, d.Continuing} {
		all = append(all, group...)
	}
	ids := ShortIDs(all)

	renderBucket := func(label string, findings []domain.Finding, v view, withReasons bool) string {
		if len(findings) == 0 {
			return ""
		}
		sorted := sortedFindings(findings)
		limit := min(20, len(sorted))
		cols := []tableColumn{
			{Header: "Sev", MinWidth: 6, MaxWidth: 6, Align: lipgloss.Center, Priority: 0},
			{Header: "ID", MinWidth: 8, MaxWidth: 12, Priority: 1},
			{Header: "Finding", MinWidth: 18, MaxWidth: 48, Weight: 3, Priority: 0, Wrap: true},
			{Header: "Resource", MinWidth: 16, MaxWidth: 44, Weight: 3, Priority: 2, Wrap: true},
		}
		if withReasons {
			cols = append(cols, tableColumn{Header: "Why Unknown", MinWidth: 18, MaxWidth: 44, Weight: 3, Priority: 1, Wrap: true})
		}
		rows := make([]tableRow, 0, limit)
		for _, f := range sorted[:limit] {
			id := nonEmptyStr(ids[f.ID], short(f.ID))
			sevPlain := strings.ToUpper(Safe(f.Severity))
			switch f.Severity {
			case "critical":
				sevPlain = "CRIT"
			case "medium":
				sevPlain = "MED"
			case "informational":
				sevPlain = "INFO"
			}
			plain := []string{sevPlain, Safe(id), Safe(title(f)), Safe(v.subject(f))}
			styled := []string{t.severityBadge(f.Severity, true), t.styled(t.muted, false, Safe(id)), "", ""}
			if withReasons {
				reason := nonEmptyStr(d.UnknownReasons[f.ID], "Insufficient collector coverage to confirm resolution")
				plain = append(plain, Safe(reason))
				styled = append(styled, "")
			}
			rows = append(rows, tableRow{Plain: plain, Styled: styled})
		}
		var sec []string
		sec = append(sec, t.sectionHeader(label, quantity(len(findings), "finding", "findings")))
		sec = append(sec, t.renderTable(cols, rows, t.width))
		if len(findings) > limit {
			sec = append(sec, t.styled(t.muted, false, fmt.Sprintf("%s %d more %s omitted. Use --format json for the full diff.", t.glyphs.Bullet, len(findings)-limit, pluralWord(len(findings)-limit, "item", "items"))))
		}
		return strings.Join(sec, "\n")
	}

	if len(all) == 0 {
		blocks = append(blocks, t.renderCallout("No changes", t.passFg, []string{"Neither scan recorded any findings."}))
	} else {
		blocks = append(blocks,
			renderBucket("New", d.New, after, false),
			renderBucket("Changed", d.Changed, after, false),
			renderBucket("Resolved", d.Resolved, before, false),
			renderBucket("Unknown", d.Unknown, before, true),
			renderBucket("Continuing", d.Continuing, after, false),
		)
	}

	return []byte(strings.Join(nonEmpty(blocks), "\n\n") + "\n")
}

func countAccent(n int, active, zero color.Color) color.Color {
	if n > 0 {
		return active
	}
	return zero
}

func short(id string) string {
	return Safe(id[:min(8, len(id))])
}
