package report

import (
	"fmt"
	"strings"

	"github.com/jasonachkar/lasa/internal/domain"
)

// DiffView is the presentation input for a snapshot comparison.
type DiffView struct {
	New, Changed, Resolved, Unknown, Continuing []domain.Finding
	UnknownReasons                              map[string]string
}

// RenderDiff renders a comparison for people; JSON remains the interchange form.
func RenderDiff(previous, current domain.Snapshot, d DiffView, options TerminalOptions) []byte {
	t := newTerminal(options)
	before, after := newView(previous), newView(current)
	t.styled(t.accent, "", "  ", fmt.Sprintf("LASA · Compare scans · %s → %s", short(previous.ScanID), short(current.ScanID)))
	t.wrapped("", "", fmt.Sprintf("%d new · %d changed · %d resolved · %d unknown · %d continuing", len(d.New), len(d.Changed), len(d.Resolved), len(d.Unknown), len(d.Continuing)))
	var all []domain.Finding
	for _, group := range [][]domain.Finding{d.New, d.Changed, d.Resolved, d.Unknown, d.Continuing} {
		all = append(all, group...)
	}
	ids := ShortIDs(all)
	section := func(title string, findings []domain.Finding, v view, reasons bool) {
		if len(findings) == 0 {
			return
		}
		t.section(fmt.Sprintf("%s · %d", title, len(findings)))
		for _, f := range sortedFindings(findings)[:min(20, len(findings))] {
			t.wrapped("  ", "  ", f.Title)
			t.wrapped("    ", "    ", fmt.Sprintf("%s · %s · %s", strings.ToUpper(f.Severity), ids[f.ID], v.subject(f)))
			if reasons && d.UnknownReasons[f.ID] != "" {
				t.wrapped("    ", "    ", "Coverage gap: "+d.UnknownReasons[f.ID])
			}
		}
		if len(findings) > 20 {
			t.wrapped("  ", "  ", fmt.Sprintf("%d more. Use --format json for every item.", len(findings)-20))
		}
	}
	section("New", d.New, after, false)
	section("Changed", d.Changed, after, false)
	section("Resolved", d.Resolved, before, false)
	section("Unknown", d.Unknown, before, true)
	section("Continuing", d.Continuing, after, false)
	return []byte(t.String())
}

func short(id string) string {
	return Safe(id[:min(8, len(id))])
}
