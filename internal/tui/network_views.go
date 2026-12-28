package tui

import (
	"fmt"
	"sort"
	"strings"

	"github.com/jasonachkar/lasa/internal/domain"
)

// renderUnknownsView displays grouped UNKNOWN control outcomes by reason code
// and domain so operators can plan targeted reassessment or grant minimal read access.
func (m ExplorerModel) renderUnknownsView(p tuiPalette, bodyH int) string {
	byReason := map[string]int{}
	var unknowns []domain.ControlResult
	for _, cr := range m.snapshot.ControlResults {
		if cr.Status == domain.ControlUnknown {
			code := string(cr.ReasonCode)
			if code == "" {
				code = "MISSING_EVIDENCE"
			}
			byReason[code]++
			unknowns = append(unknowns, cr)
		}
	}
	var sb strings.Builder
	fmt.Fprintf(&sb, "Unknown Controls Explorer (%d unknown)\n", len(unknowns))
	if len(unknowns) == 0 {
		sb.WriteString("No UNKNOWN controls recorded in this snapshot.\n")
		return sb.String()
	}
	type rc struct {
		code  string
		count int
	}
	var reasons []rc
	for k, v := range byReason {
		reasons = append(reasons, rc{k, v})
	}
	sort.Slice(reasons, func(i, j int) bool {
		if reasons[i].count != reasons[j].count {
			return reasons[i].count > reasons[j].count
		}
		return reasons[i].code < reasons[j].code
	})
	sb.WriteString("By reason: ")
	for i, r := range reasons {
		if i > 0 {
			sb.WriteString(" · ")
		}
		fmt.Fprintf(&sb, "%s=%d", r.code, r.count)
	}
	sb.WriteString("\n\n")
	heading := strings.Split(strings.TrimRight(sb.String(), "\n"), "\n")
	return m.controlView(p, wrapAll(strings.Join(heading, "\n"), max(16, m.listWidth()-4)), bodyH)
}
