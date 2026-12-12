package report

import (
	"strings"

	"charm.land/lipgloss/v2"
)

// TerminalItem is a labeled row in a human-readable command response.
type TerminalItem struct {
	Title, Detail, Status string
	Copyable              bool
}

// TerminalTable allows commands (doctor, rules, update, help) to render real
// aligned bordered tables through the shared design system.
type TerminalTable struct {
	Headers []string
	Rows    [][]string
	// StatusCol is an optional column index (0-based, -1 = none) rendered as a status badge.
	StatusCol int
}

type TerminalSection struct {
	Title string
	Items []TerminalItem
	Table *TerminalTable
}

func RenderText(title, description string, sections []TerminalSection, options TerminalOptions) []byte {
	t := newTheme(options)
	var blocks []string

	var meta []kvPair
	if description != "" {
		meta = append(meta, kvPair{Label: "Summary", Value: description})
	}
	badge := ""
	switch strings.ToLower(strings.TrimSpace(title)) {
	case "command failed":
		badge = "FAIL"
	case "update complete":
		badge = "PASS"
	case "interrupted":
		badge = "WARN"
	}
	blocks = append(blocks, t.renderBanner(title, "", badge, meta))

	innerW := max(24, t.width-4)
	if t.plain {
		innerW = t.width
	}

	for _, section := range sections {
		if section.Table != nil && len(section.Table.Headers) > 0 && len(section.Table.Rows) > 0 {
			cols := make([]tableColumn, len(section.Table.Headers))
			for i, h := range section.Table.Headers {
				col := tableColumn{
					Header:   h,
					MinWidth: max(6, min(14, len(h))),
					MaxWidth: 54,
					Weight:   2,
					Align:    lipgloss.Left,
					Priority: i,
					Wrap:     true,
				}
				if i == 0 {
					// Keep identifier columns (Command, Flag, Predicate, Check, ID)
					// wide enough to avoid awkward mid-identifier wraps when space allows.
					col.Priority = 0
					col.Weight = 0
					col.MinWidth = max(10, min(28, len(h)))
					col.MaxWidth = 34
					for _, rawRow := range section.Table.Rows {
						if len(rawRow) > 0 {
							if w := len(Safe(rawRow[0])); w > col.MinWidth {
								col.MinWidth = min(28, w)
							}
						}
					}
					if t.width < 70 {
						col.MinWidth = min(col.MinWidth, max(10, t.width/3))
						col.Weight = 1
					}
				}
				if i == section.Table.StatusCol {
					col.Priority = 0
					col.Weight = 0
					col.MinWidth = 8
					col.MaxWidth = 16
				}
				if i == len(section.Table.Headers)-1 {
					col.Priority = 1
					col.Weight = 4
					col.MaxWidth = 76
				}
				cols[i] = col
			}
			rows := make([]tableRow, 0, len(section.Table.Rows))
			for _, rawRow := range section.Table.Rows {
				plainCells := make([]string, len(cols))
				styledCells := make([]string, len(cols))
				for i := 0; i < len(cols) && i < len(rawRow); i++ {
					val := Safe(rawRow[i])
					plainCells[i] = val
					if i == section.Table.StatusCol && val != "" {
						styledCells[i] = t.statusBadge(val)
					} else if i == 0 {
						styledCells[i] = t.styled(t.text, true, val)
					}
				}
				rows = append(rows, tableRow{Plain: plainCells, Styled: styledCells})
			}
			var secParts []string
			if section.Title != "" {
				secParts = append(secParts, t.sectionHeader(section.Title, ""))
			}
			secParts = append(secParts, t.renderTable(cols, rows, t.width))
			blocks = append(blocks, strings.Join(secParts, "\n"))
			continue
		}

		if len(section.Items) == 0 {
			continue
		}
		var lines []string
		for idx, item := range section.Items {
			if item.Copyable {
				lines = append(lines, t.styled(t.brandSub, true, "  "+Safe(item.Title)))
			} else {
				prefix := ""
				if item.Status != "" {
					prefix = t.statusBadge(item.Status) + "  "
				}
				avail := max(14, innerW-lipgloss.Width(prefix))
				wrapped := wrapLines(item.Title, avail)
				for li, wl := range wrapped {
					if li == 0 {
						lines = append(lines, prefix+t.styled(t.text, true, wl))
					} else {
						lines = append(lines, "  "+t.styled(t.text, true, wl))
					}
				}
			}
			if item.Detail != "" {
				for _, wl := range wrapLines(item.Detail, max(14, innerW-4)) {
					lines = append(lines, "  "+t.styled(t.muted, false, wl))
				}
			}
			if idx < len(section.Items)-1 && item.Detail != "" && !item.Copyable {
				lines = append(lines, "")
			}
		}

		borderCol := t.border
		if strings.EqualFold(title, "Command failed") && section.Title == "" {
			borderCol = t.failFg
		}
		blocks = append(blocks, t.renderPanel(section.Title, "", strings.Join(lines, "\n"), t.width, borderCol))
	}

	return []byte(strings.Join(nonEmpty(blocks), "\n\n") + "\n")
}
