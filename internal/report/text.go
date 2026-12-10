package report

import "strings"

// TerminalItem is a labeled row in a human-readable command response.
type TerminalItem struct {
	Title, Detail, Status string
	Copyable              bool
}

type TerminalSection struct {
	Title string
	Items []TerminalItem
}

func RenderText(title, description string, sections []TerminalSection, options TerminalOptions) []byte {
	t := newTerminal(options)
	t.styled(t.accent, "", "", "LASA · "+title)
	if description != "" {
		t.wrapped("", "", description)
	}
	for _, section := range sections {
		if len(section.Items) == 0 {
			continue
		}
		if section.Title != "" {
			t.section(section.Title)
		}
		for _, item := range section.Items {
			if item.Copyable {
				t.WriteString("  " + Safe(item.Title) + "\n")
			} else {
				prefix := "  "
				if item.Status != "" {
					prefix += t.style(statusColor(item.Status), Safe(item.Status)) + "  "
				}
				t.styled("1", prefix, "  ", item.Title)
			}
			if item.Detail != "" {
				t.wrapped("    ", "    ", item.Detail)
			}
		}
	}
	return []byte(t.String())
}

func statusColor(status string) string {
	if code, ok := severityColors[strings.ToLower(status)]; ok {
		return code
	}
	switch status {
	case "PASS", "VALID", "RESOLVED":
		return "1;32"
	case "FAIL", "NEW":
		return "1;31"
	case "UNAVAILABLE", "UNKNOWN", "CHANGED":
		return "1;33"
	default:
		return "1;36"
	}
}
