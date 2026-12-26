package tui

import (
	"strings"

	"github.com/jasonachkar/lasa/internal/domain"
	"github.com/jasonachkar/lasa/internal/netsec"
	"github.com/jasonachkar/lasa/internal/report"
)

// RenderNetworkView displays a local network summary. Secrets are always removed.
// Shareable callers must pass a non-interactive export option.
func RenderNetworkView(lines []string, _ netsec.ExportOptions) []byte {
	var b strings.Builder
	for _, line := range lines {
		b.WriteString(report.Safe(domain.ScrubText(line)))
		b.WriteByte('\n')
	}
	return []byte(b.String())
}
