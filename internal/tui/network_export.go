package tui

import (
	"github.com/jasonachkar/lasa/internal/netsec"
	"github.com/jasonachkar/lasa/internal/report"
)

// RenderNetworkView displays a local network summary. Secrets are always removed.
// Shareable callers must pass a non-interactive export option.
func RenderNetworkView(lines []string, opts netsec.ExportOptions) []byte {
	return report.RenderNetworkTerminal(lines, opts)
}
