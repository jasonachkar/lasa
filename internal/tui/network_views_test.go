package tui

import (
	"strings"
	"testing"

	"github.com/jasonachkar/lasa/internal/domain"
)

func TestUnknownsExplorerViewGroupsByReason(t *testing.T) {
	s := domain.Snapshot{
		Host: domain.Host{ID: "h1", OS: "darwin"},
		ControlResults: []domain.ControlResult{
			{ID: "C1", Domain: "macos-accounts", Title: "sudoers", Status: domain.ControlUnknown, ReasonCode: domain.ReasonPermissionDenied},
			{ID: "C2", Domain: "macos-browser", Title: "chrome", Status: domain.ControlUnknown, ReasonCode: domain.ReasonMissingEvidence},
			{ID: "C3", Domain: "macos-platform", Title: "sip", Status: domain.ControlPass},
		},
	}
	m := NewModel(s, Options{})
	out := m.renderUnknownsView(tuiPalette{}, 20)
	if !strings.Contains(out, "2 unknown") || !strings.Contains(out, "PERMISSION_DENIED=1") || !strings.Contains(out, "MISSING_EVIDENCE=1") {
		t.Fatalf("unexpected unknowns view output:\n%s", out)
	}
}
