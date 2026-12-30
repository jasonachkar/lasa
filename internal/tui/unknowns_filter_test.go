package tui

import (
	"testing"

	tea "charm.land/bubbletea/v2"
	"github.com/jasonachkar/lasa/internal/domain"
)

func TestUnknownsTabCyclesReasonCodeFilter(t *testing.T) {
	s := domain.Snapshot{
		ScanID: "s1",
		Host:   domain.Host{ID: "h1", OS: "darwin"},
		ControlResults: []domain.ControlResult{
			{ID: "C-1", Title: "denied check", Status: domain.ControlUnknown, ReasonCode: domain.ReasonPermissionDenied, Severity: "high"},
			{ID: "C-2", Title: "unset check", Status: domain.ControlUnknown, ReasonCode: domain.ReasonNotConfigured, Severity: "medium"},
			{ID: "C-3", Title: "missing check", Status: domain.ControlUnknown, ReasonCode: domain.ReasonMissingEvidence, Severity: "low"},
		},
	}
	m := NewModel(s, Options{})
	m.switchTab(tabUnknowns)

	if items := m.controlItems(true); len(items) != 3 {
		t.Fatalf("expected all 3 unknowns initially, got %d", len(items))
	}

	next, _ := m.Update(tea.KeyPressMsg{Code: 'c', Text: "c"})
	m = next.(ExplorerModel)
	if items := m.controlItems(true); len(items) != 1 || items[0].ID != "C-1" {
		t.Fatalf("expected only PERMISSION_DENIED unknown (C-1), got %+v", items)
	}

	next, _ = m.Update(tea.KeyPressMsg{Code: 'c', Text: "c"})
	m = next.(ExplorerModel)
	if items := m.controlItems(true); len(items) != 1 || items[0].ID != "C-2" {
		t.Fatalf("expected only NOT_CONFIGURED unknown (C-2), got %+v", items)
	}
}
