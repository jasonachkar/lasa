package tui

import (
	"strings"
	"testing"

	tea "charm.land/bubbletea/v2"
	"github.com/jasonachkar/lasa/internal/netsec"
)

func TestNetworkExplorerFiltersAssets(t *testing.T) {
	env := netsec.Environment{Assets: []netsec.Asset{
		{ID: "host-1", Class: netsec.AssetLinuxServer, Enrollment: netsec.EnrollmentEnrolled},
		{ID: "rtr-1", Class: netsec.AssetRouter, Enrollment: netsec.EnrollmentUnverified, Stale: true},
	}}
	m := NewNetworkModel(env, Options{})
	updated, _ := m.Update(keyMsg('c', "c"))
	m = updated.(NetworkModel)
	for m.filter.Class != netsec.AssetLinuxServer {
		updated, _ = m.Update(keyMsg('c', "c"))
		m = updated.(NetworkModel)
		if m.classIdx == 0 {
			t.Fatal("class filter never selected linux_server")
		}
	}
	view := m.View().Content
	if !strings.Contains(view, "host-1") || strings.Contains(view, "rtr-1") {
		t.Fatalf("class filter did not apply: %s", view)
	}
}

func TestNetworkExplorerNavigationAndEmptyState(t *testing.T) {
	env := netsec.Environment{Assets: []netsec.Asset{
		{ID: "host-1", Class: netsec.AssetLinuxServer, Enrollment: netsec.EnrollmentEnrolled},
		{ID: "rtr-1", Class: netsec.AssetRouter, Enrollment: netsec.EnrollmentUnverified, Stale: true},
	}}
	m := NewNetworkModel(env, Options{})
	updated, _ := m.Update(tea.WindowSizeMsg{Width: 40, Height: 10})
	m = updated.(NetworkModel)
	updated, _ = m.Update(keyMsg('j', "j"))
	m = updated.(NetworkModel)
	updated, _ = m.Update(keyMsg('k', "k"))
	m = updated.(NetworkModel)
	updated, _ = m.Update(keyMsg('f', "f"))
	m = updated.(NetworkModel)
	if !m.filter.OnlyStale {
		t.Fatal("stale filter was not enabled")
	}
	view := m.View().Content
	if !strings.Contains(view, "rtr-1") || strings.Contains(view, "host-1") {
		t.Fatalf("stale filter did not apply: %s", view)
	}
	empty := NewNetworkModel(netsec.Environment{}, Options{})
	if !strings.Contains(empty.View().Content, "No assets match the current filters.") {
		t.Fatalf("empty explorer: %s", empty.View().Content)
	}
	if _, cmd := empty.Update(keyMsg('q', "q")); cmd == nil {
		t.Fatal("quit did not return a command")
	}
}
