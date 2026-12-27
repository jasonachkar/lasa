package cli

import (
	"encoding/json"
	"fmt"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/jasonachkar/lasa/internal/fleet"
	"github.com/jasonachkar/lasa/internal/netsec"
	"github.com/spf13/cobra"
)

// Fleet status is an allowlisted projection, never a serialized registry.
// Even a local detailed view excludes endpoints, key material, credential
// references, stored report paths, nonces and free-text health notes.
type fleetSummary struct {
	Schema      string            `json:"schema"`
	UpdatedAt   time.Time         `json:"updated_at"`
	SyncEnabled bool              `json:"sync_enabled"`
	Devices     []fleetDeviceView `json:"devices"`
	DriftEvents int               `json:"drift_events"`
	Redacted    bool              `json:"topology_redacted"`
}
type fleetDeviceView struct {
	AssetID          string            `json:"asset_id"`
	Class            netsec.AssetClass `json:"class"`
	Status           string            `json:"status"`
	ProviderID       string            `json:"provider_id,omitempty"`
	LastVerdict      string            `json:"last_verdict,omitempty"`
	LastAssessedAt   time.Time         `json:"last_assessed_at,omitzero"`
	ExpiresAt        time.Time         `json:"expires_at,omitzero"`
	LastHealthAt     time.Time         `json:"last_health_at,omitzero"`
	Unavailable      bool              `json:"unavailable"`
	CriticalControls int               `json:"critical_controls"`
	OpenControls     int               `json:"open_controls"`
	Stale            bool              `json:"stale"`
	IntegrationOK    bool              `json:"integration_ok"`
}

func fleetDetail(c *cobra.Command, format string, include bool) bool {
	_, tty := terminalWidth(c.OutOrStdout())
	return include || tty && format == "terminal"
}

func fleetStatus(st fleet.State, detail bool, now time.Time) fleetSummary {
	out := fleetSummary{Schema: "lasa.fleet.status/v1", UpdatedAt: st.UpdatedAt, SyncEnabled: st.SyncEnabled, DriftEvents: len(st.Drift), Devices: make([]fleetDeviceView, 0, len(st.Devices)), Redacted: !detail}
	for i, d := range st.Devices {
		id := d.AssetID
		if !detail {
			id = fmt.Sprintf("asset-%d", i+1)
		}
		status := d.Status
		if status == "enrolled" && (d.ExpiresAt.IsZero() || !now.Before(d.ExpiresAt)) {
			status = "expired"
		}
		open := 0
		for _, control := range d.ControlHistory {
			if !control.Resolved {
				open++
			}
		}
		out.Devices = append(out.Devices, fleetDeviceView{CriticalControls: len(d.CriticalControls), OpenControls: open, Stale: st.Stale(d, now), AssetID: id, Status: status, Class: d.Class, ProviderID: d.ProviderID, LastVerdict: d.LastVerdict, LastAssessedAt: d.LastAssessedAt, ExpiresAt: d.ExpiresAt, LastHealthAt: d.LastHealthAt, Unavailable: d.Unavailable, IntegrationOK: status == "enrolled" && d.IntegrationOK && !d.LastHealthAt.IsZero() && !d.Unavailable && !st.Stale(d, now)})
	}
	return out
}

type fleetEventView struct {
	At        time.Time `json:"at"`
	AssetID   string    `json:"asset_id"`
	Kind      string    `json:"kind"`
	Status    string    `json:"status,omitempty"`
	ControlID string    `json:"control_id,omitempty"`
}

var displayControlID = regexp.MustCompile(`^LASA-(?:[A-Z0-9]{2,12}-){0,5}[0-9]{3,5}$`)

func renderFleetView(c *cobra.Command, st fleet.State, name, format string, detail bool, now time.Time) error {
	view := fleetStatus(st, detail, now)
	if name == "doctor" {
		st.Devices = slices.Clone(st.Devices)
	}
	ids := map[string]string{}
	for i, d := range view.Devices {
		ids[st.Devices[i].AssetID] = d.AssetID
		if name == "doctor" {
			st.Devices[i].AssetID = d.AssetID
		}
	}
	if name == "doctor" {
		notes := st.Doctor(now)
		if format == "json" {
			return writeFleetJSON(c, notes)
		}
		return write(c, []byte(strings.Join(notes, "\n")+"\n"), "")
	}
	label := func(asset string) string {
		if id, ok := ids[asset]; ok {
			return id
		}
		return "fleet"
	}
	rows := make([]fleetEventView, 0)
	if name == "history" {
		for _, jobs := range [][]fleet.Job{st.History, st.Jobs} {
			for _, j := range jobs {
				rows = append(rows, fleetEventView{At: j.UpdatedAt, AssetID: label(j.AssetID), Kind: j.Kind, Status: j.Status})
			}
		}
	}
	for _, e := range st.Drift {
		if name == "history" && e.Kind != "report_accepted" {
			continue
		}
		row := fleetEventView{At: e.At, AssetID: label(e.AssetID)}
		switch e.Kind {
		case "initialized", "enrolled", "invitation_issued", "invitation_revoked", "revoked", "credential_rotated", "unavailable", "report_accepted", "verdict_changed", "control_failed", "control_reopened", "control_resolved", "stale":
			row.Kind = e.Kind
		default:
			row.Kind = "other_event"
		}
		if displayControlID.MatchString(e.ControlID) {
			row.ControlID = e.ControlID
		}
		rows = append(rows, row)
	}
	slices.SortStableFunc(rows, func(a, b fleetEventView) int { return a.At.Compare(b.At) })
	if format == "json" {
		return writeFleetJSON(c, rows)
	}
	var sb strings.Builder
	for _, r := range rows {
		fmt.Fprintf(&sb, "%s %s %s", r.At.UTC().Format(time.RFC3339), r.AssetID, r.Kind)
		if r.Status != "" {
			sb.WriteString(" " + r.Status)
		}
		if r.ControlID != "" {
			sb.WriteString(" " + r.ControlID)
		}
		sb.WriteByte('\n')
	}
	if len(rows) == 0 {
		sb.WriteString("No recorded fleet events for this view.\n")
	}
	return write(c, []byte(sb.String()), "")
}

func writeFleetJSON(c *cobra.Command, data any) error {
	raw, err := json.MarshalIndent(data, "", "  ")
	if err != nil {
		return err
	}
	return write(c, raw, "")
}
