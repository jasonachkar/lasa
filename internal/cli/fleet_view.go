package cli

import (
	"fmt"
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
	AssetID        string            `json:"asset_id"`
	Class          netsec.AssetClass `json:"class"`
	Status         string            `json:"status"`
	ProviderID     string            `json:"provider_id,omitempty"`
	LastVerdict    string            `json:"last_verdict,omitempty"`
	LastAssessedAt time.Time         `json:"last_assessed_at,omitzero"`
	ExpiresAt      time.Time         `json:"expires_at,omitzero"`
	LastHealthAt   time.Time         `json:"last_health_at,omitzero"`
	Unavailable    bool              `json:"unavailable"`
	IntegrationOK  bool              `json:"integration_ok"`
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
		out.Devices = append(out.Devices, fleetDeviceView{AssetID: id, Status: status, Class: d.Class, ProviderID: d.ProviderID, LastVerdict: d.LastVerdict, LastAssessedAt: d.LastAssessedAt, ExpiresAt: d.ExpiresAt, LastHealthAt: d.LastHealthAt, Unavailable: d.Unavailable, IntegrationOK: status == "enrolled" && d.IntegrationOK && !d.LastHealthAt.IsZero()})
	}
	return out
}
