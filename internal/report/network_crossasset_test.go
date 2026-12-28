package report

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/jasonachkar/lasa/internal/controlspec"
	"github.com/jasonachkar/lasa/internal/domain"
	"github.com/jasonachkar/lasa/internal/netsec"
)

func TestSecureObsExportCarriesCrossAssetOutcomes(t *testing.T) {
	spec := controlspec.CrossAssetControls[0]
	env := netsec.Environment{Mode: netsec.ModeOfflineCombined, GeneratedAt: time.Unix(1700000000, 0).UTC(),
		CrossAssetResults: []netsec.CrossAssetResult{
			{ControlID: spec.ID, Status: domain.ControlFail, Reason: "host nas01.corp.example", AssetIDs: []string{"nas01.corp.example"}},
		}}
	raw, err := RenderSecureObsNetworkJSON(env, false)
	if err != nil {
		t.Fatal(err)
	}
	var doc struct {
		Results []struct {
			ControlID   string   `json:"control_id"`
			Status      string   `json:"status"`
			Severity    string   `json:"severity"`
			Title       string   `json:"title"`
			Remediation string   `json:"remediation"`
			AssetIDs    []string `json:"asset_ids"`
		} `json:"cross_asset_results"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	if len(doc.Results) != 1 {
		t.Fatalf("results = %+v", doc.Results)
	}
	got := doc.Results[0]
	if got.ControlID != spec.ID || got.Status != string(domain.ControlFail) || got.Severity != spec.Severity || got.Title != spec.Title || got.Remediation != spec.Remediation || len(got.AssetIDs) != 1 {
		t.Fatalf("result = %+v", got)
	}
	if strings.Contains(string(raw), "corp.example") {
		t.Fatalf("export leaked a host name:\n%s", raw)
	}
}
