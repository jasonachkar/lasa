package report

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/jasonachkar/lasa/internal/netsec"
)

func TestNetworkControlOutcomesVisibleInOfflineFormats(t *testing.T) {
	env := netsec.CombineOfflineReports(nil, nil, time.Now().UTC())
	raw, err := RenderNetworkJSON(env, false, false, NetworkExport{})
	if err != nil {
		t.Fatal(err)
	}
	var obj struct {
		Cross []netsec.CrossAssetResult `json:"cross_asset_results"`
	}
	if json.Unmarshal(raw, &obj) != nil || len(obj.Cross) != 12 {
		t.Error("missing explicit cross-asset outcomes in JSON")
	}
	web, err := RenderNetworkHTML(env, NetworkHTMLOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(web), "LASA-XNET-RANS-0001") || !strings.Contains(string(web), "UNKNOWN") {
		t.Error("missing unresolved control results in HTML")
	}
}
